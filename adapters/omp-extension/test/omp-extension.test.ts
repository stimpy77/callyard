import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  buildTicketedCommand,
  classifyOmpToolCall,
  extractIncomingEnvelope,
  extractOmpClearPredecessorSid,
  findFirstCallyardMailIndex,
  isOmpInteractiveRoot,
  parseSlashArgs,
  readOmpSessionHeader,
  scanLatestCompactionFromTail,
  verifySocketHygiene,
  wrapLinesToWidth,
  type OmpSessionContextInfo,
} from "../src/core.ts";
import registerCallyardOmpExtension, {
  type OmpExtensionApi,
  type OmpRuntimeContext,
} from "../src/index.ts";

interface MockBroker {
  sockDir: string;
  server: http.Server;
  requests: Array<{ method: string; url: string; body: Record<string, unknown> }>;
  pushEvent: (ev: Record<string, unknown>) => void;
  setStall: (stall: boolean) => void;
  setCompactionFail: (fail: boolean) => void;
  close: () => Promise<void>;
}

async function startMockPluginBroker(opts?: {
  reclaimCandidate?: { old_conversation_id: string; old_name: string; old_description: string };
}): Promise<MockBroker> {
  const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-mb-"));
  fs.chmodSync(sockDir, 0o700);
  const sockPath = path.join(sockDir, "plugin.sock");
  const requests: Array<{ method: string; url: string; body: Record<string, unknown> }> = [];
  const streamResList = new Set<http.ServerResponse>();
  let stallMode = false;
  let compactionFail = false;
  let compactionEpoch = 0;
  let guidanceDeliveredEpoch = 0;
  const seenMarkers = new Set<string>();
  let attSeq = 0;

  const server = http.createServer((req, res) => {
    const url = req.url || "/";
    if (stallMode) return;
    if (req.method === "GET" && url.startsWith("/events")) {
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      res.write("\n");
      streamResList.add(res);
      res.on("close", () => streamResList.delete(res));
      return;
    }
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c: string) => {
      raw += c;
    });
    req.on("end", () => {
      let body: Record<string, unknown> = {};
      try {
        if (raw.trim()) body = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        body = {};
      }
      requests.push({ method: req.method || "GET", url, body });

      const sendJson = (code: number, obj: Record<string, unknown>) => {
        const out = JSON.stringify(obj);
        res.writeHead(code, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(out),
        });
        res.end(out);
      };

      if (url === "/hello") {
        attSeq += 1;
        sendJson(200, {
          ok: true,
          conversation_id: `conv-${String(body.sid || "1")}`,
          attachment_id: `att-${attSeq}`,
          attachment_gen: attSeq,
          hook_token: `tok-${attSeq}`,
          ...(opts?.reclaimCandidate ? { reclaim_candidate: opts.reclaimCandidate } : {}),
        });
      } else if (url === "/cmd") {
        sendJson(200, { ok: true, output: `CMD_OK:${JSON.stringify(body.args)}` });
      } else if (url === "/authorize-call") {
        sendJson(200, { ok: true, ticket: "ctk_test_omp", expires_at: 9999999999 });
      } else if (url === "/record-compaction") {
        if (compactionFail) {
          sendJson(503, { ok: false, error: "transient" });
          return;
        }
        const marker = typeof body.compaction_marker === "string" ? body.compaction_marker : "";
        let recorded = true;
        if (marker && seenMarkers.has(marker)) {
          recorded = false;
        } else {
          if (marker) seenMarkers.add(marker);
          compactionEpoch += 1;
        }
        sendJson(200, { ok: true, compaction_epoch: compactionEpoch, membership_epoch: 1, recorded });
      } else if (url.startsWith("/guidance-check")) {
        const restore = compactionEpoch > guidanceDeliveredEpoch;
        sendJson(200, {
          restore_guidance: restore,
          compaction_epoch: compactionEpoch,
          guidance_delivered_epoch: guidanceDeliveredEpoch,
          membership_epoch: 1,
          joined: true,
          guidance_text: restore ? "STANDING_GUIDANCE_OMP" : null,
        });
      } else if (url === "/guidance-ack") {
        guidanceDeliveredEpoch = Math.max(guidanceDeliveredEpoch, Number(body.epoch || 0));
        sendJson(200, { ok: true, guidance_delivered_epoch: guidanceDeliveredEpoch });
      } else if (url === "/observer-end") {
        if (!req.headers["x-callyard-hook-token"]) {
          sendJson(401, { error: "missing X-Callyard-Hook-Token" });
          return;
        }
        sendJson(200, { ok: true, detached: true });
      } else if (url === "/ack" || url === "/report-state" || url === "/session-end") {
        sendJson(200, { ok: true });
      } else if (url === "/observe-prompt") {
        sendJson(200, { ok: true, matched: true, status: "accepted" });
      } else {
        sendJson(404, { error: "not found" });
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(sockPath, resolve));
  return {
    sockDir,
    server,
    requests,
    pushEvent(ev) {
      const line = `${JSON.stringify(ev)}\n`;
      for (const r of streamResList) r.write(line);
    },
    setStall(v) {
      stallMode = v;
    },
    setCompactionFail(v) {
      compactionFail = v;
    },
    async close() {
      for (const r of streamResList) {
        try {
          r.end();
        } catch {
          // ignore
        }
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    },
  };
}

function createOmpHarness() {
  const handlers = new Map<string, Array<(...args: unknown[]) => unknown>>();
  const commands = new Map<string, (args?: string, ctx?: OmpRuntimeContext) => Promise<unknown> | unknown>();
  const renderers = new Map<
    string,
    (
      message: { content: unknown; details?: Record<string, unknown> },
      opts: unknown,
      theme: unknown,
    ) => { render: (width: number) => string[]; invalidate: () => void }
  >();
  const sentMessages: Array<{
    msg: { customType: string; content: string; display: boolean; details?: Record<string, unknown> };
    opts?: { triggerTurn?: boolean };
  }> = [];

  const api: OmpExtensionApi = {
    on(event, handler) {
      const arr = handlers.get(event) ?? [];
      arr.push(handler);
      handlers.set(event, arr);
    },
    registerCommand(name, opts) {
      commands.set(name, opts.handler);
    },
    registerMessageRenderer(customType, renderer) {
      renderers.set(customType, renderer);
    },
    sendMessage(msg, opts) {
      sentMessages.push({ msg, opts });
    },
  };

  async function emit(event: string, ...args: unknown[]): Promise<unknown> {
    let last: unknown = undefined;
    for (const h of handlers.get(event) ?? []) {
      last = await h(...args);
    }
    return last;
  }

  return { api, emit, commands, renderers, sentMessages };
}

describe("omp-extension core contracts", () => {
  const rootCtx: OmpSessionContextInfo = {
    sessionId: "omp-root-1",
    sessionFile: "/tmp/omp/2026-12-26_omp-root-1.jsonl",
    previousSessionFile: null,
    headerParentSession: null,
    forkTrigger: null,
    mode: "tui",
    hasUI: true,
    eventName: "session_start",
    reason: "startup",
  };

  test("blocks in-process task subagents despite shared PID (ADR-0009)", () => {
    expect(isOmpInteractiveRoot(rootCtx)).toBe(true);
    expect(
      classifyOmpToolCall(rootCtx, "bash", "callyard send @pi 'hello'").kind,
    ).toBe("authorize");

    const taskSubagent: OmpSessionContextInfo = {
      ...rootCtx,
      sessionId: "omp-task-2",
      headerParentSession: rootCtx.sessionFile,
      forkTrigger: "task",
      mode: "print",
      hasUI: false,
    };
    expect(isOmpInteractiveRoot(taskSubagent)).toBe(false);
    expect(
      classifyOmpToolCall(taskSubagent, "bash", "callyard joinas child -- 'nope'").kind,
    ).toBe("deny");
    expect(
      classifyOmpToolCall(taskSubagent, "bash", "callyard send @pi 'spoof'").kind,
    ).toBe("deny");

    // Even if hasUI were erroneously set true, forkTrigger === "task" fails closed!
    const spoofedTask: OmpSessionContextInfo = {
      ...taskSubagent,
      hasUI: true,
      mode: "tui",
    };
    expect(isOmpInteractiveRoot(spoofedTask)).toBe(false);
    expect(
      classifyOmpToolCall(spoofedTask, "bash", "callyard send @pi 'spoof'").kind,
    ).toBe("deny");
  });

  test("rejects compound shell smuggling and forbidden internal subcommands", () => {
    expect(
      classifyOmpToolCall(rootCtx, "bash", "callyard list; rm -rf /").kind,
    ).toBe("ignore");
    expect(
      classifyOmpToolCall(rootCtx, "bash", "callyard hook claude pre-tool-use").kind,
    ).toBe("deny");
    expect(
      classifyOmpToolCall(rootCtx, "bash", "callyard daemon start").kind,
    ).toBe("deny");
    expect(
      classifyOmpToolCall(rootCtx, "read", "callyard list").kind,
    ).toBe("ignore");

    const auth = classifyOmpToolCall(rootCtx, "bash", "callyard reply m7r 'done'");
    expect(auth.kind).toBe("authorize");
    if (auth.kind === "authorize") {
      const rewritten = buildTicketedCommand("/usr/local/bin/callyard", "tok-omp", auth.argv);
      expect(rewritten).toContain("CALLYARD_CALL_TICKET='tok-omp'");
      expect(rewritten).toContain("'/usr/local/bin/callyard' 'reply' 'm7r' 'done'");
    }
  });

  test("extracts /new clear predecessor strictly on session_switch(reason=new) (ADR-0010)", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-test-"));
    try {
      const oldFile = path.join(tmp, "2026-12-26T00-00-00Z_omp-old-77.jsonl");
      fs.writeFileSync(
        oldFile,
        JSON.stringify({ type: "title", title: "Session" }) +
          "\n" +
          JSON.stringify({ type: "session", id: "omp-old-77" }) +
          "\n",
      );
      expect(readOmpSessionHeader(oldFile).id).toBe("omp-old-77");

      const switchNew: OmpSessionContextInfo = {
        ...rootCtx,
        sessionId: "omp-new-78",
        previousSessionFile: oldFile,
        eventName: "session_switch",
        reason: "new",
      };
      expect(extractOmpClearPredecessorSid(switchNew)).toBe("omp-old-77");
      expect(
        extractOmpClearPredecessorSid({ ...switchNew, eventName: "session_start" }),
      ).toBeNull();
      expect(
        extractOmpClearPredecessorSid({ ...switchNew, reason: "resume" }),
      ).toBeNull();
      expect(
        extractOmpClearPredecessorSid({ ...switchNew, headerParentSession: oldFile }),
      ).toBeNull();
      expect(
        extractOmpClearPredecessorSid({ ...switchNew, forkTrigger: "task" }),
      ).toBeNull();
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("correlates native callyard-mail & join-event envelopes, wraps 40-col, and positions guidance before Mail #1", () => {
    const env = "callyard @pi #m7r type 2 (request): review PR";
    const matched = extractIncomingEnvelope("custom", "callyard-mail", env);
    expect(matched).not.toBeNull();
    expect(matched?.shortId).toBe("m7r");
    expect(extractIncomingEnvelope("user", null, env)).toBeNull();
    expect(extractIncomingEnvelope("custom", "other-plugin", env)).toBeNull();

    // Canonical join-event envelope (`A-M5`)
    const joinEnv = "callyard event join @pi #j1k: ready to help";
    expect(extractIncomingEnvelope("custom", "callyard-mail", joinEnv)?.shortId).toBe("j1k");

    // 40-col display wrapping (`A-M6`)
    const longBody = "callyard @pi #m7r type 2: please inspect this long body and run callyard show m7r";
    const wrapped = wrapLinesToWidth([longBody], 40);
    expect(wrapped.every((l) => l.length <= 40)).toBe(true);
    expect(wrapped.join("")).toBe(longBody);

    // Quoted slash parsing (`O-H10`, `A-M3`)
    expect(parseSlashArgs("describe 'omp reviewer'")).toEqual({
      ok: true,
      args: ["describe", "omp reviewer"],
      mutating: true,
    });
    expect(parseSlashArgs("send @pi 'unterminated").ok).toBe(false);

    // First mail index (`A-H4`)
    expect(
      findFirstCallyardMailIndex([
        { role: "user", content: "hi" },
        { role: "custom", customType: "callyard-mail", content: "M1" },
        { role: "custom", customType: "callyard-mail", content: "M2" },
      ]),
    ).toBe(1);
  });

  test("enforces 0700 non-symlink socket directory hygiene", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-hyg-"));
    try {
      fs.chmodSync(tmp, 0o755);
      const res = verifySocketHygiene(path.join(tmp, "plugin.sock"));
      expect(res.ok).toBe(false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("omp-extension production handler lifecycle tests (A-M11)", () => {
  test("blocks in-process task child, surfaces reclaim offer, renders /callyard visibly, correlates tool_result, splices guidance before Mail #1, fences session_switch, and stays <= 150ms", async () => {
    const broker = await startMockPluginBroker({
      reclaimCandidate: {
        old_conversation_id: "conv-omp-old",
        old_name: "omp-old",
        old_description: "previous omp root",
      },
    });
    const prevRuntime = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = broker.sockDir;
    const h = createOmpHarness();
    const notices: Array<{ msg: string; level?: string }> = [];

    try {
      registerCallyardOmpExtension(h.api);

      const rootCtx: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: broker.sockDir,
        version: "19.8.14",
        ui: {
          notify(msg, level) {
            notices.push({ msg, level });
          },
        },
        sessionManager: {
          getSessionId: () => "omp-sid-1",
          getSessionFile: () => path.join(broker.sockDir, "omp-sid-1.jsonl"),
          getHeader: () => ({ id: "omp-sid-1", parentSession: null, forkTrigger: null }),
        },
      };

      await h.emit("session_start", { reason: "startup" }, rootCtx);

      // Honest sandbox_mode + version (`O-L3`) and reclaim offer surfaced visibly (`A-M1`).
      const helloReq = broker.requests.find((r) => r.url === "/hello");
      expect(helloReq?.body.sandbox_mode).toBe("default");
      expect(helloReq?.body.harness_version).toBe("19.8.14");
      expect(notices.some((n) => n.msg.includes("@omp-old"))).toBe(true);

      // In-process `task` subagent tool_call MUST be blocked even while root is connected!
      const taskCtx: OmpRuntimeContext = {
        hasUI: false,
        mode: "print",
        cwd: broker.sockDir,
        sessionManager: {
          getSessionId: () => "omp-task-child",
          getSessionFile: () => path.join(broker.sockDir, "omp-task.jsonl"),
          getHeader: () => ({
            id: "omp-task-child",
            parentSession: path.join(broker.sockDir, "omp-sid-1.jsonl"),
            forkTrigger: "task",
          }),
        },
      };
      const taskDecision = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-child", input: { command: "callyard send @pi spoof" } },
        taskCtx,
      );
      expect((taskDecision as { block?: boolean })?.block).toBe(true);

      // `/callyard` visible display + quoted args + op_id (`O-H10`, `A-M3`).
      const cmdFn = h.commands.get("callyard")!;
      await cmdFn("joinas omp-live 'omp desc'", rootCtx);
      const cmdReq = broker.requests.find((r) => r.url === "/cmd");
      expect(cmdReq?.body.args).toEqual(["joinas", "omp-live", "omp desc"]);
      expect(typeof cmdReq?.body.op_id).toBe("string");
      expect(
        h.sentMessages.some((m) => m.msg.customType === "callyard-cmd" && m.opts?.triggerTurn === false),
      ).toBe(true);

      // tool_call -> tool_result correlation (`A-M7`) & missing toolCallId denial (`O-L1`).
      const missingId = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "   ", input: { command: "callyard list" } },
        rootCtx,
      );
      expect((missingId as { block?: boolean })?.block).toBe(true);
      const okIn = { command: "callyard list" };
      expect(
        await h.emit("tool_call", { toolName: "bash", toolCallId: "tc-omp-9", input: okIn }, rootCtx),
      ).toBeUndefined();
      await h.emit("tool_result", { toolCallId: "tc-omp-9", isError: false }, rootCtx);
      expect(
        broker.requests.some((r) => r.url === "/report-state" && r.body.tool_use_id === "tc-omp-9"),
      ).toBe(true);

      // Disconnected compaction retry + guidance strictly BEFORE Mail #1 across 2 mails (`A-H4`).
      broker.setCompactionFail(true);
      await h.emit("session_compact");
      broker.setCompactionFail(false);
      const twoMails = [
        { role: "compactionSummary", content: "compacted" },
        { role: "custom", customType: "callyard-mail", content: "OMP_MAIL_1" },
        { role: "custom", customType: "callyard-mail", content: "OMP_MAIL_2" },
      ];
      const ctxRes = (await h.emit("context", { messages: twoMails })) as {
        messages?: Array<{ customType?: string; content?: string }>;
      };
      expect(ctxRes?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxRes?.messages?.[2]?.content).toBe("OMP_MAIL_1");
      expect(await h.emit("context", { messages: twoMails })).toBeUndefined();

      // Generation fence across `session_switch(reason="new")` (`A-H8`).
      broker.pushEvent({
        delivery_id: "dlv-omp-stale",
        attempt_id: "att-omp-stale",
        short_id: "os1",
        text: "callyard @x #os1 type 1: stale",
        envelope_sha256: "b".repeat(64),
        restore_guidance: true,
        compaction_epoch: 8,
      });
      await new Promise((r) => setTimeout(r, 25));
      const rootCtx2: OmpRuntimeContext = {
        ...rootCtx,
        sessionManager: {
          getSessionId: () => "omp-sid-2",
          getSessionFile: () => path.join(broker.sockDir, "omp-sid-2.jsonl"),
          getHeader: () => ({ id: "omp-sid-2", parentSession: null, forkTrigger: null }),
        },
      };
      await h.emit("session_switch", { reason: "new" }, rootCtx2);
      expect(
        broker.requests.some((r) => r.url === "/session-end" && r.body.sid === "omp-sid-1"),
      ).toBe(true);
      expect(await h.emit("context", { messages: twoMails })).toBeUndefined();

      // Wall-clock <= 150 ms under stalled daemon (`O-H8`, `A-H5`).
      broker.setStall(true);
      const t0 = performance.now();
      await h.emit("context", { messages: twoMails });
      expect(performance.now() - t0).toBeLessThan(150);

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRuntime === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRuntime;
      await broker.close();
    }
  });

  test("round2 audit fixes: toolCall/toolResult adjacency, failed compaction guidance on Mail #1, 20MiB JSONL < 50ms on session_start and unrelated tool_call, slash gen fence + op_id, context stripping, and observer detach", async () => {
    // `Opus H5`: never split assistant(toolCall) from toolResult
    expect(
      findFirstCallyardMailIndex([
        { role: "compactionSummary", content: "summary" },
        { role: "assistant", content: [{ type: "toolCall" }] },
        { role: "toolResult", content: "res" },
      ]),
    ).toBe(1);
    expect(
      findFirstCallyardMailIndex([
        { role: "user", content: "hi" },
        { role: "assistant", content: [{ type: "toolCall" }] },
        { role: "toolResult", content: "res" },
      ]),
    ).toBe(3);

    // `Astra M3`: mutating aliases
    for (const alias of ["iam x", "cya", "on join", "off join", "prepare-restart now"]) {
      const p = parseSlashArgs(alias);
      expect(p.ok && p.mutating).toBe(true);
    }
    expect(parseSlashArgs("prepare-restart --status")).toEqual({
      ok: true,
      args: ["prepare-restart", "--status"],
      mutating: false,
    });

    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r2-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const reqs: Array<{
      url: string;
      headers: Record<string, string | string[] | undefined>;
      body: Record<string, unknown>;
    }> = [];
    let refuseObserver = true;
    let failCompaction = true;
    let delayCmdMs = 0;
    let dropCmd = false;
    let compactionEpoch = 0;
    let guidedEpoch = 0;

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        reqs.push({ url, headers: { ...req.headers }, body });
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
          res.end(out);
        };
        if (url === "/hello") {
          if (refuseObserver) {
            reply(403, { error: "already active", observer_id: "obs-omp-1", observer_token: "otok-omp-1" });
          } else {
            reply(200, {
              ok: true,
              conversation_id: `conv-${String(body.sid)}`,
              attachment_id: `att-${String(body.sid)}`,
              attachment_gen: 1,
              hook_token: `tok-${String(body.sid)}`,
            });
          }
        } else if (url === "/observer-end") {
          const tok = req.headers["x-callyard-hook-token"];
          if (typeof tok !== "string" || !tok.trim()) {
            reply(401, { error: "missing X-Callyard-Hook-Token" });
            return;
          }
          reply(200, { ok: true, detached: true });
        } else if (url === "/record-compaction") {
          if (failCompaction) {
            reply(503, { ok: false, error: "busy" });
          } else {
            compactionEpoch += 1;
            reply(200, { ok: true, compaction_epoch: compactionEpoch, recorded: true });
          }
        } else if (url.startsWith("/guidance-check")) {
          const restore = compactionEpoch > guidedEpoch;
          reply(200, {
            restore_guidance: restore,
            compaction_epoch: compactionEpoch,
            guidance_delivered_epoch: guidedEpoch,
            membership_epoch: 1,
            joined: true,
            guidance_text: restore ? "STANDING_GUIDANCE_OMP_R2" : null,
          });
        } else if (url === "/guidance-ack") {
          guidedEpoch = Math.max(guidedEpoch, Number(body.epoch || 0));
          reply(200, { ok: true });
        } else if (url === "/cmd") {
          if (dropCmd) {
            res.destroy();
            return;
          }
          setTimeout(() => reply(200, { ok: true, output: "DELAYED_OMP_REPLY" }), delayCmdMs);
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));

    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    // 20 MiB JSONL fixture (`Astra H6`)
    const hugeJsonl = path.join(sockDir, "omp-huge-20mb.jsonl");
    const hdrLine =
      `${JSON.stringify({ type: "title", title: "Big" })}\n` +
      `${JSON.stringify({ type: "session", id: "omp-huge-1" })}\n`;
    const padChunk = `${JSON.stringify({ type: "message", text: "y".repeat(4000) })}\n`;
    const fd = fs.openSync(hugeJsonl, "w");
    fs.writeSync(fd, hdrLine);
    const bigBlock = Buffer.from(padChunk.repeat(500), "utf8");
    for (let i = 0; i < 10; i += 1) fs.writeSync(fd, bigBlock);
    fs.closeSync(fd);

    const h = createOmpHarness();
    const notices: string[] = [];
    try {
      registerCallyardOmpExtension(h.api);

      const ctxObs: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        ui: { notify: (m) => notices.push(m) },
        sessionManager: { getSessionId: () => "omp-w1", getSessionFile: () => hugeJsonl },
      };
      await h.emit("session_start", { reason: "startup" }, ctxObs);
      refuseObserver = false;

      const ctxHuge: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        ui: { notify: (m) => notices.push(m) },
        sessionManager: { getSessionId: () => "omp-huge-1", getSessionFile: () => hugeJsonl },
      };
      const tStart = performance.now();
      await h.emit("session_switch", { reason: "new" }, ctxHuge);
      expect(performance.now() - tStart).toBeLessThan(80);
      expect(
        reqs.some(
          (r) =>
            r.url === "/observer-end" &&
            r.body.observer_id === "obs-omp-1" &&
            r.headers["x-callyard-hook-token"] === "otok-omp-1",
        ),
      ).toBe(true);

      // Unrelated `tool_call` on 20 MiB JSONL fast-paths BEFORE reading session metadata (`Astra H6`)!
      const tTool = performance.now();
      const unrelated = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-git", input: { command: "git status" } },
        ctxHuge,
      );
      expect(unrelated).toBeUndefined();
      expect(performance.now() - tTool).toBeLessThan(50);

      // `Astra H4` + `Astra H9`: failed `/record-compaction` still splices guidance before Mail #1,
      // and `callyard-cmd`/`callyard-notice` are stripped from model context!
      await h.emit("session_compact");
      const mixed = [
        { role: "compactionSummary", content: "compacted" },
        { role: "custom", customType: "callyard-cmd", content: "CMD_NO_MODEL" },
        { role: "custom", customType: "callyard-mail", content: "OMP_M1" },
      ];
      const ctxFail = (await h.emit("context", { messages: mixed })) as {
        messages?: Array<{ customType?: string; content?: string }>;
      };
      expect(ctxFail?.messages?.some((m) => m.customType === "callyard-cmd")).toBe(false);
      expect(ctxFail?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxFail?.messages?.[2]?.content).toBe("OMP_M1");

      // Recovery acks epoch -> Mail #2 gets zero duplicate guidance!
      failCompaction = false;
      expect(
        await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M2" }],
        }),
      ).toBeUndefined();

      // `Astra M3`: lost `/cmd` shows `op_id`
      dropCmd = true;
      const cmdFn = h.commands.get("callyard")!;
      expect(String(await cmdFn("cya", ctxHuge))).toContain("op_id=op-");
      dropCmd = false;

      // `Astra H7`: delayed `/cmd` across `session_switch` is discarded!
      delayCmdMs = 120;
      const before = notices.length;
      const pending = cmdFn("list", ctxHuge);
      await new Promise((r) => setTimeout(r, 20));
      await h.emit("session_switch", { reason: "new" }, {
        ...ctxHuge,
        sessionManager: { getSessionId: () => "omp-huge-2", getSessionFile: () => hugeJsonl },
      });
      expect(await pending).toBe("");
      expect(notices.slice(before).some((n) => n.includes("DELAYED_OMP_REPLY"))).toBe(false);

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round3 audit fixes: unjoined outage gets zero guidance (Astra M1), succeeded record + failed guidance-check restores guidance (Astra H5), and unified compaction marker across restart (Astra M2)", async () => {
    // 1. `Astra M1`: unjoined omp session during outage MUST NOT receive guidance!
    const missingDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r3-off-"));
    fs.chmodSync(missingDir, 0o700);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = missingDir;
    try {
      const hOff = createOmpHarness();
      registerCallyardOmpExtension(hOff.api);
      const offCtx: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: {
          getSessionId: () => "omp-unjoined-outage",
          getSessionFile: () => path.join(missingDir, "unjoined.jsonl"),
          getHeader: () => ({ id: "omp-unjoined-outage", parentSession: null, forkTrigger: null }),
        },
      };
      await hOff.emit("session_start", { reason: "startup" }, offCtx);
      await hOff.emit("session_compact");
      const userOnlyRes = await hOff.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "user", content: "ordinary unjoined user prompt" },
        ],
      });
      expect(userOnlyRes).toBeUndefined();
      await hOff.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      fs.rmSync(missingDir, { recursive: true, force: true });
    }

    // 2. `Astra H5` + `Astra M2`
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r3-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const recordedMarkers: string[] = [];
    let failGuidanceCheck = true;
    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
          res.end(out);
        };
        if (url === "/hello") {
          reply(200, {
            ok: true,
            conversation_id: "conv-omp-r3",
            attachment_id: "att-omp-r3",
            attachment_gen: 1,
            hook_token: "tok-omp-r3",
            already_joined_as: "omp-r3",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          if (typeof body.compaction_marker === "string") {
            recordedMarkers.push(body.compaction_marker);
          }
          reply(200, { ok: true, compaction_epoch: 1, membership_epoch: 1, recorded: true });
        } else if (url.startsWith("/guidance-check")) {
          if (failGuidanceCheck) {
            reply(503, { error: "transient outage" });
          } else {
            reply(200, {
              restore_guidance: false,
              compaction_epoch: 1,
              guidance_delivered_epoch: 1,
              joined: true,
            });
          }
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;
    const sessFile = path.join(sockDir, "omp-r3-sess.jsonl");
    fs.writeFileSync(
      sessFile,
      `${JSON.stringify({ type: "session", id: "omp-r3-1" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-88", timestamp: 1700001 })}\n`,
    );

    const h1 = createOmpHarness();
    const h2 = createOmpHarness();
    try {
      registerCallyardOmpExtension(h1.api);
      const ctx: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "omp-r3-1",
          getSessionFile: () => sessFile,
          getHeader: () => ({ id: "omp-r3-1", parentSession: null, forkTrigger: null }),
        },
      };
      await h1.emit("session_switch", { reason: "new" }, ctx);
      await h1.emit("session_compact");
      const ctxOut = (await h1.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "custom", customType: "callyard-mail", content: "OMP_MAIL_AFTER_FAILED_CHECK" },
        ],
      })) as { messages?: Array<{ customType?: string; content?: string }> };
      expect(ctxOut?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxOut?.messages?.[2]?.content).toBe("OMP_MAIL_AFTER_FAILED_CHECK");
      await h1.emit("session_shutdown", { reason: "exit" });

      // Simulate a cold process restart (fresh `globalThis`) with `reason: "resume"` -> MUST produce the EXACT same marker!
      failGuidanceCheck = false;
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      registerCallyardOmpExtension(h2.api);
      await h2.emit("session_start", { reason: "resume" }, ctx);
      expect(recordedMarkers.length).toBeGreaterThanOrEqual(2);
      expect(recordedMarkers[0]).toBe("omp-tail-compact:cmp-omp-88");
      expect(recordedMarkers[1]).toBe("omp-tail-compact:cmp-omp-88");
      await h2.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round4 audit fixes: retained-history/leave/fork unjoined outage gets zero guidance (Astra H2), membership_epoch acks (Astra H3), repeated session_compact dedup (Astra H5), and in-flight observer detach (Opus Low)", async () => {
    const missingDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r4-off-"));
    fs.chmodSync(missingDir, 0o700);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = missingDir;
    try {
      const hOff = createOmpHarness();
      registerCallyardOmpExtension(hOff.api);
      const sessPath = path.join(missingDir, "omp-ret.jsonl");
      fs.writeFileSync(sessPath, `${JSON.stringify({ type: "session", id: "omp-r4-ret" })}\n`);
      await hOff.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: {
          getSessionId: () => "omp-r4-ret",
          getSessionFile: () => sessPath,
          getHeader: () => ({ id: "omp-r4-ret", parentSession: null, forkTrigger: null }),
        },
      });
      await hOff.emit("session_compact");
      const retRes = await hOff.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "custom", customType: "callyard-mail", content: "callyard @old #aaa type 1: retained" },
        ],
      });
      expect(retRes).toBeUndefined();

      // Forked session inheriting old mail history during outage -> ZERO guidance!
      const forkPath = path.join(missingDir, "omp-fork.jsonl");
      fs.writeFileSync(
        forkPath,
        `${JSON.stringify({ type: "session", id: "omp-r4-fork", parentSession: sessPath })}\n`,
      );
      await hOff.emit("session_switch", { reason: "fork" }, {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: {
          getSessionId: () => "omp-r4-fork",
          getSessionFile: () => forkPath,
          getHeader: () => ({ id: "omp-r4-fork", parentSession: sessPath, forkTrigger: "user" }),
        },
      });
      await hOff.emit("session_compact");
      const forkRes = await hOff.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "custom", customType: "callyard-mail", content: "callyard @old #bbb type 1: inherited" },
        ],
      });
      expect(forkRes).toBeUndefined();
      await hOff.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      fs.rmSync(missingDir, { recursive: true, force: true });
    }

    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r4-srv-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const guidanceAcks: Array<Record<string, unknown>> = [];
    const compMarkers: string[] = [];
    const observerEnds: Array<{ token: string; observer_id: string }> = [];
    let delayObsHello = false;
    let releaseObsHello: (() => void) | null = null;
    let brokerDown = false;
    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (brokerDown) {
        res.destroy();
        return;
      }
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
          res.end(out);
        };
        if (url === "/hello" && delayObsHello && body.sid === "omp-r4-obs-race") {
          releaseObsHello = () =>
            reply(403, {
              code: "peer_pid_mismatch",
              message: "second window",
              observer_id: "obs-omp-rotated-55",
              observer_token: "tok-obs-omp-55",
            });
          return;
        }
        if (url === "/hello") {
          reply(200, {
            ok: true,
            conversation_id: "conv-omp-r4",
            attachment_id: "att-omp-r4",
            attachment_gen: 1,
            hook_token: "tok-omp-r4",
            already_joined_as: "omp-r4",
            membership_epoch: 9,
          });
        } else if (url === "/record-compaction") {
          compMarkers.push(String(body.compaction_marker ?? ""));
          reply(200, { ok: true, compaction_epoch: 1, recorded: true });
        } else if (url.startsWith("/guidance-check")) {
          reply(200, {
            restore_guidance: true,
            compaction_epoch: 1,
            guidance_delivered_epoch: 0,
            membership_epoch: 9,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          guidanceAcks.push(body);
          reply(200, { ok: true, guidance_delivered_epoch: 1 });
        } else if (url === "/cmd") {
          reply(200, { ok: true, output: "left yard" });
        } else if (url === "/observer-end") {
          observerEnds.push({
            token: String(req.headers["x-callyard-hook-token"] || ""),
            observer_id: String(body.observer_id || ""),
          });
          reply(200, { ok: true, detached: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;
    const sessFile = path.join(sockDir, "omp-r4-dedup.jsonl");
    fs.writeFileSync(
      sessFile,
      `${JSON.stringify({ type: "session", id: "omp-r4-1" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-dedup-1", timestamp: 1700004 })}\n`,
    );
    try {
      const h = createOmpHarness();
      registerCallyardOmpExtension(h.api);
      const ctx: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "omp-r4-1",
          getSessionFile: () => sessFile,
          getHeader: () => ({ id: "omp-r4-1", parentSession: null, forkTrigger: null }),
        },
      };
      await h.emit("session_switch", { reason: "new" }, ctx);
      // Repeated `session_compact` for same tail entry MUST deduplicate (`Astra H5`)!
      await h.emit("session_compact");
      await h.emit("session_compact");
      expect(compMarkers).toEqual(["omp-tail-compact:cmp-omp-dedup-1"]);

      // Spliced guidance MUST send `membership_epoch: 9` on `/guidance-ack` (`Astra H3`)!
      const spliced = (await h.emit("context", {
        messages: [{ role: "user", content: "hello" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(spliced?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(guidanceAcks.length).toBeGreaterThanOrEqual(1);
      expect(guidanceAcks[0].membership_epoch).toBe(9);

      // Post-leave outage -> ZERO guidance (`Astra H2`)!
      const cmdFn = h.commands.get("callyard")!;
      await cmdFn("leave", ctx);
      brokerDown = true;
      fs.appendFileSync(
        sessFile,
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-post-leave", timestamp: 1700005 })}\n`,
      );
      await h.emit("session_compact");
      const postLeaveRes = await h.emit("context", {
        messages: [
          { role: "custom", customType: "callyard-mail", content: "callyard @old #ccc type 1: stale" },
        ],
      });
      expect(postLeaveRes).toBeUndefined();

      // In-flight `/hello` returning rotated observer token after `session_switch` detaches cleanly (`Opus Low`)!
      brokerDown = false;
      delayObsHello = true;
      const obsStart = h.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "omp-r4-obs-race",
          getSessionFile: () => sessFile,
          getHeader: () => ({ id: "omp-r4-obs-race", parentSession: null, forkTrigger: null }),
        },
      });
      await new Promise((r) => setTimeout(r, 25));
      delayObsHello = false;
      const switchDone = h.emit("session_switch", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "omp-r4-after-obs",
          getSessionFile: () => sessFile,
          getHeader: () => ({ id: "omp-r4-after-obs", parentSession: null, forkTrigger: null }),
        },
      });
      (releaseObsHello as (() => void) | null)?.();
      await Promise.all([obsStart, switchDone]);
      expect(
        observerEnds.some(
          (e) => e.observer_id === "obs-omp-rotated-55" && e.token === "tok-obs-omp-55",
        ),
      ).toBe(true);

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round5 audit fixes: original deadline across delayed observer-end (<150ms, Astra R5-H2), late-200 detach (Opus L5), required membership_epoch on ack (Astra R5-H3), and all three R5-H4 guidance recovery paths", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r5-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failAck = false;
    let failCompaction = false;
    let brokerDown = false;
    let joinedOnHello = true;
    let helloDelayMs = 0;
    let compactionDelayMs = 0;
    let stallObserverEnd = false;
    let return403OnHelloSid = "";
    let returnLate200OnHelloSid = "";
    // Honest per-session stateful mock (`Opus R6-M1`, `Opus R6-H1`): epochs advance ONLY when
    // `/record-compaction` succeeds with HTTP 200!
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const seenMarkersBySid = new Set<string>();
    const recordedCompactions: Array<{ sid: string; marker: string }> = [];
    const ackBodies: Array<Record<string, unknown>> = [];
    const sessionEnds: Array<Record<string, unknown>> = [];

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (brokerDown) {
        res.destroy();
        return;
      }
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/observer-end" && stallObserverEnd) {
          return;
        }
        if (url === "/session-end") {
          sessionEnds.push(body);
          reply(200, { ok: true });
          return;
        }
        if (url === "/hello") {
          const sendHello = () => {
            if (body.sid === return403OnHelloSid) {
              reply(403, {
                code: "peer_pid_mismatch",
                observer_id: "obs-omp-r5-stall",
                observer_token: "tok-obs-omp-r5-stall",
              });
              return;
            }
            if (body.sid === returnLate200OnHelloSid) {
              reply(200, {
                ok: true,
                conversation_id: "conv-omp-late200",
                attachment_id: "att-omp-late200",
                attachment_gen: 1,
                hook_token: "tok-omp-late200",
              });
              return;
            }
            reply(200, {
              ok: true,
              conversation_id: `conv-${String(body.sid)}`,
              attachment_id: `att-${String(body.sid)}`,
              attachment_gen: 1,
              hook_token: `tok-${String(body.sid)}`,
              ...(joinedOnHello ? { already_joined_as: "omp-r5", membership_epoch: 6 } : {}),
            });
          };
          if (helloDelayMs > 0 && (body.sid === return403OnHelloSid || body.sid === returnLate200OnHelloSid)) {
            setTimeout(sendHello, helloDelayMs);
            return;
          }
          sendHello();
        } else if (url === "/record-compaction") {
          const sendCmp = () => {
            if (failCompaction) {
              reply(503, { error: "compaction outage" });
              return;
            }
            const sid = String(body.sid ?? "");
            const marker = String(body.compaction_marker ?? "");
            const key = `${sid}:${marker}`;
            let ep = compactionEpochBySid.get(sid) ?? 0;
            let recorded = false;
            if (!seenMarkersBySid.has(key)) {
              seenMarkersBySid.add(key);
              ep += 1;
              compactionEpochBySid.set(sid, ep);
              recordedCompactions.push({ sid, marker });
              recorded = true;
            }
            reply(200, {
              ok: true,
              compaction_epoch: ep,
              membership_epoch: joinedOnHello ? 6 : 0,
              recorded,
            });
          };
          if (compactionDelayMs > 0) {
            setTimeout(sendCmp, compactionDelayMs);
            return;
          }
          sendCmp();
        } else if (url.startsWith("/guidance-check")) {
          const parsedUrl = new URL(url, "http://localhost");
          const sid = parsedUrl.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: joinedOnHello && cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: joinedOnHello ? 6 : 0,
            joined: joinedOnHello,
          });
        } else if (url === "/guidance-ack") {
          ackBodies.push(body);
          if (failAck) {
            reply(503, { error: "ack outage" });
            return;
          }
          expect(Number(body.membership_epoch)).toBeGreaterThan(0);
          const sid = String(body.sid ?? "");
          const prev = deliveredEpochBySid.get(sid) ?? 0;
          const next = Math.max(prev, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const sessA = path.join(sockDir, "omp-sessA.jsonl");
    const sessB = path.join(sockDir, "omp-sessB.jsonl");
    const sessCold = path.join(sockDir, "omp-sessCold.jsonl");
    const sessSynth = path.join(sockDir, "omp-sessSynth.jsonl");
    fs.writeFileSync(
      sessA,
      `${JSON.stringify({ type: "session", id: "omp-r5-a" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-r5-a1", timestamp: 1700011 })}\n`,
    );
    fs.writeFileSync(sessB, `${JSON.stringify({ type: "session", id: "omp-r5-b" })}\n`);
    fs.writeFileSync(
      sessCold,
      `${JSON.stringify({ type: "session", id: "omp-r5-cold" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-r5-cold1", timestamp: 1700022 })}\n`,
    );
    fs.writeFileSync(sessSynth, `${JSON.stringify({ type: "session", id: "omp-r5-synth" })}\n`);
    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });

    try {
      const h = createOmpHarness();
      registerCallyardOmpExtension(h.api);

      // 1. `Astra R5-H2`: 90ms `/hello` + `session_switch` + stalled `/observer-end` MUST stay < 150ms!
      helloDelayMs = 90;
      stallObserverEnd = true;
      return403OnHelloSid = "omp-r5-stall-sid";
      const t0 = performance.now();
      const slowStart = h.emit("session_start", {}, mkCtx("omp-r5-stall-sid", sessB));
      await new Promise((r) => setTimeout(r, 20));
      const fastSwitch = h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-b", sessB));
      await Promise.all([slowStart, fastSwitch]);
      expect(performance.now() - t0).toBeLessThan(150);
      helloDelayMs = 0;
      stallObserverEnd = false;
      return403OnHelloSid = "";

      // 2. `Opus L5`: Late 200 `/hello` after `session_switch` detaches via `/session-end`!
      helloDelayMs = 45;
      returnLate200OnHelloSid = "omp-r5-late200";
      const lateStart = h.emit("session_start", {}, mkCtx("omp-r5-late200", sessB));
      await new Promise((r) => setTimeout(r, 15));
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-b", sessB));
      await lateStart;
      expect(sessionEnds.some((e) => e.att === "att-omp-late200")).toBe(true);
      helloDelayMs = 0;
      returnLate200OnHelloSid = "";

      // 3. `Astra R5-H4` Scenario 1: Genuine compaction + failed post-splice ack + recovery -> 1 banner!
      failAck = true;
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-ackretry", sessB));
      await h.emit("session_compact");
      const c1 = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(c1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      failAck = false;
      const c2 = await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M2" }],
      });
      expect(c2).toBeUndefined();
      expect(ackBodies.every((b) => Number(b.membership_epoch) > 0)).toBe(true);

      // 4a. `Opus R6-H1` + `Opus R6-M1`: In-process switch away from `omp-r5-a` while compaction
      //     failed, then REAL `omp/19.8.14` `session_switch({ reason: "resume" })` back -> exact
      //     marker MUST be posted to `/record-compaction`, advancing epoch 0 -> 1, restoring 1 banner!
      failCompaction = true;
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-a", sessA));
      await h.emit("session_compact");
      expect(compactionEpochBySid.get("omp-r5-a") ?? 0).toBe(0);
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-b", sessB));
      failCompaction = false;
      await h.emit("session_switch", { reason: "resume" }, mkCtx("omp-r5-a", sessA));
      expect(
        recordedCompactions.some(
          (c) => c.sid === "omp-r5-a" && c.marker === "omp-tail-compact:cmp-omp-r5-a1",
        ),
      ).toBe(true);
      expect(compactionEpochBySid.get("omp-r5-a")).toBe(1);
      const cRes = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M_RESUMED" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(cRes?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);

      // 4b. `Opus R6-H1` + `Opus R6-M1`: Cold restart `--resume` on a FRESH extension instance
      //     using REAL `omp/19.8.14` `{}` `session_start` (NO `reason` field!) -> MUST rebuild
      //     tail compaction marker from disk, post it, advance epoch 0 -> 1, and restore 1 banner!
      const hCold = createOmpHarness();
      registerCallyardOmpExtension(hCold.api);
      await hCold.emit("session_start", {}, mkCtx("omp-r5-cold", sessCold));
      expect(
        recordedCompactions.some(
          (c) => c.sid === "omp-r5-cold" && c.marker === "omp-tail-compact:cmp-omp-r5-cold1",
        ),
      ).toBe(true);
      expect(compactionEpochBySid.get("omp-r5-cold")).toBe(1);
      const cCold = (await hCold.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M_COLD" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(cCold?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hCold.emit("session_shutdown", { reason: "exit" });

      // 4c. Synthesized fallback marker (no `compaction` line in JSONL yet) survives switch-away + return!
      failCompaction = true;
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-synth", sessSynth));
      await h.emit("session_compact");
      expect(compactionEpochBySid.get("omp-r5-synth") ?? 0).toBe(0);
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-b", sessB));
      failCompaction = false;
      await h.emit("session_switch", { reason: "resume" }, mkCtx("omp-r5-synth", sessSynth));
      expect(
        recordedCompactions.some(
          (c) => c.sid === "omp-r5-synth" && c.marker.startsWith("omp-compact-omp-r5-synth-"),
        ),
      ).toBe(true);
      const cSynth = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M_SYNTH" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(cSynth?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);

      // 4d. `Opus R6-L3`: Overlapping concurrent flushes NEVER drop a second queued marker!
      compactionDelayMs = 25;
      await h.emit("session_switch", { reason: "new" }, mkCtx("omp-r5-conc", sessB));
      await Promise.all([h.emit("session_compact"), h.emit("session_compact")]);
      compactionDelayMs = 0;
      const concCount = recordedCompactions.filter((c) => c.sid === "omp-r5-conc").length;
      expect(concCount).toBe(2);

      // 5. `Astra R5-H4` Scenario 3: Unjoined reconnect + outage + compaction -> 0 unwanted banners!
      joinedOnHello = false;
      await h.emit("session_start", {}, mkCtx("omp-r5-unjoined-reconn", sessB));
      brokerDown = true;
      await h.emit("session_compact");
      const unwanted = await h.emit("context", {
        messages: [{ role: "user", content: "ordinary prompt after unjoined reconnect" }],
      });
      expect(unwanted).toBeUndefined();

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round7 audit fixes: session_branch fork isolation & runtime-SID divergence fail-closed (Opus F1), >64 KiB compaction recovery + reload (R7-H1), cross-session delayed ack isolation (R7-H2), failed-ack Mail #2 no-duplicate guidance (R7-H3), exclusive flush lock under 503 (R7-M1), literal hasUI===true, and O_NOFOLLOW hygiene", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r7-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const symLinkDir = path.join(os.tmpdir(), `cy-omp-r7-sym-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
    fs.symlinkSync(sockDir, symLinkDir);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failFirstCompactionOnce = false;
    let compactionDelayMs = 0;
    let failAck = false;
    let delayAckMs = 0;
    const hellos: Array<Record<string, unknown>> = [];
    const sessionEnds: Array<Record<string, unknown>> = [];
    const authorizeCalls: Array<Record<string, unknown>> = [];
    const deliveryAcks: Array<Record<string, unknown>> = [];
    const streamsBySid = new Map<string, http.ServerResponse>();
    const lastMarkerBySid = new Map<string, string>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const recordedOrderBySid = new Map<string, string[]>();

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        const u = new URL(url, "http://localhost");
        const sid = u.searchParams.get("sid") || "";
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        streamsBySid.set(sid, res);
        res.on("close", () => {
          if (streamsBySid.get(sid) === res) streamsBySid.delete(sid);
        });
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          hellos.push(body);
          const sid = String(body.sid ?? "");
          const isBranch = body.start_source === "fork";
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${hellos.length}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}-${hellos.length}`,
            ...(isBranch ? {} : { already_joined_as: "omp-r7", membership_epoch: 6 }),
          });
        } else if (url === "/session-end") {
          sessionEnds.push(body);
          reply(200, { ok: true });
        } else if (url === "/authorize-call") {
          authorizeCalls.push(body);
          reply(200, { ok: true, ticket: `tix-${String(body.sid)}` });
        } else if (url === "/ack") {
          deliveryAcks.push(body);
          reply(200, { ok: true });
        } else if (url === "/record-compaction") {
          const sendCmp = () => {
            if (failFirstCompactionOnce) {
              failFirstCompactionOnce = false;
              reply(503, { error: "first-503" });
              return;
            }
            const sid = String(body.sid ?? "");
            const marker = String(body.compaction_marker ?? "");
            const prevMarker = lastMarkerBySid.get(sid);
            let ep = compactionEpochBySid.get(sid) ?? 0;
            let recorded = false;
            if (prevMarker !== marker) {
              lastMarkerBySid.set(sid, marker);
              ep += 1;
              compactionEpochBySid.set(sid, ep);
              const arr = recordedOrderBySid.get(sid) ?? [];
              arr.push(marker);
              recordedOrderBySid.set(sid, arr);
              recorded = true;
            }
            reply(200, {
              ok: true,
              compaction_epoch: ep,
              membership_epoch: 6,
              recorded,
            });
          };
          if (compactionDelayMs > 0) setTimeout(sendCmp, compactionDelayMs);
          else sendCmp();
        } else if (url.startsWith("/guidance-check")) {
          const parsedUrl = new URL(url, "http://localhost");
          const sid = parsedUrl.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 6,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const ep = Number(body.epoch ?? 0);
          // Capture `shouldFail` synchronously on request arrival (`Astra R8-H3`).
          const shouldFail = failAck;
          const finishAck = () => {
            if (shouldFail) {
              reply(503, { error: "ack-503" });
              return;
            }
            const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, ep);
            deliveredEpochBySid.set(sid, next);
            reply(200, { ok: true, guidance_delivered_epoch: next });
          };
          if (delayAckMs > 0) setTimeout(finishAck, delayAckMs);
          else finishAck();
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const sessParent = path.join(sockDir, "omp-r7-parent.jsonl");
    const sessBranch = path.join(sockDir, "omp-r7-branch.jsonl");
    const sessDeep = path.join(sockDir, "omp-r7-deep.jsonl");
    const sessPlain = path.join(sockDir, "omp-r7-plain.jsonl");
    fs.writeFileSync(sessParent, `${JSON.stringify({ type: "session", id: "omp-r7-parent" })}\n`);
    fs.writeFileSync(
      sessBranch,
      `${JSON.stringify({ type: "session", id: "omp-r7-branch", parentSession: sessParent })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-inherited-branch", timestamp: 1700800 })}\n`,
    );
    const padLine = `${JSON.stringify({ type: "message", role: "assistant", content: "y".repeat(1000) })}\n`;
    fs.writeFileSync(
      sessDeep,
      `${JSON.stringify({ type: "session", id: "omp-r7-deep" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-omp-deep-80k", timestamp: 1700888 })}\n` +
        padLine.repeat(80),
    );
    fs.writeFileSync(sessPlain, `${JSON.stringify({ type: "session", id: "omp-r7-plain" })}\n`);
    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });

    try {
      // 0. `ADR-0005/0008`: symlinked parent dir MUST be rejected via O_NOFOLLOW + fstat!
      expect(verifySocketHygiene(path.join(symLinkDir, "plugin.sock")).ok).toBe(false);

      // 1a. `Opus F1` (BLOCKING): `session_branch` detaches parent via `/session-end(reason="fork")`,
      //     registers branch with `start_source="fork"`, `derived_from_session_id=null`, ZERO tail
      //     compaction rebuild, and NEVER authorizes under parent's identity!
      const hBranch = createOmpHarness();
      registerCallyardOmpExtension(hBranch.api);
      await hBranch.emit("session_start", {}, mkCtx("omp-r7-parent", sessParent));
      await hBranch.emit(
        "session_branch",
        { previousSessionFile: sessParent },
        {
          hasUI: true,
          mode: "tui",
          cwd: sockDir,
          sessionManager: {
            getSessionId: () => "omp-r7-branch",
            getSessionFile: () => sessBranch,
            getHeader: () => ({
              id: "omp-r7-branch",
              parentSession: sessParent,
              forkTrigger: null,
            }),
          },
        },
      );
      expect(sessionEnds.some((e) => e.sid === "omp-r7-parent" && e.reason === "fork")).toBe(true);
      const branchHello = hellos.find((h) => h.sid === "omp-r7-branch");
      expect(branchHello).toBeDefined();
      expect(branchHello?.start_source).toBe("fork");
      expect(branchHello?.derived_from_session_id).toBeNull();
      expect(recordedOrderBySid.get("omp-r7-branch")).toBeUndefined();
      // Tool call on branch MUST authorize as `omp-r7-branch`, NEVER `omp-r7-parent`!
      const tcEv = {
        toolName: "bash",
        toolCallId: "tc-branch-1",
        input: { command: "callyard send @bob hi" },
      };
      await hBranch.emit("tool_call", tcEv, mkCtx("omp-r7-branch", sessBranch));
      expect(authorizeCalls.some((c) => c.sid === "omp-r7-branch")).toBe(true);
      expect(authorizeCalls.some((c) => c.sid === "omp-r7-parent")).toBe(false);
      await hBranch.emit("session_shutdown", { reason: "exit" });

      // 1b. `Opus F1` defense-in-depth: even if `sessionManager.getSessionId()` mutates silently
      //     WITHOUT emitting `session_branch`, `tool_call`, mail injection, and `context` ALL fail closed!
      let liveSid = "omp-r7-live-parent";
      const mutCtx: OmpRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => liveSid,
          getSessionFile: () => sessParent,
          getHeader: () => ({ id: liveSid, parentSession: null, forkTrigger: null }),
        },
      };
      const hMut = createOmpHarness();
      registerCallyardOmpExtension(hMut.api);
      await hMut.emit("session_start", {}, mutCtx);
      await new Promise((r) => setTimeout(r, 30));
      // Silently diverge runtime session ID without firing any event!
      liveSid = "omp-r7-unannounced-fork";
      const authBefore = authorizeCalls.length;
      const blockedTc = (await hMut.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-mut-1", input: { command: "callyard send @bob spoof" } },
        mutCtx,
      )) as { block?: boolean; reason?: string };
      expect(blockedTc?.block).toBe(true);
      expect(authorizeCalls.length).toBe(authBefore);
      const sentBefore = hMut.sentMessages.length;
      streamsBySid.get("omp-r7-live-parent")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-omp-mut-1",
          attempt_id: "att-omp-mut-1",
          short_id: "m1x",
          text: "callyard @op #m1x type 1: must NOT leak into fork",
          envelope_sha256: "f".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(hMut.sentMessages.length).toBe(sentBefore);
      expect(
        deliveryAcks.some(
          (a) =>
            a.delivery_id === "dlv-omp-mut-1" &&
            a.ok === false &&
            a.submit_rejected_before_enqueue === true &&
            a.error === "runtime_session_id_mismatch",
        ),
      ).toBe(true);
      await hMut.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R7-H1`: >64 KiB (80 KiB) persisted compaction recovered on cold `--resume`!
      const hDeep = createOmpHarness();
      registerCallyardOmpExtension(hDeep.api);
      await hDeep.emit("session_start", {}, mkCtx("omp-r7-deep", sessDeep));
      expect(recordedOrderBySid.get("omp-r7-deep")).toEqual(["omp-tail-compact:cmp-omp-deep-80k"]);
      expect(compactionEpochBySid.get("omp-r7-deep")).toBe(1);
      const deepCtx = (await hDeep.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_DEEP_80K" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(deepCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hDeep.emit("session_shutdown", { reason: "exit" });

      // 3. `Astra R7-H2`: delayed `/guidance-ack` failure from Session A after switching to Session B
      //    MUST NOT suppress Session B's guidance!
      const hFlow = createOmpHarness();
      registerCallyardOmpExtension(hFlow.api);
      await hFlow.emit("session_switch", { reason: "new" }, mkCtx("omp-r7-A", sessPlain));
      await hFlow.emit("session_compact");
      failAck = true;
      delayAckMs = 60;
      const ctxAPromise = hFlow.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_A_1" }],
      });
      await new Promise((r) => setTimeout(r, 15));
      failAck = false;
      delayAckMs = 0;
      await hFlow.emit("session_switch", { reason: "new" }, mkCtx("omp-r7-B", sessPlain));
      await hFlow.emit("session_compact");
      await ctxAPromise;
      await new Promise((r) => setTimeout(r, 70));
      expect(deliveredEpochBySid.get("omp-r7-A") ?? 0).toBe(0);
      expect(deliveredEpochBySid.get("omp-r7-B") ?? 0).toBe(0);
      const ctxB = (await hFlow.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_B_1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(ctxB?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("omp-r7-B")).toBe(1);

      // 4. `Astra R7-H3`: Mail #1 splices guidance + `/guidance-ack` fails 503 -> broker recovers ->
      //    Mail #2 event arrives with `restore_guidance: true` -> ZERO duplicate banner!
      await hFlow.emit("session_switch", { reason: "new" }, mkCtx("omp-r7-nodup", sessPlain));
      await hFlow.emit("session_compact");
      failAck = true;
      const m1Ctx = (await hFlow.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_NODUP_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(m1Ctx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("omp-r7-nodup") ?? 0).toBe(0);

      failAck = false;
      await new Promise((r) => setTimeout(r, 30));
      streamsBySid.get("omp-r7-nodup")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-omp-r7-m2",
          attempt_id: "att-omp-r7-m2",
          short_id: "o7m2",
          text: "callyard @op #o7m2 type 1: mail 2 after ack fail",
          envelope_sha256: "d".repeat(64),
          restore_guidance: true,
          compaction_epoch: 1,
          membership_epoch: 6,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 40));
      const m2Ctx = (await hFlow.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_NODUP_M2" }],
      })) as { messages?: Array<{ customType?: string }> } | undefined;
      expect(m2Ctx?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      expect(deliveredEpochBySid.get("omp-r7-nodup")).toBe(1);

      // 5. `Astra R7-M1`: exclusive flush ownership under initial 503 + concurrent waiters -> epoch 2!
      await hFlow.emit("session_switch", { reason: "new" }, mkCtx("omp-r7-lock", sessPlain));
      failFirstCompactionOnce = true;
      compactionDelayMs = 20;
      await Promise.all([
        hFlow.emit("session_compact"),
        hFlow.emit("session_compact"),
        hFlow.emit("context", { messages: [{ role: "user", content: "hi" }] }),
      ]);
      compactionDelayMs = 0;
      await hFlow.emit("context", { messages: [{ role: "user", content: "hi2" }] });
      expect(compactionEpochBySid.get("omp-r7-lock")).toBe(2);
      expect((recordedOrderBySid.get("omp-r7-lock") ?? []).length).toBe(2);

      // 6. Strict literal `hasUI === true`: string `"false"` rejected!
      const hBadUi = createOmpHarness();
      registerCallyardOmpExtension(hBadUi.api);
      await hBadUi.emit("session_start", {}, {
        hasUI: "false" as unknown as boolean,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "omp-r7-badui",
          getSessionFile: () => sessPlain,
          getHeader: () => ({ id: "omp-r7-badui", parentSession: null, forkTrigger: null }),
        },
      });
      expect(hellos.some((h) => h.sid === "omp-r7-badui")).toBe(false);

      await hFlow.emit("session_shutdown", { reason: "exit" });
      await hBadUi.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(symLinkDir, { force: true });
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round8 audit fixes: C1/C2/retry-C1 preserves original marker epoch (R8-H1), 640 KiB oversized compaction live + resume (R8-H2), and rapid A->B->A delayed ack + continuing outage yes,no,no (R8-H3)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r8-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failCompaction = false;
    let dropFirstCompactionReply = false;
    let failAck = false;
    let delayAckMs = 0;
    const markerEpochMap = new Map<string, number>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r8",
            membership_epoch: 6,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const marker = String(body.compaction_marker ?? "");
          if (failCompaction) {
            reply(503, { error: "compaction-503" });
            return;
          }
          const key = `${sid}:6:${marker}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            recorded = true;
          }
          if (dropFirstCompactionReply) {
            dropFirstCompactionReply = false;
            res.destroy();
            return;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: 6,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const parsedUrl = new URL(url, "http://localhost");
          const sid = parsedUrl.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 6,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const ep = Number(body.epoch ?? 0);
          const shouldFail = failAck;
          const finish = () => {
            if (shouldFail) {
              reply(503, { error: "ack-503" });
              return;
            }
            const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, ep);
            deliveredEpochBySid.set(sid, next);
            reply(200, { ok: true, guidance_delivered_epoch: next });
          };
          if (delayAckMs > 0) setTimeout(finish, delayAckMs);
          else finish();
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });

    try {
      // 1. `Astra R8-H1`: C1 commits (response lost, locally guided) -> C2 commits (epoch 2) ->
      //    retry C1 returns original epoch 1 -> Mail #1 after C2 STILL gets guidance!
      const sH1 = path.join(sockDir, "omp-r8-h1.jsonl");
      fs.writeFileSync(
        sH1,
        `${JSON.stringify({ type: "session", id: "omp-r8-h1" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "omp-c1", timestamp: 1702001 })}\n`,
      );
      const h1 = createOmpHarness();
      registerCallyardOmpExtension(h1.api);
      await h1.emit("session_switch", { reason: "new" }, mkCtx("omp-r8-h1", sH1));
      dropFirstCompactionReply = true;
      await h1.emit("session_compact");
      // Keep `/record-compaction` failing during Mail #1 so C1's retry genuinely lands AFTER
      // C2 commits on the broker (`Astra R9` test-ordering check)!
      failCompaction = true;
      const g1 = (await h1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_C1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(g1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h1.emit("session_shutdown", { reason: "reload" });

      compactionEpochBySid.set("omp-r8-h1", 2);
      markerEpochMap.set("omp-r8-h1:6:omp-tail-compact:omp-c2", 2);
      fs.appendFileSync(
        sH1,
        `${JSON.stringify({ type: "compaction", id: "omp-c2", timestamp: 1702002 })}\n`,
      );
      failCompaction = false;

      const h1b = createOmpHarness();
      registerCallyardOmpExtension(h1b.api);
      await h1b.emit("session_start", {}, mkCtx("omp-r8-h1", sH1));
      expect(compactionEpochBySid.get("omp-r8-h1")).toBe(2);
      expect(deliveredEpochBySid.get("omp-r8-h1")).toBe(1);
      const g2 = (await h1b.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_C2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(g2?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("omp-r8-h1")).toBe(2);
      await h1b.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R8-H2`: 640 KiB oversized compaction C2 live + cold resume!
      const sH2 = path.join(sockDir, "omp-r8-h2.jsonl");
      fs.writeFileSync(
        sH2,
        `${JSON.stringify({ type: "session", id: "omp-r8-h2" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "omp-small-1", summary: "s".repeat(1024) })}\n`,
      );
      const h2 = createOmpHarness();
      registerCallyardOmpExtension(h2.api);
      await h2.emit("session_switch", { reason: "new" }, mkCtx("omp-r8-h2", sH2));
      await h2.emit("session_compact");
      await h2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H2_M1" }],
      });
      expect(deliveredEpochBySid.get("omp-r8-h2")).toBe(1);
      fs.appendFileSync(
        sH2,
        `${JSON.stringify({ type: "compaction", id: "omp-huge-640k", summary: "H".repeat(640 * 1024) })}\n`,
      );
      await h2.emit("session_compact");
      expect(compactionEpochBySid.get("omp-r8-h2")).toBe(2);
      const h2Ctx = (await h2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H2_M2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(h2Ctx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h2.emit("session_shutdown", { reason: "exit" });

      // 3a. `Astra R8-H3` Rapid A -> B -> A replacement delayed ack retry!
      const sA = path.join(sockDir, "omp-r8-aba-a.jsonl");
      const sB = path.join(sockDir, "omp-r8-aba-b.jsonl");
      fs.writeFileSync(sA, `${JSON.stringify({ type: "session", id: "omp-r8-aba-A" })}\n`);
      fs.writeFileSync(sB, `${JSON.stringify({ type: "session", id: "omp-r8-aba-B" })}\n`);
      const hA1 = createOmpHarness();
      registerCallyardOmpExtension(hA1.api);
      await hA1.emit("session_switch", { reason: "new" }, mkCtx("omp-r8-aba-A", sA));
      await hA1.emit("session_compact");
      failAck = true;
      delayAckMs = 70;
      const delayedP = hA1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ABA_M1" }],
      });
      await new Promise((r) => setTimeout(r, 15));
      await hA1.emit("session_shutdown", { reason: "new" });
      failAck = false;
      delayAckMs = 0;
      const hB = createOmpHarness();
      registerCallyardOmpExtension(hB.api);
      await hB.emit("session_switch", { reason: "new" }, mkCtx("omp-r8-aba-B", sB));
      await hB.emit("session_shutdown", { reason: "resume" });
      const hA2 = createOmpHarness();
      registerCallyardOmpExtension(hA2.api);
      await hA2.emit("session_switch", { reason: "resume" }, mkCtx("omp-r8-aba-A", sA));
      await delayedP;
      await new Promise((r) => setTimeout(r, 75));
      expect(deliveredEpochBySid.get("omp-r8-aba-A") ?? 0).toBe(0);
      await hA2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ABA_M2" }],
      });
      expect(deliveredEpochBySid.get("omp-r8-aba-A")).toBe(1);
      await hA2.emit("session_shutdown", { reason: "exit" });

      // 3b. `Astra R8-H3` Continuing recording outage across replacement -> `yes, no, no`!
      const sOut = path.join(sockDir, "omp-r8-outage.jsonl");
      fs.writeFileSync(sOut, `${JSON.stringify({ type: "session", id: "omp-r8-outage" })}\n`);
      failCompaction = true;
      const hOut1 = createOmpHarness();
      registerCallyardOmpExtension(hOut1.api);
      await hOut1.emit("session_switch", { reason: "new" }, mkCtx("omp-r8-outage", sOut));
      await hOut1.emit("session_compact");
      const outM1 = (await hOut1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_OUT_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(outM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hOut1.emit("session_shutdown", { reason: "reload" });

      const hOut2 = createOmpHarness();
      registerCallyardOmpExtension(hOut2.api);
      await hOut2.emit("session_switch", { reason: "resume" }, mkCtx("omp-r8-outage", sOut));
      const outM2 = await hOut2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_OUT_M2" }],
      });
      expect((outM2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      failCompaction = false;
      const outM3 = await hOut2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_OUT_M3" }],
      });
      expect((outM3 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      expect(compactionEpochBySid.get("omp-r8-outage")).toBe(1);
      expect(deliveredEpochBySid.get("omp-r8-outage")).toBe(1);
      await hOut2.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round9 audit fixes: all 9 chunk-boundary splits + mid-line/incomplete cold resume (Astra R9-H1), broker-directed reload dedupe + C2 separation (Astra R9-H2), and tool_result runtimeSidMatches before state mutation (Astra R9-M4)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r9-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let dropNextCompactionReply = false;
    let failCompaction = false;
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const markerEpochMap = new Map<string, number>();
    const reportStateCalls: Array<Record<string, unknown>> = [];

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r9",
            membership_epoch: 1,
          });
        } else if (url === "/authorize-call") {
          reply(200, { ok: true, ticket: `tix-${String(body.tool_use_id ?? "x")}` });
        } else if (url === "/report-state") {
          reportStateCalls.push(body);
          reply(200, { ok: true });
        } else if (url === "/record-compaction") {
          if (failCompaction) {
            reply(503, { error: "cmp-503" });
            return;
          }
          const sid = String(body.sid ?? "");
          const mk = String(body.compaction_marker ?? "");
          const key = `${sid}:1:${mk}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            recorded = true;
          }
          if (dropNextCompactionReply) {
            dropNextCompactionReply = false;
            res.destroy();
            return;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: 1,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });

    try {
      // 1a. `Astra R9-H1`: Sweep ALL 9 internal byte boundaries of `"compaction"` across 64 KiB
      //     reverse chunks (including exact Astra length 655329)!
      const c1Header =
        `${JSON.stringify({ type: "session", id: "omp-r9-split" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`;
      for (let delta = -1; delta <= 10; delta += 1) {
        const sSplit = path.join(sockDir, `omp-r9-split-${delta + 2}.jsonl`);
        const c2Line = `${JSON.stringify({
          type: "compaction",
          id: "C2",
          summary: "x".repeat(655329 + delta),
        })}\n`;
        fs.writeFileSync(sSplit, c1Header + c2Line);
        const scan = scanLatestCompactionFromTail(sSplit, performance.now() + 500);
        expect(scan.incomplete).toBe(false);
        expect(scan.marker).toBe("omp-tail-compact:C2");
      }

      // 1b. `Astra R9-H1`: Mid-line oversized C2 outside both 4 KiB head & tail edges on cold resume
      //     + trailing oversized non-compaction message with nested `"type":"compaction"`.
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      const sMid = path.join(sockDir, "omp-r9-mid.jsonl");
      const pad350k = "M".repeat(350 * 1024);
      fs.writeFileSync(
        sMid,
        `${JSON.stringify({ type: "session", id: "omp-r9-mid" })}\n` +
          `${JSON.stringify({ prefix: pad350k, type: "compaction", id: "OMP-C2-mid", suffix: pad350k })}\n` +
          `${JSON.stringify({ type: "message", content: `{"type":"compaction"} ${pad350k}${pad350k}` })}\n`,
      );
      const hMid = createOmpHarness();
      registerCallyardOmpExtension(hMid.api);
      await hMid.emit("session_start", {}, mkCtx("omp-r9-mid", sMid));
      expect(compactionEpochBySid.get("omp-r9-mid")).toBe(1);
      const midM1 = (await hMid.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_MID_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(midM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hMid.emit("session_shutdown", { reason: "exit" });

      // 1c. `Astra R9-H1`: Incomplete cold resume (corrupt oversized compaction line) MUST NOT be
      //     silently discarded -> records deterministic marker & restores guidance on Mail #1!
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      const sInc = path.join(sockDir, "omp-r9-inc.jsonl");
      fs.writeFileSync(
        sInc,
        `${JSON.stringify({ type: "session", id: "omp-r9-inc" })}\n` +
          `{"type":"compaction","id":"OMP-C2-trunc","summary":"${"T".repeat(600 * 1024)}\n`,
      );
      const hInc = createOmpHarness();
      registerCallyardOmpExtension(hInc.api);
      await hInc.emit("session_start", {}, mkCtx("omp-r9-inc", sInc));
      expect(compactionEpochBySid.get("omp-r9-inc")).toBe(1);
      const incM1 = (await hInc.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_INC_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(incM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hInc.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R9-H2`: Broker-directed guidance + reload under 503 -> `yes, no, no`, followed
      //    by newer C2 -> `yes, no`!
      const sH2 = path.join(sockDir, "omp-r9-h2.jsonl");
      fs.writeFileSync(
        sH2,
        `${JSON.stringify({ type: "session", id: "omp-r9-h2" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "omp-r9-c1", summary: "s1" })}\n`,
      );
      const hR9a = createOmpHarness();
      registerCallyardOmpExtension(hR9a.api);
      await hR9a.emit("session_switch", { reason: "new" }, mkCtx("omp-r9-h2", sH2));
      dropNextCompactionReply = true;
      await hR9a.emit("session_compact");
      failCompaction = true;
      const r9M1 = (await hR9a.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R9_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(r9M1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("omp-r9-h2")).toBe(1);
      await hR9a.emit("session_shutdown", { reason: "reload" });

      const hR9b = createOmpHarness();
      registerCallyardOmpExtension(hR9b.api);
      await hR9b.emit("session_switch", { reason: "resume" }, mkCtx("omp-r9-h2", sH2));
      const r9M2 = await hR9b.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R9_M2" }],
      });
      expect(
        (r9M2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      // Now C2 occurs -> reload under 503 -> Mail #3 MUST receive guidance!
      fs.appendFileSync(
        sH2,
        `${JSON.stringify({ type: "compaction", id: "omp-r9-c2", summary: "s2" })}\n`,
      );
      await hR9b.emit("session_compact");
      await hR9b.emit("session_shutdown", { reason: "reload" });
      const hR9c = createOmpHarness();
      registerCallyardOmpExtension(hR9c.api);
      await hR9c.emit("session_switch", { reason: "resume" }, mkCtx("omp-r9-h2", sH2));
      const r9M3 = (await hR9c.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R9_M3_C2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(r9M3?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      failCompaction = false;
      const r9M4 = await hR9c.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R9_M4_DONE" }],
      });
      expect(
        (r9M4 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      expect(compactionEpochBySid.get("omp-r9-h2")).toBe(2);
      expect(deliveredEpochBySid.get("omp-r9-h2")).toBe(2);
      await hR9c.emit("session_shutdown", { reason: "exit" });

      // 3. `Astra R9-M4`: Mismatched-session `tool_result` MUST NOT delete `authorizedCalls` or
      //    clear membership before validating `runtimeSidMatches`; legitimate `tool_result` right
      //    afterward STILL correlates exactly once!
      const sM4 = path.join(sockDir, "omp-r9-m4.jsonl");
      fs.writeFileSync(sM4, `${JSON.stringify({ type: "session", id: "omp-r9-m4" })}\n`);
      const hM4 = createOmpHarness();
      registerCallyardOmpExtension(hM4.api);
      const rootCtx = mkCtx("omp-r9-m4", sM4);
      const foreignCtx = mkCtx("omp-r9-foreign", sM4);
      await hM4.emit("session_switch", { reason: "new" }, rootCtx);
      await hM4.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-m4-1", input: { command: "callyard leave" } },
        rootCtx,
      );
      const beforeCalls = reportStateCalls.length;
      // Mismatched session delivers `tool_result` first -> MUST be completely ignored!
      await hM4.emit("tool_result", { toolCallId: "tc-m4-1", isError: false }, foreignCtx);
      expect(reportStateCalls.length).toBe(beforeCalls);
      // Legitimate session delivers `tool_result` -> MUST still correlate exactly once!
      await hM4.emit("tool_result", { toolCallId: "tc-m4-1", isError: false }, rootCtx);
      expect(reportStateCalls.length).toBe(beforeCalls + 1);
      expect(reportStateCalls[beforeCalls]?.tool_use_id).toBe("tc-m4-1");
      await hM4.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round10 audit fixes: deadline expiry inside every chunk of 200 KiB & 655,329-byte C2 resumes via context with 0 losses (Opus R10-M1) and zero false-trigger or unstable marker (Opus R10-L1)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r10-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const markerEpochMap = new Map<string, number>();

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r10",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mk = String(body.compaction_marker ?? "");
          const key = `${sid}:1:${mk}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            recorded = true;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: 1,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });

    const origReadSync = fs.readSync;
    const origNow = performance.now.bind(performance);
    let readHits = 0;
    let stallAfterReads = 0;
    let fakeTimeShiftMs = 0;

    try {
      const s200 = path.join(sockDir, "omp-r10-200k.jsonl");
      fs.writeFileSync(
        s200,
        `${JSON.stringify({ type: "session", id: "omp-r10-200k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-200k", summary: "A".repeat(200 * 1024) })}\n`,
      );
      const s655 = path.join(sockDir, "omp-r10-655k.jsonl");
      fs.writeFileSync(
        s655,
        `${JSON.stringify({ type: "session", id: "omp-r10-655k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-655k", summary: "x".repeat(655329) })}\n`,
      );

      (performance as { now: () => number }).now = () => origNow() + fakeTimeShiftMs;
      (fs as { readSync: typeof fs.readSync }).readSync = ((
        fd: number,
        buffer: NodeJS.ArrayBufferView,
        offset: number,
        length: number,
        position: fs.ReadPosition | null,
      ) => {
        const n = origReadSync(fd, buffer, offset, length, position);
        if (stallAfterReads > 0) {
          readHits += 1;
          if (readHits >= stallAfterReads) {
            fakeTimeShiftMs += 50;
          }
        }
        return n;
      }) as typeof fs.readSync;

      for (const [label, sfile, expectedId, maxReads] of [
        ["200k", s200, "C2-200k", 4],
        ["655k", s655, "C2-655k", 10],
      ] as const) {
        for (let k = 1; k <= maxReads; k += 1) {
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = k;
          const scan1 = scanLatestCompactionFromTail(sfile, performance.now() + 30);
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          if (scan1.incomplete) {
            expect(scan1.incompleteKind).toBe("deadline");
            expect(typeof scan1.resumeCursor).toBe("number");
            const scan2 = scanLatestCompactionFromTail(
              sfile,
              performance.now() + 500,
              scan1.resumeCursor,
            );
            expect(scan2.incomplete).toBe(false);
            expect(scan2.marker).toBe(`omp-tail-compact:${expectedId}`);
          } else {
            expect(scan1.marker).toBe(`omp-tail-compact:${expectedId}`);
          }
        }

        for (const stallAt of label === "200k" ? [1, 2, 3, 4] : [1, 5, 8]) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.omp.processCompactionState.v1")
          ];
          const sid = `omp-r10-${label}-s${stallAt}`;
          compactionEpochBySid.set(sid, 1);
          deliveredEpochBySid.set(sid, 1);
          markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

          const h = createOmpHarness();
          registerCallyardOmpExtension(h.api);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = stallAt;
          await h.emit("session_start", {}, mkCtx(sid, sfile));
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;

          const m1 = (await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R10_M1" }],
          })) as { messages?: Array<{ customType?: string }> };
          expect(m1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
          expect(compactionEpochBySid.get(sid)).toBe(2);
          expect(deliveredEpochBySid.get(sid)).toBe(2);

          const m2 = await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R10_M2" }],
          });
          expect(
            (m2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
              (m) => m.customType === "callyard-guidance",
            ) ?? false,
          ).toBe(false);
          await h.emit("session_shutdown", { reason: "exit" });

          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.omp.processCompactionState.v1")
          ];
          const hClean = createOmpHarness();
          registerCallyardOmpExtension(hClean.api);
          await hClean.emit("session_start", {}, mkCtx(sid, sfile));
          const m3 = await hClean.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R10_M3" }],
          });
          expect(
            (m3 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
              (m) => m.customType === "callyard-guidance",
            ) ?? false,
          ).toBe(false);
          expect(compactionEpochBySid.get(sid)).toBe(2);
          await hClean.emit("session_shutdown", { reason: "exit" });
        }
      }

      const sOrd = path.join(sockDir, "omp-r10-ordinary.jsonl");
      fs.writeFileSync(
        sOrd,
        `${JSON.stringify({ type: "session", id: "omp-r10-ord" })}\n` +
          `${JSON.stringify({ type: "message", text: `discussing compaction ${"Z".repeat(650 * 1024)}` })}\n`,
      );
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      const hOrd = createOmpHarness();
      registerCallyardOmpExtension(hOrd.api);
      readHits = 0;
      fakeTimeShiftMs = 0;
      stallAfterReads = 5;
      await hOrd.emit("session_start", {}, mkCtx("omp-r10-ord", sOrd));
      stallAfterReads = 0;
      fakeTimeShiftMs = 0;
      const ordM1 = await hOrd.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ORD_M1" }],
      });
      expect(
        (ordM1 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      expect(compactionEpochBySid.get("omp-r10-ord") ?? 0).toBe(0);
      await hOrd.emit("session_shutdown", { reason: "exit" });
    } finally {
      (fs as { readSync: typeof fs.readSync }).readSync = origReadSync;
      (performance as { now: () => number }).now = origNow;
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round11 audit fixes: full 22-read paired-stall matrix + 8 MiB ordinary real-budget check (R11-H1), live session_compact deadline single-epoch dedup (R11-H2), and 530 KiB truncated compaction fail-closed (R11-M1)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r11-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const markerEpochMap = new Map<string, number>();
    const activeStreams = new Set<http.ServerResponse>();

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        activeStreams.add(res);
        res.on("close", () => activeStreams.delete(res));
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r11",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mk = String(body.compaction_marker ?? "");
          const key = `${sid}:1:${mk}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            recorded = true;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: 1,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });
    const hasGuid = (res: unknown): boolean =>
      (res as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
        (m) => m.customType === "callyard-guidance",
      ) ?? false;

    const origReadSync = fs.readSync;
    const origNow = performance.now.bind(performance);
    let readHits = 0;
    let stallAfterReads = 0;
    let fakeTimeShiftMs = 0;

    try {
      // 1. `Astra R11-M1`: 530 KiB truncated compaction (above 512 KiB carry threshold, reaches
      //    offset 0 before `oversizedActive`) MUST fail closed as `corrupt` both standalone AND
      //    after acknowledged C1, restoring guidance on cold resume!
      const s530Only = path.join(sockDir, "omp-r11-530k-only.jsonl");
      fs.writeFileSync(
        s530Only,
        `${JSON.stringify({ type: "session", id: "omp-r11-530-only" })}\n` +
          `{"type":"compaction","id":"OMP-C2-530k-trunc","summary":"${"T".repeat(530 * 1024)}\n`,
      );
      const scan530Only = scanLatestCompactionFromTail(s530Only, origNow() + 500);
      expect(scan530Only.incomplete).toBe(true);
      expect(scan530Only.incompleteKind).toBe("corrupt");
      expect(scan530Only.sawCandidate).toBe(true);

      const s530AfterC1 = path.join(sockDir, "omp-r11-530k-c1.jsonl");
      fs.writeFileSync(
        s530AfterC1,
        `${JSON.stringify({ type: "session", id: "omp-r11-530-c1" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `{"type":"compaction","id":"OMP-C2-530k-trunc","summary":"${"T".repeat(530 * 1024)}\n`,
      );
      const scan530C1 = scanLatestCompactionFromTail(s530AfterC1, origNow() + 500);
      expect(scan530C1.incomplete).toBe(true);
      expect(scan530C1.incompleteKind).toBe("corrupt");
      expect(scan530C1.sawCandidate).toBe(true);

      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      compactionEpochBySid.set("omp-r11-530-c1", 1);
      deliveredEpochBySid.set("omp-r11-530-c1", 1);
      markerEpochMap.set("omp-r11-530-c1:1:omp-tail-compact:C1", 1);
      const h530 = createOmpHarness();
      registerCallyardOmpExtension(h530.api);
      await h530.emit("session_start", {}, mkCtx("omp-r11-530-c1", s530AfterC1));
      const m530_1 = await h530.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R11_530_M1" }],
      });
      const m530_2 = await h530.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R11_530_M2" }],
      });
      expect(hasGuid(m530_1)).toBe(true);
      expect(hasGuid(m530_2)).toBe(false);
      expect(compactionEpochBySid.get("omp-r11-530-c1")).toBe(2);
      await h530.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R11-H1`: Real 8 MiB ordinary non-compaction message mentioning `"compaction"`
      //    with REAL 30 ms + 25 ms budgets (NO fake clock!) MUST finish cleanly with `no, no, no`
      //    and `compactionEpoch === 0`!
      const s8mb = path.join(sockDir, "omp-r11-8mib-ordinary.jsonl");
      fs.writeFileSync(
        s8mb,
        `${JSON.stringify({ type: "session", id: "omp-r11-8mb" })}\n` +
          `${JSON.stringify({ type: "message", text: `discussing compaction ${"Z".repeat(8 * 1024 * 1024)}` })}\n`,
      );
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      const h8mb = createOmpHarness();
      registerCallyardOmpExtension(h8mb.api);
      await h8mb.emit("session_start", {}, mkCtx("omp-r11-8mb", s8mb));
      const m8_1 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M8_1" }],
      });
      const m8_2 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M8_2" }],
      });
      const m8_3 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M8_3" }],
      });
      expect([hasGuid(m8_1), hasGuid(m8_2), hasGuid(m8_3)]).toEqual([false, false, false]);
      expect(compactionEpochBySid.get("omp-r11-8mb") ?? 0).toBe(0);
      await h8mb.emit("session_shutdown", { reason: "exit" });

      // 3. `Astra R11-H1` FULL paired-stall sweep across ALL non-final read boundaries of BOTH
      //    the 200 KiB C2 fixture AND the 655,329-byte C2 fixture (C1 already acknowledged)!
      const s200 = path.join(sockDir, "omp-r11-200k.jsonl");
      fs.writeFileSync(
        s200,
        `${JSON.stringify({ type: "session", id: "omp-r11-200k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-200k", summary: "A".repeat(200 * 1024) })}\n`,
      );
      const s655 = path.join(sockDir, "omp-r11-655k.jsonl");
      fs.writeFileSync(
        s655,
        `${JSON.stringify({ type: "session", id: "omp-r11-655k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-655k", summary: "x".repeat(655329) })}\n`,
      );

      let countReadsMode = false;
      (performance as { now: () => number }).now = () => origNow() + fakeTimeShiftMs;
      (fs as { readSync: typeof fs.readSync }).readSync = ((
        fd: number,
        buffer: NodeJS.ArrayBufferView,
        offset: number,
        length: number,
        position: fs.ReadPosition | null,
      ) => {
        const n = origReadSync(fd, buffer, offset, length, position);
        if (countReadsMode || stallAfterReads > 0) {
          readHits += 1;
          if (stallAfterReads > 0 && readHits >= stallAfterReads) {
            fakeTimeShiftMs += 50;
          }
        }
        return n;
      }) as typeof fs.readSync;

      for (const [label, sfile, expectedId] of [
        ["200k", s200, "C2-200k"],
        ["655k", s655, "C2-655k"],
      ] as const) {
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 0;
        countReadsMode = true;
        const cleanScan = scanLatestCompactionFromTail(sfile, performance.now() + 500);
        countReadsMode = false;
        const totalReads = readHits;
        expect(cleanScan.incomplete).toBe(false);
        expect(cleanScan.marker).toBe(`omp-tail-compact:${expectedId}`);
        expect(totalReads).toBeGreaterThanOrEqual(label === "655k" ? 20 : 4);

        let pairsChecked = 0;
        for (let i = 1; i < totalReads; i += 1) {
          for (let j = 1; j <= totalReads - i; j += 1) {
            delete (globalThis as Record<symbol, unknown>)[
              Symbol.for("dev.callyard.omp.processCompactionState.v1")
            ];
            const sid = `omp-r11-pair-${label}-${i}-${j}`;
            compactionEpochBySid.set(sid, 1);
            deliveredEpochBySid.set(sid, 1);
            markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

            const h = createOmpHarness();
            registerCallyardOmpExtension(h.api);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = i;
            await h.emit("session_start", {}, mkCtx(sid, sfile));
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = j;
            const m1 = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_P_M1" }],
            });
            stallAfterReads = 0;
            fakeTimeShiftMs = 0;
            const m2 = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_P_M2" }],
            });
            await h.emit("session_shutdown", { reason: "exit" });

            delete (globalThis as Record<symbol, unknown>)[
              Symbol.for("dev.callyard.omp.processCompactionState.v1")
            ];
            const hCold = createOmpHarness();
            registerCallyardOmpExtension(hCold.api);
            await hCold.emit("session_start", {}, mkCtx(sid, sfile));
            const m3 = await hCold.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_P_M3" }],
            });
            await hCold.emit("session_shutdown", { reason: "exit" });

            expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
            expect(compactionEpochBySid.get(sid)).toBe(2);
            expect(deliveredEpochBySid.get(sid)).toBe(2);
            pairsChecked += 1;
          }
        }
        expect(pairsChecked).toBeGreaterThanOrEqual(label === "655k" ? 210 : 6);
      }

      // 4. `Astra R11-H2`: Live `session_compact` deadline on 655,329-byte C2 (single & paired) ->
      //    `yes, no, no` across Mail #1 / Mail #2 / cold-restart Mail #3 with ONE new broker epoch!
      for (const [tag, m1Stall] of [
        ["single", 0],
        ["paired", 3],
      ] as const) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = `omp-r11-live-compact-${tag}`;
        const sLive = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sLive,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

        const hLive = createOmpHarness();
        registerCallyardOmpExtension(hLive.api);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await hLive.emit("session_start", {}, mkCtx(sid, sLive));

        fs.appendFileSync(
          sLive,
          `${JSON.stringify({ type: "compaction", id: "OMP-C2-live", summary: "x".repeat(655329) })}\n`,
        );
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 4;
        await hLive.emit("session_compact");

        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = m1Stall;
        const lm1 = await hLive.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_LIVE_M1" }],
        });
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const lm2 = await hLive.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_LIVE_M2" }],
        });
        await hLive.emit("session_shutdown", { reason: "exit" });

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const hCold = createOmpHarness();
        registerCallyardOmpExtension(hCold.api);
        await hCold.emit("session_start", {}, mkCtx(sid, sLive));
        const lm3 = await hCold.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_LIVE_M3" }],
        });
        await hCold.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(lm1), hasGuid(lm2), hasGuid(lm3)]).toEqual([true, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(2);
        expect(deliveredEpochBySid.get(sid)).toBe(2);
      }
    } finally {
      (fs as { readSync: typeof fs.readSync }).readSync = origReadSync;
      (performance as { now: () => number }).now = origNow;
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of activeStreams) {
        try {
          s.end();
        } catch {
          /* ignore */
        }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round12 audit fixes: cold-restart dedup across triple stalls (H1), delayed C2 append while checkpoint saved (H2), lost /record-compaction reply after local guidance (H4), and real-clock O(N) 8 MiB multiline + 2 MiB ANSI ordinary scans (M1/Opus L1)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r12-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();
    const epoch2AckCountBySid = new Map<string, number>();
    const dropNextCompactionReplyForSid = new Set<string>();
    const failCompaction503ForSid = new Set<string>();
    const activeStreams = new Set<http.ServerResponse>();

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        activeStreams.add(res);
        res.on("close", () => activeStreams.delete(res));
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r12",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          if (failCompaction503ForSid.has(sid)) {
            reply(503, { error: "compaction-outage" });
            return;
          }
          const mk = String(body.compaction_marker ?? "");
          const key = `${sid}:1:${mk}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            latestMarkerBySid.set(sid, mk);
            recorded = true;
          }
          if (dropNextCompactionReplyForSid.delete(sid)) {
            res.destroy();
            return;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: 1,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            compaction_marker: latestMarkerBySid.get(sid) ?? null,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const ep = Number(body.epoch ?? 0);
          if (ep === 2) {
            epoch2AckCountBySid.set(sid, (epoch2AckCountBySid.get(sid) ?? 0) + 1);
          }
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, ep);
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });
    const hasGuid = (res: unknown): boolean =>
      (res as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
        (m) => m.customType === "callyard-guidance",
      ) ?? false;

    const origReadSync = fs.readSync;
    const origNow = performance.now.bind(performance);
    let readHits = 0;
    let stallAfterReads = 0;
    let fakeTimeShiftMs = 0;

    try {
      // 1. `Astra R12-M1` / `Opus R12 L1`: Real-clock 8 MiB multiline + 2 MiB ANSI ordinary scans!
      const multilineChunk = `function checkCompaction(x) { return x + 1; }\n`;
      const multiline8m = multilineChunk.repeat(Math.ceil((8 * 1024 * 1024) / multilineChunk.length)).slice(0, 8 * 1024 * 1024);
      const sMulti = path.join(sockDir, "omp-r12-8mib-multiline.jsonl");
      fs.writeFileSync(
        sMulti,
        `${JSON.stringify({ type: "session", id: "omp-r12-multi" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "message", text: `compaction notes:\n${multiline8m}` })}\n`,
      );
      const ansiChunk = `\u001b[31mcompaction\u001b[0m line\n`;
      const ansi2m = ansiChunk.repeat(Math.ceil((2 * 1024 * 1024) / ansiChunk.length)).slice(0, 2 * 1024 * 1024);
      const sAnsi = path.join(sockDir, "omp-r12-2mib-ansi.jsonl");
      fs.writeFileSync(
        sAnsi,
        `${JSON.stringify({ type: "session", id: "omp-r12-ansi" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "message", text: ansi2m })}\n`,
      );

      for (const [sid, sfile] of [
        ["omp-r12-multi", sMulti],
        ["omp-r12-ansi", sAnsi],
      ] as const) {
        const t0 = origNow();
        const directScan = scanLatestCompactionFromTail(sfile, origNow() + 500);
        const scanMs = origNow() - t0;
        expect(directScan.incomplete).toBe(false);
        expect(directScan.marker).toBe("omp-tail-compact:C1");
        expect(scanMs).toBeLessThan(45);

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "omp-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);
        const h = createOmpHarness();
        registerCallyardOmpExtension(h.api);
        await h.emit("session_start", {}, mkCtx(sid, sfile));
        const r1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ORD_1" }],
        });
        const r2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ORD_2" }],
        });
        const r3 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_ORD_3" }],
        });
        expect([hasGuid(r1), hasGuid(r2), hasGuid(r3)]).toEqual([false, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(1);
        await h.emit("session_shutdown", { reason: "exit" });
      }

      (performance as { now: () => number }).now = () => origNow() + fakeTimeShiftMs;
      (fs as { readSync: typeof fs.readSync }).readSync = ((
        fd: number,
        buffer: NodeJS.ArrayBufferView,
        offset: number,
        length: number,
        position: fs.ReadPosition | null,
      ) => {
        const n = origReadSync(fd, buffer, offset, length, position);
        if (stallAfterReads > 0) {
          readHits += 1;
          if (readHits >= stallAfterReads) {
            fakeTimeShiftMs += 50;
          }
        }
        return n;
      }) as typeof fs.readSync;

      // 2. `Astra R12-H1`: Triple stall + cold restart before Mail #3 -> `yes, no, no` + C3 guided!
      for (const entryMode of ["resume", "live_compact"] as const) {
        for (const [sizeTag, payloadLen] of [
          ["200k", 200 * 1024],
          ["655k", 655329],
        ] as const) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.omp.processCompactionState.v1")
          ];
          const sid = `omp-r12-h1-${entryMode}-${sizeTag}`;
          const sfile = path.join(sockDir, `${sid}.jsonl`);
          fs.writeFileSync(
            sfile,
            `${JSON.stringify({ type: "session", id: sid })}\n` +
              `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
          );
          compactionEpochBySid.set(sid, 1);
          deliveredEpochBySid.set(sid, 1);
          latestMarkerBySid.set(sid, "omp-tail-compact:C1");
          markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

          const c2Line = `${JSON.stringify({ type: "compaction", id: "C2", summary: "x".repeat(payloadLen) })}\n`;
          const h1 = createOmpHarness();
          registerCallyardOmpExtension(h1.api);
          if (entryMode === "resume") {
            fs.appendFileSync(sfile, c2Line);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = 1;
            await h1.emit("session_start", {}, mkCtx(sid, sfile));
          } else {
            stallAfterReads = 0;
            fakeTimeShiftMs = 0;
            await h1.emit("session_start", {}, mkCtx(sid, sfile));
            fs.appendFileSync(sfile, c2Line);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = 1;
            await h1.emit("session_compact");
          }

          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          const m1 = await h1.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M1" }],
          });
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          const m2 = await h1.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M2" }],
          });
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          await h1.emit("session_shutdown", { reason: "exit" });

          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.omp.processCompactionState.v1")
          ];
          const h2 = createOmpHarness();
          registerCallyardOmpExtension(h2.api);
          await h2.emit("session_start", {}, mkCtx(sid, sfile));
          const m3 = await h2.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M3" }],
          });
          expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
          expect(compactionEpochBySid.get(sid)).toBe(2);
          expect(deliveredEpochBySid.get(sid)).toBe(2);

          fs.appendFileSync(
            sfile,
            `${JSON.stringify({ type: "compaction", id: "C3-after", summary: "fresh" })}\n`,
          );
          await h2.emit("session_compact");
          const m4 = await h2.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M4_C3" }],
          });
          expect(hasGuid(m4)).toBe(true);
          expect(compactionEpochBySid.get(sid)).toBe(3);
          await h2.emit("session_shutdown", { reason: "exit" });
        }
      }

      // 3. `Astra R12-H2`: Delayed C2 append while checkpoint is saved (without & with reload)!
      for (const reloadBetween of [false, true]) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = `omp-r12-h2-${reloadBetween ? "reload" : "direct"}`;
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
            `${JSON.stringify({ type: "message", text: "O".repeat(200 * 1024) })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "omp-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

        let h = createOmpHarness();
        registerCallyardOmpExtension(h.api);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await h.emit("session_start", {}, mkCtx(sid, sfile));

        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h.emit("session_compact");
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;

        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "OMP-C2-delayed", summary: "late" })}\n`,
        );

        if (reloadBetween) {
          await h.emit("session_shutdown", { reason: "reload" });
          h = createOmpHarness();
          registerCallyardOmpExtension(h.api);
          await h.emit("session_start", {}, mkCtx(sid, sfile));
        }

        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H2_M1" }],
        });
        const m2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H2_M2" }],
        });
        await h.emit("session_shutdown", { reason: "exit" });

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const hCold = createOmpHarness();
        registerCallyardOmpExtension(hCold.api);
        await hCold.emit("session_start", {}, mkCtx(sid, sfile));
        const m3 = await hCold.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H2_M3" }],
        });
        await hCold.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(2);
        expect(deliveredEpochBySid.get(sid)).toBe(2);
      }

      // 4. `Astra R12-H4`: Lost `/record-compaction` reply after local guidance -> `yes, no, no, no`, 1 ack!
      for (const entryMode of ["resume", "live_compact"] as const) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = `omp-r12-h4-${entryMode}`;
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "omp-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:omp-tail-compact:C1`, 1);

        const c2Line = `${JSON.stringify({ type: "compaction", id: "OMP-C2-lost", summary: "x".repeat(200 * 1024) })}\n`;
        const h = createOmpHarness();
        registerCallyardOmpExtension(h.api);
        if (entryMode === "resume") {
          fs.appendFileSync(sfile, c2Line);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          await h.emit("session_start", {}, mkCtx(sid, sfile));
        } else {
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          await h.emit("session_start", {}, mkCtx(sid, sfile));
          fs.appendFileSync(sfile, c2Line);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          await h.emit("session_compact");
        }

        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H4_M1" }],
        });

        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        dropNextCompactionReplyForSid.add(sid);
        const m2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H4_M2" }],
        });
        failCompaction503ForSid.add(sid);
        const m3 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H4_M3" }],
        });
        failCompaction503ForSid.delete(sid);
        const m4 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H4_M4" }],
        });
        await h.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3), hasGuid(m4)]).toEqual([
          true,
          false,
          false,
          false,
        ]);
        expect(compactionEpochBySid.get(sid)).toBe(2);
        expect(deliveredEpochBySid.get(sid)).toBe(2);
        expect(epoch2AckCountBySid.get(sid)).toBe(1);
      }
    } finally {
      (fs as { readSync: typeof fs.readSync }).readSync = origReadSync;
      (performance as { now: () => number }).now = origNow;
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of activeStreams) {
        try {
          s.end();
        } catch {
          /* ignore */
        }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round13 audit fixes: appended C3 before reload (H1/L1), leave+rejoin reload (H1), ordinary append + cold-restart stall (H3a/L3), lost-reply + failed check + cold restart (H3b/L4), and atomic transcript replacement (H2/L2)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-omp-r13-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    const memEpochBySid = new Map<string, number>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();
    const wmBySidMem = new Map<string, { gen: string; offset: number }>();
    const ackCountBySid = new Map<string, number>();
    const dropNextCompactionReplyForSid = new Set<string>();
    const failGuidanceCheck503ForSid = new Set<string>();
    const failGuidanceAck503ForSid = new Set<string>();
    const activeStreams: http.ServerResponse[] = [];

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        activeStreams.push(res);
        return;
      }
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (c: string) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello") {
          const sid = String(body.sid ?? "");
          const mem = memEpochBySid.get(sid) ?? 1;
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "omp-r13",
            membership_epoch: mem,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mem = memEpochBySid.get(sid) ?? 1;
          const mk = String(body.compaction_marker ?? "");
          const endOff = Number(body.line_end_offset ?? 0);
          const tGen = typeof body.transcript_gen === "string" ? body.transcript_gen : "";
          const wmKey = `${sid}:${mem}`;
          let wm = wmBySidMem.get(wmKey);
          if (wm && tGen && wm.gen !== tGen) {
            wmBySidMem.delete(wmKey);
            wm = undefined;
          }
          const covered = Boolean(wm && tGen && wm.gen === tGen && endOff > 0 && endOff <= wm.offset);
          const key = `${sid}:${mem}:${mk}`;
          let ep: number;
          let recorded: boolean;
          if (markerEpochMap.has(key)) {
            ep = markerEpochMap.get(key)!;
            recorded = false;
          } else {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(key, ep);
            latestMarkerBySid.set(`${sid}:${mem}`, mk);
            recorded = true;
          }
          if (covered) {
            deliveredEpochBySid.set(sid, Math.max(deliveredEpochBySid.get(sid) ?? 0, ep));
          }
          if (dropNextCompactionReplyForSid.delete(sid)) {
            res.destroy();
            return;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: mem,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") ?? "";
          if (failGuidanceCheck503ForSid.has(sid)) {
            reply(503, { error: "gc-503" });
            return;
          }
          const mem = memEpochBySid.get(sid) ?? 1;
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: mem,
            joined: true,
            compaction_marker: latestMarkerBySid.get(`${sid}:${mem}`) ?? null,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          if (failGuidanceAck503ForSid.has(sid)) {
            reply(503, { error: "ack-503" });
            return;
          }
          const mem = memEpochBySid.get(sid) ?? 1;
          const reqMem = Number(body.membership_epoch ?? 0);
          if (reqMem !== mem) {
            reply(200, { ok: true, guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0 });
            return;
          }
          const off = Number(body.guided_through_offset ?? 0);
          const tGen = typeof body.transcript_gen === "string" ? body.transcript_gen : "";
          if (off > 0 && tGen) {
            const wmKey = `${sid}:${mem}`;
            const prev = wmBySidMem.get(wmKey);
            wmBySidMem.set(wmKey, {
              gen: tGen,
              offset: prev && prev.gen === tGen ? Math.max(prev.offset, off) : off,
            });
          }
          const reqEp = Number(body.epoch ?? 0);
          const mk = typeof body.compaction_marker === "string" ? body.compaction_marker : "";
          let bound = reqEp;
          if (mk) {
            const mkEp = markerEpochMap.get(`${sid}:${mem}:${mk}`) ?? 0;
            bound = mkEp > 0 ? (reqEp > 0 ? Math.min(reqEp, mkEp) : mkEp) : 0;
          }
          const prevDel = deliveredEpochBySid.get(sid) ?? 0;
          const next = Math.max(prevDel, bound);
          if (next > prevDel) {
            ackCountBySid.set(sid, (ackCountBySid.get(sid) ?? 0) + 1);
          }
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): OmpRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: {
        getSessionId: () => sid,
        getSessionFile: () => sfile,
        getHeader: () => ({ id: sid, parentSession: null, forkTrigger: null }),
      },
    });
    const hasGuid = (r: unknown): boolean =>
      (r as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
        (m) => m.customType === "callyard-guidance",
      ) ?? false;

    const origReadSync = fs.readSync;
    const origNow = performance.now.bind(performance);
    let readHits = 0;
    let stallAfterReads = 0;
    let fakeTimeShiftMs = 0;

    try {
      (performance as { now: () => number }).now = () => origNow() + fakeTimeShiftMs;
      (fs as { readSync: typeof fs.readSync }).readSync = ((
        fd: number,
        buffer: NodeJS.ArrayBufferView,
        offset: number,
        length: number,
        position: fs.ReadPosition | null,
      ) => {
        const n = origReadSync(fd, buffer, offset, length, position);
        if (stallAfterReads > 0) {
          readHits += 1;
          if (readHits >= stallAfterReads) {
            fakeTimeShiftMs += 50;
          }
        }
        return n;
      }) as typeof fs.readSync;

      // 1. `Astra R13-H1` / `Opus R13-L1`: Stalled scan guided locally -> C3 appended WITHOUT
      //    `session_compact` -> warm reload -> Mail #3 MUST receive guidance (`Yes, No, Yes`)!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = "omp-r13-h1-c3";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2", summary: "x".repeat(300 * 1024) })}\n` +
            `${JSON.stringify({ type: "message", role: "user", content: "y".repeat(200 * 1024) })}\n`,
        );
        const h1 = createOmpHarness();
        registerCallyardOmpExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", {}, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M1" }],
        });
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m2 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M2" }],
        });
        await h1.emit("session_shutdown", { reason: "reload" });

        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "OMP-C3-appended", summary: "new" })}\n`,
        );
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H1_M3" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, true]);
      }

      // 2. `Astra R13-H1` (leave+rejoin across warm reload)
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = "omp-r13-h1-rejoin";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "OMP-C2-rejoin", summary: "x".repeat(300 * 1024) })}\n`,
        );
        const h1 = createOmpHarness();
        registerCallyardOmpExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", {}, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_RJ_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "reload" });

        memEpochBySid.set(sid, 2);
        compactionEpochBySid.set(sid, 0);
        deliveredEpochBySid.set(sid, 0);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_RJ_M2" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2)]).toEqual([true, true]);
      }

      // 3. `Astra R13-H3` Path A / `Opus R13-L3`: ordinary 179-byte append + cold-restart stall -> `Yes, No, No, No`!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = "omp-r13-h3a";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "OMP-C2-h3a", summary: "x".repeat(300 * 1024) })}\n` +
            `${JSON.stringify({ type: "message", role: "assistant", content: "z".repeat(200 * 1024) })}\n`,
        );
        const h1 = createOmpHarness();
        registerCallyardOmpExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", {}, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3A_M1" }],
        });
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m2 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3A_M2" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "message", role: "user", content: "ordinary turn appended after local guidance without any new compaction record in the transcript" })}\n`,
        );
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3A_M3" }],
        });
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const m4 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3A_M4" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3), hasGuid(m4)]).toEqual([
          true,
          false,
          false,
          false,
        ]);
      }

      // 4. `Astra R13-H3` Path B / `Opus R13-L4`: committed C2 + dropped reply + failed check/ack + cold restart -> `Yes, No, No`!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = "omp-r13-h3b";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "OMP-C2-h3b", summary: "compact" })}\n`,
        );
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const h1 = createOmpHarness();
        registerCallyardOmpExtension(h1.api);
        dropNextCompactionReplyForSid.add(sid);
        failGuidanceCheck503ForSid.add(sid);
        failGuidanceAck503ForSid.add(sid);
        await h1.emit("session_start", {}, mkCtx(sid, sfile));
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3B_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        failGuidanceCheck503ForSid.delete(sid);
        failGuidanceAck503ForSid.delete(sid);
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3B_M2" }],
        });
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_H3B_M3" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
        expect(deliveredEpochBySid.get(sid)).toBe(1);
        expect(ackCountBySid.get(sid)).toBe(1);
      }

      // 5. `Astra R13-H2` / `Opus R13-L2`: Atomic transcript replacement to smaller file under SAME membership!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const sid = "omp-r13-replace";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "OMP-C2-big", summary: "x".repeat(300 * 1024) })}\n`,
        );
        const h1 = createOmpHarness();
        registerCallyardOmpExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", {}, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_REP_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const sTmp = path.join(sockDir, `${sid}.new.jsonl`);
        fs.writeFileSync(
          sTmp,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "OMP-C3-tiny", summary: "s" })}\n`,
        );
        fs.renameSync(sTmp, sfile);

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.omp.processCompactionState.v1")
        ];
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_REP_M2" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2)]).toEqual([true, true]);
      }

      // 6. `Opus R14-M1`: Recorded C2 + external leave+rejoin (both guided & unguided before rejoin)
      //    across same-process AND warm-reload MUST restore post-compaction guidance on Mail #1!
      for (const guidedBefore of [false, true]) {
        for (const reloadAfter of [false, true]) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.omp.processCompactionState.v1")
          ];
          const sid = `omp-r14-m1-${guidedBefore ? "g" : "u"}-${reloadAfter ? "rel" : "same"}`;
          const sfile = path.join(sockDir, `${sid}.jsonl`);
          fs.writeFileSync(
            sfile,
            `${JSON.stringify({ type: "session", id: sid })}\n` +
              `${JSON.stringify({ type: "compaction", id: "OMP-C2-r14", summary: "s" })}\n`,
          );
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          let h = createOmpHarness();
          registerCallyardOmpExtension(h.api);
          await h.emit("session_start", {}, mkCtx(sid, sfile));
          if (guidedBefore) {
            const pre = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_PRE_RJ" }],
            });
            expect(hasGuid(pre)).toBe(true);
          }

          memEpochBySid.set(sid, 2);
          compactionEpochBySid.set(sid, 0);
          deliveredEpochBySid.set(sid, 0);

          if (reloadAfter) {
            await h.emit("session_shutdown", { reason: "reload" });
            h = createOmpHarness();
            registerCallyardOmpExtension(h.api);
            await h.emit("session_start", {}, mkCtx(sid, sfile));
          }

          const post = await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_POST_RJ" }],
          });
          await h.emit("session_shutdown", { reason: "exit" });
          expect(hasGuid(post)).toBe(true);
        }
      }

      // 5. Round 16 H1 regression (`Opus R16 #1`, `Astra R16-H1`): unjoined cold restart
      // (`membership_epoch = 0`) followed by external join (`membership_epoch = 1`) MUST guide Mail #1!
      {
        const sid = "omp-r16-unjoined-cold-start";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1-r16-h1", summary: "s" })}\n`,
        );
        memEpochBySid.set(sid, 0);
        compactionEpochBySid.set(sid, 0);
        deliveredEpochBySid.set(sid, 0);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const h = createOmpHarness();
        registerCallyardOmpExtension(h.api);
        await h.emit("session_start", {}, mkCtx(sid, sfile));
        memEpochBySid.set(sid, 1);
        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R16_H1_M1" }],
        });
        await h.emit("session_shutdown", { reason: "exit" });
        expect(hasGuid(m1)).toBe(true);
      }

      // 6. Round 16 H2 regression (`Astra R16-H2`): in-flight transcript replacement while
      // `pendingResumeScan` is active MUST NOT submit old `checkpoint.fileSize` against the
      // replacement transcript's generation!
      {
        const sid = "omp-r16-inflight-replace";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        const pad = "x".repeat(250_000);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1-r16-h2", summary: "s" })}\n` +
            `${JSON.stringify({ type: "message", role: "user", content: pad })}\n`,
        );
        memEpochBySid.set(sid, 1);
        compactionEpochBySid.set(sid, 0);
        deliveredEpochBySid.set(sid, 0);
        readHits = 0;
        stallAfterReads = 1;
        fakeTimeShiftMs = 0;
        const h = createOmpHarness();
        registerCallyardOmpExtension(h.api);
        await h.emit("session_start", {}, mkCtx(sid, sfile));
        const tmpFile = `${sfile}.new`;
        fs.writeFileSync(tmpFile, `${JSON.stringify({ type: "session", id: sid })}\n`);
        fs.renameSync(tmpFile, sfile);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R16_H2_M1" }],
        });
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "C2-r16-h2", summary: "new" })}\n`,
        );
        await h.emit("session_shutdown", { reason: "exit" });
        const h2 = createOmpHarness();
        registerCallyardOmpExtension(h2.api);
        await h2.emit("session_start", {}, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_R16_H2_M2" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });
        expect(hasGuid(m2)).toBe(true);
      }
    } finally {
      (fs as { readSync: typeof fs.readSync }).readSync = origReadSync;
      (performance as { now: () => number }).now = origNow;
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of activeStreams) {
        try {
          s.end();
        } catch {
          /* ignore */
        }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round25 audit fixes: same-inode shrink propagates broker watermark invalidation before regrowth (Astra R25 M-1)", async () => {
    const sockDir = fs.mkdtempSync("/tmp/cyrd-omp-r25-");
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();
    const watermarkBySid = new Map<string, { gen: string; off: number }>();
    const activeStreams: http.ServerResponse[] = [];

    const pruneWmIfShrunk = (sid: string, gen: string | undefined, sz: number | undefined) => {
      if (!gen || typeof sz !== "number") return;
      const wm = watermarkBySid.get(sid);
      if (wm && (wm.gen !== gen || sz < wm.off)) {
        watermarkBySid.delete(sid);
      }
    };

    const srv = http.createServer((req, res) => {
      const urlObj = new URL(req.url || "/", "http://localhost");
      const urlPath = urlObj.pathname;
      if (urlPath === "/events") {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        activeStreams.push(res);
        return;
      }
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const b = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const sid = String(b.sid ?? urlObj.searchParams.get("sid") ?? "");
        if (urlPath === "/hello") {
          const tgen = typeof b.transcript_gen === "string" ? b.transcript_gen : undefined;
          const tsz = typeof b.transcript_size === "number" ? b.transcript_size : undefined;
          pruneWmIfShrunk(sid, tgen, tsz);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              conversation_id: `conv-${sid}`,
              attachment_id: `att-${sid}`,
              attachment_gen: 1,
              hook_token: `tok-${sid}`,
              already_joined_as: "@omp",
              membership_epoch: 1,
            }),
          );
          return;
        }
        if (urlPath === "/record-compaction") {
          const mk = String(b.compaction_marker ?? "");
          const off = typeof b.line_end_offset === "number" ? b.line_end_offset : 0;
          const gen = typeof b.transcript_gen === "string" ? b.transcript_gen : "";
          const sz = typeof b.transcript_size === "number" ? b.transcript_size : undefined;
          pruneWmIfShrunk(sid, gen || undefined, sz);
          const mKey = `${sid}:1:${mk}`;
          let ep = markerEpochMap.get(mKey) ?? 0;
          let del = deliveredEpochBySid.get(sid) ?? 0;
          let recorded = false;
          if (ep === 0) {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(mKey, ep);
            latestMarkerBySid.set(sid, mk);
            recorded = true;
            const wm = watermarkBySid.get(sid);
            if (wm && off > 0 && gen && typeof sz === "number" && wm.gen === gen && sz >= wm.off && sz >= off && wm.off >= off) {
              del = ep;
              deliveredEpochBySid.set(sid, del);
            }
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              compaction_epoch: ep,
              guidance_delivered_epoch: del,
              membership_epoch: 1,
              recorded,
            }),
          );
          return;
        }
        if (urlPath === "/guidance-check") {
          const tgen = urlObj.searchParams.get("transcript_gen") ?? undefined;
          const tszRaw = urlObj.searchParams.get("transcript_size");
          const tsz = tszRaw !== null ? Number(tszRaw) : undefined;
          pruneWmIfShrunk(sid, tgen, Number.isFinite(tsz) ? tsz : undefined);
          const ep = compactionEpochBySid.get(sid) ?? 0;
          const del = deliveredEpochBySid.get(sid) ?? 0;
          const restore = ep > del;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              restore_guidance: restore,
              compaction_epoch: ep,
              guidance_delivered_epoch: del,
              membership_epoch: 1,
              joined: true,
              compaction_marker: latestMarkerBySid.get(sid) ?? null,
              guidance_text: restore ? "OMP_R25_GUIDANCE" : null,
            }),
          );
          return;
        }
        if (urlPath === "/guidance-ack") {
          const ep = Number(b.epoch ?? 0);
          const off = Number(b.guided_through_offset ?? 0);
          const gen = typeof b.transcript_gen === "string" ? b.transcript_gen : "";
          const sz = typeof b.transcript_size === "number" ? b.transcript_size : undefined;
          pruneWmIfShrunk(sid, gen || undefined, sz);
          if (off > 0 && gen && (sz === undefined || off <= sz)) {
            const prev = watermarkBySid.get(sid);
            watermarkBySid.set(sid, {
              gen,
              off: prev && prev.gen === gen ? Math.max(prev.off, off) : off,
            });
          }
          if (ep > 0) {
            deliveredEpochBySid.set(sid, Math.max(deliveredEpochBySid.get(sid) ?? 0, ep));
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0 }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((r) => srv.listen(sockPath, r));
    const hasGuid = (res: unknown) => {
      const msgs = ((res as { messages?: Array<{ customType?: string }> } | undefined)?.messages) ?? [];
      return msgs.some((m) => m.customType === "callyard-guidance");
    };
    const mkCtx = (sid: string, sfile: string) => ({
      hasUI: true,
      mode: "interactive",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    try {
      const sid = "omp-r25-same-inode-shrink";
      const sfile = path.join(sockDir, `${sid}.jsonl`);
      const header = `${JSON.stringify({ type: "session", id: sid })}\n`;
      const pad = `${JSON.stringify({ type: "message", role: "user", text: "p".repeat(950) })}\n`;
      const c1 = `${JSON.stringify({ type: "compaction", id: "C1", summary: "first" })}\n`;
      fs.writeFileSync(sfile, header + pad + c1);

      const h1 = createOmpHarness();
      registerCallyardOmpExtension(h1.api);
      await h1.emit("session_start", {}, mkCtx(sid, sfile));
      const r1 = await h1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M1_C1" }],
      });
      expect(hasGuid(r1)).toBe(true);
      await h1.emit("session_shutdown", { reason: "exit" });

      // Shrink SAME inode in-place to header only (no pending compaction) and resume.
      fs.truncateSync(sfile, header.length);
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];
      const h2 = createOmpHarness();
      registerCallyardOmpExtension(h2.api);
      await h2.emit("session_start", {}, mkCtx(sid, sfile));
      await h2.emit("session_shutdown", { reason: "exit" });

      // Append C2 below old watermark + regrow file past old watermark.
      const c2 = `${JSON.stringify({ type: "compaction", id: "C2", summary: "second" })}\n`;
      const regrow = `${JSON.stringify({ type: "message", role: "user", text: "g".repeat(1300) })}\n`;
      fs.appendFileSync(sfile, c2 + regrow);
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.omp.processCompactionState.v1")
      ];

      const h3 = createOmpHarness();
      registerCallyardOmpExtension(h3.api);
      await h3.emit("session_start", {}, mkCtx(sid, sfile));
      const r2 = await h3.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M1_C2" }],
      });
      const r3 = await h3.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OMP_M2_C2" }],
      });
      await h3.emit("session_shutdown", { reason: "exit" });
      expect([hasGuid(r2), hasGuid(r3)]).toEqual([true, false]);
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of activeStreams) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });
});
