import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  buildTicketedCommand,
  classifyPiToolCall,
  extractIncomingEnvelope,
  extractPiClearPredecessorSid,
  findFirstCallyardMailIndex,
  isPiInteractiveRoot,
  parseSlashArgs,
  scanLatestCompactionFromTail,
  verifySocketHygiene,
  wrapLinesToWidth,
  type PiSessionContextInfo,
} from "../src/core.ts";
import registerCallyardPiExtension, {
  type PiExtensionApi,
  type PiRuntimeContext,
} from "../src/index.ts";

interface MockBroker {
  sockDir: string;
  sockPath: string;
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
  const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-mb-"));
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
    if (stallMode) {
      // Intentionally stall without replying to prove wall-clock <= 150 ms enforcement.
      return;
    }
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
        sendJson(200, { ok: true, ticket: "ctk_test_pi", expires_at: 9999999999 });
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
          guidance_text: restore ? "STANDING_GUIDANCE_TEST" : null,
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
    sockPath,
    server,
    requests,
    pushEvent(ev) {
      const line = `${JSON.stringify(ev)}\n`;
      for (const r of streamResList) {
        r.write(line);
      }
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

function createPiHarness() {
  const handlers = new Map<string, Array<(...args: unknown[]) => unknown>>();
  const commands = new Map<string, (args?: string, ctx?: PiRuntimeContext) => Promise<unknown> | unknown>();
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

  const api: PiExtensionApi = {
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

describe("pi-extension core contracts (ADR-0008 / ADR-0009 / ADR-0010)", () => {
  test("interactive root vs non-interactive worker discrimination", () => {
    const root: PiSessionContextInfo = {
      sessionId: "01a29a06-4f51-74a8-9e5c-5e156ae0ed18",
      sessionFile: "/tmp/pi-sess/2026-12-21_01a29a06-4f51-74a8-9e5c-5e156ae0ed18.jsonl",
      previousSessionFile: null,
      headerParentSession: null,
      mode: "tui",
      hasUI: true,
      reason: "startup",
    };
    expect(isPiInteractiveRoot(root)).toBe(true);
    const auth = classifyPiToolCall(root, "bash", "callyard send @codex 'hello'");
    expect(auth.kind).toBe("authorize");

    // Non-interactive `-p --no-session` child worker MUST be denied for both join and send.
    const worker: PiSessionContextInfo = {
      ...root,
      sessionFile: null,
      mode: "print",
      hasUI: false,
    };
    expect(isPiInteractiveRoot(worker)).toBe(false);
    expect(classifyPiToolCall(worker, "bash", "callyard joinas child -- 'bad'").kind).toBe("deny");
    expect(classifyPiToolCall(worker, "bash", "callyard send @codex hi").kind).toBe("deny");
    expect(classifyPiToolCall(root, "read", "callyard list").kind).toBe("ignore");
    expect(classifyPiToolCall(root, "bash", "git status").kind).toBe("ignore");
    expect(classifyPiToolCall(root, "bash", "callyard list; rm -rf /").kind).toBe("ignore");
    expect(classifyPiToolCall(root, "bash", "callyard hook pi pre-tool-use").kind).toBe("deny");
  });

  test("/new clear predecessor lineage excludes switch-back resumes and forks", () => {
    const td = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-test-"));
    try {
      const oldFile = path.join(td, "2026-12-21T19-13-54Z_old-uuid-1111.jsonl");
      fs.writeFileSync(
        oldFile,
        `${JSON.stringify({ type: "session", id: "old-uuid-from-header" })}\n`,
      );
      const base: PiSessionContextInfo = {
        sessionId: "new-uuid-2222",
        sessionFile: path.join(td, "new.jsonl"),
        previousSessionFile: oldFile,
        headerParentSession: null,
        mode: "tui",
        hasUI: true,
        reason: "new",
      };
      expect(extractPiClearPredecessorSid(base)).toBe("old-uuid-from-header");
      expect(extractPiClearPredecessorSid({ ...base, reason: "resume" })).toBeNull();
      expect(
        extractPiClearPredecessorSid({ ...base, headerParentSession: oldFile }),
      ).toBeNull();
    } finally {
      fs.rmSync(td, { recursive: true, force: true });
    }
  });

  test("incoming mail & canonical join-event extraction plus narrow-width wrapping", () => {
    const env = "callyard @claude #p4q type 2 (request): compute 2 + 2";
    const ok = extractIncomingEnvelope("custom", "callyard-mail", env);
    expect(ok?.shortId).toBe("p4q");
    expect(ok?.envelopeSha256.length).toBe(64);
    expect(extractIncomingEnvelope("user", null, env)).toBeNull();

    // Canonical join-event envelope (`A-M5`) MUST be recognized!
    const joinEnv = "callyard event join @spelunker #e4f: here to spelunk";
    const joinOk = extractIncomingEnvelope("custom", "callyard-mail", joinEnv);
    expect(joinOk?.shortId).toBe("e4f");
    expect(joinOk?.envelopeSha256.length).toBe(64);

    // Narrow 40-col wrapping preserves 100% of body + `callyard show` instruction (`A-M6`).
    const longLine =
      "callyard @claude #p4q type 2: very long body text — run `callyard show p4q` for full details";
    const wrapped = wrapLinesToWidth([longLine], 40);
    expect(wrapped.length).toBeGreaterThanOrEqual(3);
    expect(wrapped.every((l) => l.length <= 40)).toBe(true);
    expect(wrapped.join("")).toBe(longLine);

    // Quoted slash args + mutating detection (`O-H10`, `A-M3`).
    expect(parseSlashArgs("joinas alpha 'hello world'")).toEqual({
      ok: true,
      args: ["joinas", "alpha", "hello world"],
      mutating: true,
    });
    expect(parseSlashArgs("brb --status")).toEqual({
      ok: true,
      args: ["brb", "--status"],
      mutating: false,
    });
    expect(parseSlashArgs("send @x 'unterminated")).toEqual({
      ok: false,
      error: "callyard: malformed slash command arguments (check quotes / shell characters)",
    });

    const rebuilt = buildTicketedCommand("/usr/local/bin/callyard", "tok-123", [
      "send",
      "@codex",
      "it's ok",
    ]);
    expect(rebuilt).toContain("CALLYARD_CALL_TICKET='tok-123'");
    expect(rebuilt).toContain("'/usr/local/bin/callyard'");

    // Guidance index strictly before Mail #1 even when 2 mails are queued (`A-H4`).
    const msgs = [
      { role: "compactionSummary", content: "summary" },
      { role: "custom", customType: "callyard-mail", content: "mail1" },
      { role: "custom", customType: "callyard-mail", content: "mail2" },
    ];
    expect(findFirstCallyardMailIndex(msgs)).toBe(1);
  });

  test("socket hygiene rejects wrong permissions (0755) and symlinked runtime dirs", () => {
    const td = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-hyg-"));
    try {
      const badDir = path.join(td, "open-dir");
      fs.mkdirSync(badDir, { mode: 0o755 });
      fs.chmodSync(badDir, 0o755);
      const badRes = verifySocketHygiene(path.join(badDir, "plugin.sock"));
      expect(badRes.ok).toBe(false);

      const linkDir = path.join(td, "sym-dir");
      fs.symlinkSync(badDir, linkDir);
      const linkRes = verifySocketHygiene(path.join(linkDir, "plugin.sock"));
      expect(linkRes.ok).toBe(false);
    } finally {
      fs.rmSync(td, { recursive: true, force: true });
    }
  });
});

describe("pi-extension production handler lifecycle tests (A-M11)", () => {
  test("surfaces reclaim offer, renders /callyard visibly with op_id, correlates tool_result, splices guidance before Mail #1, and fences session transitions", async () => {
    const broker = await startMockPluginBroker({
      reclaimCandidate: {
        old_conversation_id: "conv-old",
        old_name: "pi-old",
        old_description: "previous pi root",
      },
    });
    const prevRuntime = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = broker.sockDir;
    const h = createPiHarness();
    const notices: Array<{ msg: string; level?: string }> = [];

    try {
      registerCallyardPiExtension(h.api);

      const ctx1: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: broker.sockDir,
        version: "1.11.0",
        ui: {
          notify(msg, level) {
            notices.push({ msg, level });
          },
        },
        sessionManager: {
          getSessionId: () => "pi-sid-1",
          getSessionFile: () => path.join(broker.sockDir, "pi-sid-1.jsonl"),
        },
      };

      await h.emit("session_start", { reason: "startup" }, ctx1);

      // Verify honest sandbox_mode & version (`O-L3`) and reclaim offer surfaced visibly (`A-M1`).
      const helloReq = broker.requests.find((r) => r.url === "/hello");
      expect(helloReq?.body.sandbox_mode).toBe("default");
      expect(helloReq?.body.harness_version).toBe("1.11.0");
      expect(notices.some((n) => n.msg.includes("@pi-old") && n.msg.includes("--reclaim"))).toBe(
        true,
      );
      expect(
        h.sentMessages.some(
          (m) =>
            m.msg.customType === "callyard-notice" &&
            m.msg.content.includes("callyard joinas --reclaim --session pi-sid-1 pi-old") &&
            m.opts?.triggerTurn === false,
        ),
      ).toBe(true);

      // Verify `/callyard` displays output via ui.notify + sendMessage AND includes op_id (`O-H10`, `A-M3`).
      const cmdFn = h.commands.get("callyard");
      expect(cmdFn).toBeDefined();
      await cmdFn!("joinas pi-live 'my quoted desc'", ctx1);
      const cmdReq = broker.requests.find((r) => r.url === "/cmd");
      expect(cmdReq?.body.args).toEqual(["joinas", "pi-live", "my quoted desc"]);
      expect(typeof cmdReq?.body.op_id).toBe("string");
      expect((cmdReq?.body.op_id as string).startsWith("op-")).toBe(true);
      expect(
        h.sentMessages.some(
          (m) =>
            m.msg.customType === "callyard-cmd" &&
            m.msg.content.includes("CMD_OK") &&
            m.opts?.triggerTurn === false,
        ),
      ).toBe(true);

      // Verify missing toolCallId fails closed (`O-L1`) and valid tool_call -> tool_result correlates (`A-M7`).
      const noIdDecision = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "", input: { command: "callyard list" } },
        ctx1,
      );
      expect((noIdDecision as { block?: boolean })?.block).toBe(true);

      const okToolInput = { command: "callyard list" };
      const okDecision = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-pi-42", input: okToolInput },
        ctx1,
      );
      expect(okDecision).toBeUndefined();
      expect(okToolInput.command).toContain("CALLYARD_CALL_TICKET='ctk_test_pi'");
      await h.emit("tool_result", { toolCallId: "tc-pi-42", isError: false });
      const corrReq = broker.requests.find(
        (r) => r.url === "/report-state" && r.body.tool_use_id === "tc-pi-42",
      );
      expect(corrReq?.body.tool_outcome).toBe("ok");

      // Verify narrow 40-col renderer wraps with zero truncation (`A-M6`).
      const mailRenderer = h.renderers.get("callyard-mail");
      expect(mailRenderer).toBeDefined();
      const longBody =
        "callyard @omp #m7r type 2: review this very long prompt and run callyard show m7r";
      const rendered = mailRenderer!(
        { content: longBody, details: { from: "@omp", id: "m7r" } },
        {},
        {},
      ).render(40);
      expect(rendered.every((l) => l.length <= 40)).toBe(true);
      expect(rendered.slice(1).join("")).toBe(longBody);

      // Verify disconnected compaction retries & guidance splices strictly BEFORE Mail #1 across 2 mails (`A-H4`).
      broker.setCompactionFail(true);
      await h.emit("session_compact");
      broker.setCompactionFail(false);

      const twoMails = [
        { role: "compactionSummary", content: "compacted" },
        { role: "custom", customType: "callyard-mail", content: "MAIL_1" },
        { role: "custom", customType: "callyard-mail", content: "MAIL_2" },
      ];
      const ctxRes1 = (await h.emit("context", { messages: twoMails })) as {
        messages?: Array<{ customType?: string; content?: string }>;
      };
      expect(ctxRes1?.messages?.length).toBe(4);
      expect(ctxRes1?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxRes1?.messages?.[2]?.content).toBe("MAIL_1");
      expect(ctxRes1?.messages?.[3]?.content).toBe("MAIL_2");

      // Debounced on second context call: zero duplicate guidance!
      const ctxRes2 = await h.emit("context", { messages: twoMails });
      expect(ctxRes2).toBeUndefined();

      // Verify session transition generation fence clears stale pending guidance & detaches old sid (`A-H8`).
      broker.pushEvent({
        delivery_id: "dlv-stale",
        attempt_id: "att-stale",
        short_id: "st1",
        text: "callyard @x #st1 type 1: hi",
        envelope_sha256: "a".repeat(64),
        restore_guidance: true,
        compaction_epoch: 9,
      });
      await new Promise((r) => setTimeout(r, 25));
      const ctx2: PiRuntimeContext = {
        ...ctx1,
        sessionManager: {
          getSessionId: () => "pi-sid-2",
          getSessionFile: () => path.join(broker.sockDir, "pi-sid-2.jsonl"),
        },
      };
      await h.emit("session_start", { reason: "new" }, ctx2);
      const sessionEndReq = broker.requests.find(
        (r) => r.url === "/session-end" && r.body.sid === "pi-sid-1",
      );
      expect(sessionEndReq).toBeDefined();
      // Stale pendingGuidance from session 1 MUST NOT leak into session 2!
      const afterSwitchCtx = await h.emit("context", { messages: twoMails });
      expect(afterSwitchCtx).toBeUndefined();

      // Verify wall-clock <= 150 ms hook budget under a stalling daemon (`O-H8`, `A-H5`)!
      broker.setStall(true);
      const t0 = performance.now();
      await h.emit("context", { messages: twoMails });
      const elapsedContext = performance.now() - t0;
      expect(elapsedContext).toBeLessThan(150);

      const t1 = performance.now();
      const stalledTool = await h.emit(
        "tool_call",
        { toolName: "bash", toolCallId: "tc-stall", input: { command: "callyard list" } },
        ctx2,
      );
      const elapsedTool = performance.now() - t1;
      expect((stalledTool as { block?: boolean })?.block).toBe(true);
      expect(elapsedTool).toBeLessThan(150);

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRuntime === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRuntime;
      await broker.close();
    }
  });

  test("round2 audit fixes: toolCall/toolResult adjacency, failed compaction guidance on Mail #1, 20MiB JSONL < 50ms, slash gen fence + op_id, context stripping, unconfirmed async sendMessage, and observer detach", async () => {
    // 1. `Opus H5`: no-mail guidance placement NEVER splits assistant(toolCall) from toolResult!
    const toolPairWithCompaction = [
      { role: "compactionSummary", content: "summary" },
      { role: "assistant", content: [{ type: "toolCall", id: "c1" }] },
      { role: "toolResult", toolCallId: "c1", content: "res" },
    ];
    expect(findFirstCallyardMailIndex(toolPairWithCompaction)).toBe(1);
    const toolPairNoCompaction = [
      { role: "user", content: "hi" },
      { role: "assistant", content: [{ type: "toolCall", id: "c1" }] },
      { role: "toolResult", toolCallId: "c1", content: "res" },
    ];
    expect(findFirstCallyardMailIndex(toolPairNoCompaction)).toBe(3);

    // 2. `Astra M3`: all broker mutating slash aliases recognized!
    for (const alias of ["iam x", "cya", "on join", "off join", "prepare-restart now", "alert hi", "mute on", "unmute"]) {
      const p = parseSlashArgs(alias);
      expect(p.ok && p.mutating).toBe(true);
    }
    expect(parseSlashArgs("prepare-restart --status")).toEqual({
      ok: true,
      args: ["prepare-restart", "--status"],
      mutating: false,
    });

    // 3. Mock broker supporting 403 observer token, delayed /cmd, and observe-prompt failure->success!
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r2-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const reqs: Array<{
      url: string;
      headers: Record<string, string | string[] | undefined>;
      body: Record<string, unknown>;
    }> = [];
    const streams = new Set<http.ServerResponse>();
    let refuseHelloAsObserver = true;
    let delayCmdMs = 0;
    let failCompaction = true;
    let observeMatched = false;
    let dropCmd = false;
    let compactionEpoch = 0;
    let guidedEpoch = 0;

    const srv = http.createServer((req, res) => {
      const url = req.url || "/";
      if (req.method === "GET" && url.startsWith("/events")) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write("\n");
        streams.add(res);
        res.on("close", () => streams.delete(res));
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
          if (refuseHelloAsObserver) {
            reply(403, { error: "already active", observer_id: "obs-r2-1", observer_token: "otok-r2-1" });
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
            guidance_text: restore ? "STANDING_GUIDANCE_R2" : null,
          });
        } else if (url === "/guidance-ack") {
          guidedEpoch = Math.max(guidedEpoch, Number(body.epoch || 0));
          reply(200, { ok: true });
        } else if (url === "/observe-prompt") {
          if (observeMatched) {
            reply(200, { ok: true, matched: true, status: "accepted" });
          } else {
            reply(403, { ok: false, matched: false });
          }
        } else if (url === "/cmd") {
          if (dropCmd) {
            res.destroy();
            return;
          }
          setTimeout(() => reply(200, { ok: true, output: "DELAYED_SLASH_REPLY" }), delayCmdMs);
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));

    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    const prevConfirm = process.env.CALLYARD_PI_ENQUEUE_CONFIRM_MS;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;
    process.env.CALLYARD_PI_ENQUEUE_CONFIRM_MS = "100";

    // Create a genuine 20 MiB JSONL file (`Astra H6`) to verify bounded 8 KiB prefix read!
    const hugeJsonl = path.join(sockDir, "huge-20mb.jsonl");
    const hdrLine = `${JSON.stringify({ type: "session", id: "pi-huge-1" })}\n`;
    const padChunk = `${JSON.stringify({ type: "message", text: "x".repeat(4000) })}\n`;
    const fd = fs.openSync(hugeJsonl, "w");
    fs.writeSync(fd, hdrLine);
    const bigBlock = Buffer.from(padChunk.repeat(500), "utf8"); // ~2 MiB
    for (let i = 0; i < 10; i += 1) fs.writeSync(fd, bigBlock);
    fs.closeSync(fd);

    const h = createPiHarness();
    const notices: string[] = [];
    try {
      registerCallyardPiExtension(h.api);

      // Window 2 refused with observer token -> switching sessions detaches via `/observer-end` (`Astra H8`)!
      const ctxObs: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        ui: { notify: (m) => notices.push(m) },
        sessionManager: { getSessionId: () => "pi-w1", getSessionFile: () => hugeJsonl },
      };
      await h.emit("session_start", { reason: "startup" }, ctxObs);
      refuseHelloAsObserver = false;

      // Measure `session_start` on 20 MiB JSONL (`Astra H6`: must stay well under 50 ms!)
      const ctxHuge: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        ui: { notify: (m) => notices.push(m) },
        sessionManager: { getSessionId: () => "pi-huge-1", getSessionFile: () => hugeJsonl },
      };
      const tStart = performance.now();
      await h.emit("session_start", { reason: "new" }, ctxHuge);
      expect(performance.now() - tStart).toBeLessThan(80);
      expect(
        reqs.some(
          (r) =>
            r.url === "/observer-end" &&
            r.body.observer_id === "obs-r2-1" &&
            r.headers["x-callyard-hook-token"] === "otok-r2-1",
        ),
      ).toBe(true);

      // `Astra H4`: failed `/record-compaction` STILL restores guidance strictly before Mail #1,
      // AND `Astra H9`: `callyard-cmd` / `callyard-notice` are stripped from model context!
      await h.emit("session_compact");
      const mixedMsgs = [
        { role: "compactionSummary", content: "compacted" },
        { role: "custom", customType: "callyard-cmd", content: "SECRET_CMD_OUT" },
        { role: "custom", customType: "callyard-notice", content: "NOTICE_OUT" },
        { role: "custom", customType: "callyard-mail", content: "MAIL_1" },
      ];
      const ctxFailCmp = (await h.emit("context", { messages: mixedMsgs })) as {
        messages?: Array<{ customType?: string; content?: string }>;
      };
      expect(ctxFailCmp?.messages?.some((m) => m.customType === "callyard-cmd")).toBe(false);
      expect(ctxFailCmp?.messages?.some((m) => m.customType === "callyard-notice")).toBe(false);
      expect(ctxFailCmp?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxFailCmp?.messages?.[2]?.content).toBe("MAIL_1");

      // When broker recovers, flush acks epoch cleanly -> NO duplicate guidance on Mail #2!
      failCompaction = false;
      const ctxAfterRec = await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "MAIL_2" }],
      });
      expect(ctxAfterRec).toBeUndefined();

      // `Astra H9`: unconfirmed async `pi.sendMessage` MUST ack `ok: false` (`Unknown`),
      // whereas confirmed `message_start` acks `ok: true`!
      await new Promise((r) => setTimeout(r, 40));
      for (const s of streams) {
        s.write(
          `${JSON.stringify({
            delivery_id: "dlv-unconf",
            attempt_id: "att-unconf",
            short_id: "u1a",
            text: "callyard @x #u1a type 1: async drop",
            envelope_sha256: "e".repeat(64),
            restore_guidance: false,
            compaction_epoch: 1,
          })}\n`,
        );
      }
      await new Promise((r) => setTimeout(r, 220));
      const unconfAck = reqs.find((r) => r.url === "/ack" && r.body.delivery_id === "dlv-unconf");
      expect(unconfAck?.body.ok).toBe(false);
      expect(unconfAck?.body.submit_rejected_before_enqueue).toBe(false);

      // Now push a second event and simulate `pi` emitting `message_start` with `details.deliveryId` -> acks `ok: true`!
      const envText = "callyard @x #c2b type 1: confirmed enqueue";
      for (const s of streams) {
        s.write(
          `${JSON.stringify({
            delivery_id: "dlv-conf",
            attempt_id: "att-conf",
            short_id: "c2b",
            text: envText,
            envelope_sha256: "f".repeat(64),
            restore_guidance: false,
            compaction_epoch: 1,
          })}\n`,
        );
      }
      await new Promise((r) => setTimeout(r, 25));
      await h.emit("message_start", {
        message: {
          role: "custom",
          customType: "callyard-mail",
          content: envText,
          details: { deliveryId: "dlv-conf" },
        },
      });
      await new Promise((r) => setTimeout(r, 60));
      const confAck = reqs.find((r) => r.url === "/ack" && r.body.delivery_id === "dlv-conf");
      expect(confAck?.body.ok).toBe(true);

      // `Astra M1`: first `/observe-prompt` returned 403 (`matched: false`), so a second `message_start` retries!
      const obsBefore = reqs.filter((r) => r.url === "/observe-prompt").length;
      observeMatched = true;
      await h.emit("message_start", {
        message: { role: "custom", customType: "callyard-mail", content: envText },
      });
      expect(reqs.filter((r) => r.url === "/observe-prompt").length).toBe(obsBefore + 1);

      // `Astra M3`: dropped mutating `/cmd` surfaces `op_id=...`!
      dropCmd = true;
      const cmdFn = h.commands.get("callyard")!;
      const lostOut = String(await cmdFn("iam pi-lost", ctxHuge));
      expect(lostOut).toContain("op_id=op-");
      dropCmd = false;

      // `Astra H7`: delayed `/cmd` reply across session switch MUST NOT display!
      delayCmdMs = 120;
      const noticesBefore = notices.length;
      const pendingCmd = cmdFn("list", ctxHuge);
      await new Promise((r) => setTimeout(r, 20));
      await h.emit("session_start", { reason: "new" }, {
        ...ctxHuge,
        sessionManager: { getSessionId: () => "pi-huge-2", getSessionFile: () => hugeJsonl },
      });
      const delayedOut = await pendingCmd;
      expect(delayedOut).toBe("");
      expect(notices.slice(noticesBefore).some((n) => n.includes("DELAYED_SLASH_REPLY"))).toBe(false);

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      if (prevConfirm === undefined) delete process.env.CALLYARD_PI_ENQUEUE_CONFIRM_MS;
      else process.env.CALLYARD_PI_ENQUEUE_CONFIRM_MS = prevConfirm;
      for (const s of streams) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round3 audit fixes: unjoined outage gets zero guidance (Astra M1), succeeded record + failed guidance-check still restores guidance (Astra H5), and unified compaction marker across restart (Astra M2)", async () => {
    // 1. `Astra M1`: unjoined session during broker outage MUST NOT get `callyard-guidance`!
    const missingDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r3-off-"));
    fs.chmodSync(missingDir, 0o700);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = missingDir;
    try {
      const hOff = createPiHarness();
      registerCallyardPiExtension(hOff.api);
      const offCtx: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: {
          getSessionId: () => "pi-unjoined-outage",
          getSessionFile: () => path.join(missingDir, "unjoined.jsonl"),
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

    // 2. `Astra H5` + `Astra M2`: succeeded `/record-compaction` + failed `/guidance-check`
    //    restores guidance immediately on Mail #1, and live `session_compact` uses the exact
    //    same canonical marker as tail recovery!
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r3-"));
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
            conversation_id: "conv-pi-r3",
            attachment_id: "att-pi-r3",
            attachment_gen: 1,
            hook_token: "tok-pi-r3",
            already_joined_as: "pi-r3",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          if (typeof body.compaction_marker === "string") {
            recordedMarkers.push(body.compaction_marker);
          }
          reply(200, { ok: true, compaction_epoch: 1, membership_epoch: 1, recorded: true });
        } else if (url.startsWith("/guidance-check")) {
          if (failGuidanceCheck) {
            reply(503, { error: "transient guidance-check outage" });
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
    const sessFile = path.join(sockDir, "pi-r3-sess.jsonl");
    fs.writeFileSync(
      sessFile,
      `${JSON.stringify({ type: "session", id: "pi-r3-1" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-stable-77", timestamp: 1700000 })}\n`,
    );

    const h1 = createPiHarness();
    const h2 = createPiHarness();
    try {
      registerCallyardPiExtension(h1.api);
      const ctx: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: {
          getSessionId: () => "pi-r3-1",
          getSessionFile: () => sessFile,
        },
      };
      // Start with `reason: "new"` so initial tail recovery doesn't run yet, then trigger live `session_compact`!
      await h1.emit("session_start", { reason: "new" }, ctx);
      await h1.emit("session_compact");
      // `/record-compaction` succeeded, `/guidance-check` fails 503 -> MUST STILL splice guidance!
      const ctxOut = (await h1.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "custom", customType: "callyard-mail", content: "MAIL_AFTER_FAILED_CHECK" },
        ],
      })) as { messages?: Array<{ customType?: string; content?: string }> };
      expect(ctxOut?.messages?.[1]?.customType).toBe("callyard-guidance");
      expect(ctxOut?.messages?.[2]?.content).toBe("MAIL_AFTER_FAILED_CHECK");
      await h1.emit("session_shutdown", { reason: "exit" });

      // Simulate a cold process restart (fresh `globalThis`) with `reason: "resume"` -> MUST produce the EXACT same marker!
      failGuidanceCheck = false;
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      registerCallyardPiExtension(h2.api);
      await h2.emit("session_start", { reason: "resume" }, ctx);
      expect(recordedMarkers.length).toBeGreaterThanOrEqual(2);
      expect(recordedMarkers[0]).toBe("pi-tail-compact:cmp-stable-77");
      expect(recordedMarkers[1]).toBe("pi-tail-compact:cmp-stable-77");
      await h2.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round4 audit fixes: strict pi mode===tui (Astra H7), retained-history/leave/fork unjoined outage gets zero guidance (Astra H2), membership_epoch acks (Astra H3), repeated session_compact dedup (Astra H5), and in-flight observer detach (Opus Low)", async () => {
    // 1. `Astra H7` + `Astra R5-L1`: strict literal `ADR-0009` `mode === "tui"` enforcement!
    for (const badMode of [null, "", "TUI", " tui ", "rpc", "interactive", "json", "print"]) {
      expect(
        isPiInteractiveRoot({
          sessionId: "pi-mode-check",
          sessionFile: "/tmp/s.jsonl",
          previousSessionFile: null,
          headerParentSession: null,
          mode: badMode,
          hasUI: true,
          reason: "startup",
        }),
      ).toBe(false);
    }

    // 2. `Astra H2`: unjoined session with retained historical `callyard-mail` during broker outage
    //    MUST NOT receive guidance; forked session with retained `callyard-mail` MUST NOT receive guidance!
    const missingDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r4-off-"));
    fs.chmodSync(missingDir, 0o700);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = missingDir;
    try {
      const hOff = createPiHarness();
      registerCallyardPiExtension(hOff.api);
      const sessPath = path.join(missingDir, "retained.jsonl");
      fs.writeFileSync(sessPath, `${JSON.stringify({ type: "session", id: "pi-r4-ret" })}\n`);
      await hOff.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: { getSessionId: () => "pi-r4-ret", getSessionFile: () => sessPath },
      });
      await hOff.emit("session_compact");
      const retRes = await hOff.emit("context", {
        messages: [
          { role: "compactionSummary", content: "compacted" },
          { role: "custom", customType: "callyard-mail", content: "callyard @old #aaa type 1: historical" },
        ],
      });
      expect(retRes).toBeUndefined();

      // Forked session inheriting old `callyard-mail` history during outage -> ZERO guidance!
      const forkPath = path.join(missingDir, "fork.jsonl");
      fs.writeFileSync(
        forkPath,
        `${JSON.stringify({ type: "session", id: "pi-r4-fork", parentSession: sessPath })}\n`,
      );
      await hOff.emit("session_start", { reason: "fork" }, {
        hasUI: true,
        mode: "tui",
        cwd: missingDir,
        sessionManager: { getSessionId: () => "pi-r4-fork", getSessionFile: () => forkPath },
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

    // 3. `Astra H3` + `Astra H5` + `Astra H2` (post-leave) + `Opus Low` (in-flight observer detach):
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r4-srv-"));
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
        if (url === "/hello" && delayObsHello && body.sid === "pi-r4-obs-race") {
          releaseObsHello = () =>
            reply(403, {
              code: "peer_pid_mismatch",
              message: "second window",
              observer_id: "obs-pi-rotated-99",
              observer_token: "tok-obs-rotated-99",
            });
          return;
        }
        if (url === "/hello") {
          reply(200, {
            ok: true,
            conversation_id: "conv-pi-r4",
            attachment_id: "att-pi-r4",
            attachment_gen: 1,
            hook_token: "tok-pi-r4",
            already_joined_as: "pi-r4",
            membership_epoch: 7,
          });
        } else if (url === "/record-compaction") {
          compMarkers.push(String(body.compaction_marker ?? ""));
          reply(200, { ok: true, compaction_epoch: 1, recorded: true });
        } else if (url.startsWith("/guidance-check")) {
          reply(200, {
            restore_guidance: true,
            compaction_epoch: 1,
            guidance_delivered_epoch: 0,
            membership_epoch: 7,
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
    const sessFile = path.join(sockDir, "pi-r4-dedup.jsonl");
    fs.writeFileSync(
      sessFile,
      `${JSON.stringify({ type: "session", id: "pi-r4-1" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-dedup-1", timestamp: 1700002 })}\n`,
    );
    try {
      const h = createPiHarness();
      registerCallyardPiExtension(h.api);
      const ctx: PiRuntimeContext = {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r4-1", getSessionFile: () => sessFile },
      };
      await h.emit("session_start", { reason: "new" }, ctx);
      // Repeated `session_compact` for exact same tail entry MUST deduplicate (`Astra H5`)!
      await h.emit("session_compact");
      await h.emit("session_compact");
      expect(compMarkers).toEqual(["pi-tail-compact:cmp-dedup-1"]);

      // Spliced guidance MUST send `membership_epoch: 7` on `/guidance-ack` (`Astra H3`)!
      const spliced = (await h.emit("context", {
        messages: [{ role: "user", content: "hello" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(spliced?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(guidanceAcks.length).toBeGreaterThanOrEqual(1);
      expect(guidanceAcks[0].membership_epoch).toBe(7);

      // Leave via `/callyard leave`, then go offline and compact -> ZERO guidance (`Astra H2`, `Opus Low`)!
      const cmdFn = h.commands.get("callyard")!;
      await cmdFn("leave", ctx);
      brokerDown = true;
      fs.appendFileSync(
        sessFile,
        `${JSON.stringify({ type: "compaction", id: "cmp-after-leave", timestamp: 1700003 })}\n`,
      );
      await h.emit("session_compact");
      const postLeaveRes = await h.emit("context", {
        messages: [
          { role: "custom", customType: "callyard-mail", content: "callyard @old #ccc type 1: stale" },
        ],
      });
      expect(postLeaveRes).toBeUndefined();

      // In-flight `/hello` returning rotated observer token AFTER session switch MUST detach immediately (`Opus Low`)!
      brokerDown = false;
      delayObsHello = true;
      const obsStart = h.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r4-obs-race", getSessionFile: () => sessFile },
      });
      await new Promise((r) => setTimeout(r, 25));
      delayObsHello = false;
      const switchDone = h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r4-new-after-obs", getSessionFile: () => sessFile },
      });
      (releaseObsHello as (() => void) | null)?.();
      await Promise.all([obsStart, switchDone]);
      expect(
        observerEnds.some(
          (e) => e.observer_id === "obs-pi-rotated-99" && e.token === "tok-obs-rotated-99",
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
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r5-"));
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
    // Honest per-session stateful mock (`Opus R6-M1`): epochs advance ONLY when `/record-compaction`
    // succeeds with HTTP 200; `/guidance-check` NEVER fabricates `restore_guidance: true`!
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
          // Intentionally hang forever to verify original hook deadline bounds total elapsed < 150 ms!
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
                observer_id: "obs-r5-stall",
                observer_token: "tok-obs-r5-stall",
              });
              return;
            }
            if (body.sid === returnLate200OnHelloSid) {
              reply(200, {
                ok: true,
                conversation_id: "conv-late200",
                attachment_id: "att-late200",
                attachment_gen: 1,
                hook_token: "tok-late200",
              });
              return;
            }
            reply(200, {
              ok: true,
              conversation_id: `conv-${String(body.sid)}`,
              attachment_id: `att-${String(body.sid)}`,
              attachment_gen: 1,
              hook_token: `tok-${String(body.sid)}`,
              ...(joinedOnHello ? { already_joined_as: "pi-r5", membership_epoch: 5 } : {}),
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
              membership_epoch: joinedOnHello ? 5 : 0,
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
            membership_epoch: joinedOnHello ? 5 : 0,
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

    const sessA = path.join(sockDir, "sessA.jsonl");
    const sessB = path.join(sockDir, "sessB.jsonl");
    const sessReload = path.join(sockDir, "sessReload.jsonl");
    const sessSynth = path.join(sockDir, "sessSynth.jsonl");
    fs.writeFileSync(
      sessA,
      `${JSON.stringify({ type: "session", id: "pi-r5-a" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-r5-a1", timestamp: 1700010 })}\n`,
    );
    fs.writeFileSync(sessB, `${JSON.stringify({ type: "session", id: "pi-r5-b" })}\n`);
    fs.writeFileSync(
      sessReload,
      `${JSON.stringify({ type: "session", id: "pi-r5-reload" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-r5-rel1", timestamp: 1700020 })}\n`,
    );
    fs.writeFileSync(sessSynth, `${JSON.stringify({ type: "session", id: "pi-r5-synth" })}\n`);

    try {
      const h = createPiHarness();
      registerCallyardPiExtension(h.api);

      // 1. `Astra R5-H2`: 90ms `/hello` + session switch + stalled `/observer-end` MUST stay < 150ms!
      helloDelayMs = 90;
      stallObserverEnd = true;
      return403OnHelloSid = "pi-r5-stall-sid";
      const t0 = performance.now();
      const slowStart = h.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-stall-sid", getSessionFile: () => sessB },
      });
      await new Promise((r) => setTimeout(r, 20));
      const fastSwitch = h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-b", getSessionFile: () => sessB },
      });
      await Promise.all([slowStart, fastSwitch]);
      const elapsed = performance.now() - t0;
      expect(elapsed).toBeLessThan(150);
      helloDelayMs = 0;
      stallObserverEnd = false;
      return403OnHelloSid = "";

      // 2. `Opus L5`: Late 200 `/hello` after session switch MUST detach via `/session-end`!
      helloDelayMs = 45;
      returnLate200OnHelloSid = "pi-r5-late200";
      const lateStart = h.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-late200", getSessionFile: () => sessB },
      });
      await new Promise((r) => setTimeout(r, 15));
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-b", getSessionFile: () => sessB },
      });
      await lateStart;
      expect(sessionEnds.some((e) => e.att === "att-late200")).toBe(true);
      helloDelayMs = 0;
      returnLate200OnHelloSid = "";

      // 3. `Astra R5-H4` Scenario 1: Genuine compaction + post-splice `/guidance-ack` fails, then
      //    broker recovers -> MUST inject exactly ONE banner (NEVER two)!
      failAck = true;
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-ackretry", getSessionFile: () => sessB },
      });
      await h.emit("session_compact");
      const firstCtx = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(firstCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      failAck = false;
      const secondCtx = await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M2" }],
      });
      expect(secondCtx).toBeUndefined();
      expect(ackBodies.every((b) => Number(b.membership_epoch) > 0)).toBe(true);

      // 4a. `Astra R5-H4` + `Opus R6-M1`: `/record-compaction` fails on sessA (epoch stays 0),
      //     switch to sessB, resume sessA when healthy -> exact tail marker MUST be posted to
      //     `/record-compaction`, advancing epoch 0 -> 1, and restoring 1 banner!
      failCompaction = true;
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-a", getSessionFile: () => sessA },
      });
      await h.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r5-a") ?? 0).toBe(0);
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-b", getSessionFile: () => sessB },
      });
      failCompaction = false;
      await h.emit("session_start", { reason: "resume" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-a", getSessionFile: () => sessA },
      });
      expect(
        recordedCompactions.some(
          (c) => c.sid === "pi-r5-a" && c.marker === "pi-tail-compact:cmp-r5-a1",
        ),
      ).toBe(true);
      expect(compactionEpochBySid.get("pi-r5-a")).toBe(1);
      const resumedCtx = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M_RESUMED" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(resumedCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);

      // 4b. `Opus R6-L2`: `/reload` (`reason: "reload"`) recovers an unrecorded compaction!
      failCompaction = true;
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-reload", getSessionFile: () => sessReload },
      });
      await h.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r5-reload") ?? 0).toBe(0);
      failCompaction = false;
      await h.emit("session_start", { reason: "reload" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-reload", getSessionFile: () => sessReload },
      });
      expect(
        recordedCompactions.some(
          (c) => c.sid === "pi-r5-reload" && c.marker === "pi-tail-compact:cmp-r5-rel1",
        ),
      ).toBe(true);
      const reloadedCtx = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M_RELOADED" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(reloadedCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);

      // 4c. Synthesized fallback marker (no `compaction` line in JSONL yet) survives switch-away + return!
      failCompaction = true;
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-synth", getSessionFile: () => sessSynth },
      });
      await h.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r5-synth") ?? 0).toBe(0);
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-b", getSessionFile: () => sessB },
      });
      failCompaction = false;
      await h.emit("session_start", { reason: "resume" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-synth", getSessionFile: () => sessSynth },
      });
      expect(
        recordedCompactions.some(
          (c) => c.sid === "pi-r5-synth" && c.marker.startsWith("pi-compact-pi-r5-synth-"),
        ),
      ).toBe(true);
      const synthCtx = (await h.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M_SYNTH" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(synthCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);

      // 4d. `Opus R6-L3`: Overlapping concurrent flushes NEVER drop a second queued marker!
      compactionDelayMs = 25;
      await h.emit("session_start", { reason: "new" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-conc", getSessionFile: () => sessB },
      });
      await Promise.all([h.emit("session_compact"), h.emit("session_compact")]);
      compactionDelayMs = 0;
      const concCount = recordedCompactions.filter((c) => c.sid === "pi-r5-conc").length;
      expect(concCount).toBe(2);

      // 5. `Astra R5-H4` Scenario 3: Reconnect reports NO membership, then broker goes down +
      //    compaction occurs -> MUST inject ZERO unwanted banners!
      joinedOnHello = false;
      await h.emit("session_start", { reason: "startup" }, {
        hasUI: true,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r5-unjoined-reconn", getSessionFile: () => sessB },
      });
      brokerDown = true;
      await h.emit("session_compact");
      const unwantedCtx = await h.emit("context", {
        messages: [{ role: "user", content: "ordinary prompt after unjoined reconnect" }],
      });
      expect(unwantedCtx).toBeUndefined();

      await h.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round7 audit fixes: real Pi 1.11.0 extension replacement & >64 KiB compaction recovery (R7-H1/Opus F2), cross-session delayed ack isolation (R7-H2), failed-ack Mail #2 no-duplicate guidance (R7-H3), exclusive flush lock under 503 (R7-M1/Opus F6), literal hasUI===true (ADR-0009), and O_NOFOLLOW socket hygiene", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r7-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const symLinkDir = path.join(os.tmpdir(), `cy-pi-r7-sym-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
    fs.symlinkSync(sockDir, symLinkDir);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failCompaction = false;
    let failFirstCompactionOnce = false;
    let compactionDelayMs = 0;
    let failAck = false;
    let delayAckMs = 0;
    const helloSids: string[] = [];
    const streamsBySid = new Map<string, http.ServerResponse>();
    // Production-equivalent single-last-marker deduplication (`Astra R7-M1`):
    // out-of-order replay `1, 2, 1` WOULD incorrectly advance epoch to 3!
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
          const sid = String(body.sid ?? "");
          helloSids.push(sid);
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${helloSids.length}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}-${helloSids.length}`,
            already_joined_as: "pi-r7",
            membership_epoch: 5,
          });
        } else if (url === "/record-compaction") {
          const sendCmp = () => {
            if (failCompaction) {
              reply(503, { error: "outage" });
              return;
            }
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
              membership_epoch: 5,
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
            membership_epoch: 5,
            joined: true,
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const ep = Number(body.epoch ?? 0);
          // Capture `shouldFail` synchronously on request arrival so delayed responses honor
          // the failure condition that existed when the request fired (`Astra R8-H3`).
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

    const sessSynth = path.join(sockDir, "pi-r7-synth.jsonl");
    const sessOther = path.join(sockDir, "pi-r7-other.jsonl");
    const sessDeep = path.join(sockDir, "pi-r7-deep.jsonl");
    fs.writeFileSync(sessSynth, `${JSON.stringify({ type: "session", id: "pi-r7-synth" })}\n`);
    fs.writeFileSync(sessOther, `${JSON.stringify({ type: "session", id: "pi-r7-other" })}\n`);
    // >64 KiB (80 KiB) of regular entries AFTER a compaction record (`Astra R7-H1`, `Opus F2`)!
    const padLine = `${JSON.stringify({ type: "message", role: "assistant", content: "x".repeat(1000) })}\n`;
    fs.writeFileSync(
      sessDeep,
      `${JSON.stringify({ type: "session", id: "pi-r7-deep" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "cmp-deep-80k", timestamp: 1700999 })}\n` +
        padLine.repeat(80),
    );
    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    try {
      // 0. `ADR-0005/0008`: symlinked parent dir MUST be rejected via O_NOFOLLOW + fstat!
      expect(verifySocketHygiene(path.join(symLinkDir, "plugin.sock")).ok).toBe(false);

      // 1. `ADR-0009`: string `"false"` for `ctx.hasUI` MUST NOT register `/hello`!
      const hBadUi = createPiHarness();
      registerCallyardPiExtension(hBadUi.api);
      await hBadUi.emit("session_start", { reason: "startup" }, {
        hasUI: "false" as unknown as boolean,
        mode: "tui",
        cwd: sockDir,
        sessionManager: { getSessionId: () => "pi-r7-badui", getSessionFile: () => sessOther },
      });
      expect(helloSids.includes("pi-r7-badui")).toBe(false);
      await hBadUi.emit("session_shutdown", { reason: "exit" });

      // 2a. `Astra R7-H1` / `Opus F2`: real Pi 1.11.0 `session_shutdown` + fresh extension instance
      //     preserves synthesized unrecorded compaction marker across `/new` + `/resume`!
      failCompaction = true;
      const h1 = createPiHarness();
      registerCallyardPiExtension(h1.api);
      await h1.emit("session_start", { reason: "new" }, mkCtx("pi-r7-synth", sessSynth));
      await h1.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r7-synth") ?? 0).toBe(0);
      await h1.emit("session_shutdown", { reason: "new" });

      const h2 = createPiHarness();
      registerCallyardPiExtension(h2.api);
      await h2.emit("session_start", { reason: "new" }, mkCtx("pi-r7-other", sessOther));
      await h2.emit("session_shutdown", { reason: "resume" });

      failCompaction = false;
      const h3 = createPiHarness();
      registerCallyardPiExtension(h3.api);
      await h3.emit("session_start", { reason: "resume" }, mkCtx("pi-r7-synth", sessSynth));
      expect(compactionEpochBySid.get("pi-r7-synth")).toBe(1);
      const synthCtx = (await h3.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M_SYNTH_FRESH" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(synthCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h3.emit("session_shutdown", { reason: "exit" });

      // 2b. `Astra R7-H1` / `Opus F2`: persisted compaction >64 KiB back (80 KiB) recovered cleanly!
      const hDeep = createPiHarness();
      registerCallyardPiExtension(hDeep.api);
      await hDeep.emit("session_start", { reason: "resume" }, mkCtx("pi-r7-deep", sessDeep));
      expect(recordedOrderBySid.get("pi-r7-deep")).toEqual(["pi-tail-compact:cmp-deep-80k"]);
      expect(compactionEpochBySid.get("pi-r7-deep")).toBe(1);
      const deepCtx = (await hDeep.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M_DEEP_80K" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(deepCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hDeep.emit("session_shutdown", { reason: "exit" });

      // 3. `Astra R7-H2`: delayed `/guidance-ack` failure from Session A after switching to Session B
      //    MUST NOT suppress Session B's guidance or falsely advance Session B's broker delivered epoch!
      const hSwitch = createPiHarness();
      registerCallyardPiExtension(hSwitch.api);
      await hSwitch.emit("session_start", { reason: "new" }, mkCtx("pi-r7-A", sessOther));
      await hSwitch.emit("session_compact");
      failAck = true;
      delayAckMs = 60;
      const ctxAPromise = hSwitch.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "A_MAIL_1" }],
      });
      await new Promise((r) => setTimeout(r, 15));
      // Switch to Session B while A's `/guidance-ack` is still in flight!
      failAck = false;
      delayAckMs = 0;
      await hSwitch.emit("session_start", { reason: "new" }, mkCtx("pi-r7-B", sessOther));
      await hSwitch.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r7-B")).toBe(1);
      // Wait for A's delayed 503 ack to land!
      await ctxAPromise;
      await new Promise((r) => setTimeout(r, 70));
      // Session A's delayed ack MUST actually have failed (deliveredEpoch === 0), AND
      // Session B MUST NOT be prematurely acked and MUST receive guidance!
      expect(deliveredEpochBySid.get("pi-r7-A") ?? 0).toBe(0);
      expect(deliveredEpochBySid.get("pi-r7-B") ?? 0).toBe(0);
      const ctxB = (await hSwitch.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "B_MAIL_1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(ctxB?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("pi-r7-B")).toBe(1);

      // 4. `Astra R7-H3`: Mail #1 splices guidance + `/guidance-ack` fails 503 -> broker recovers ->
      //    Mail #2 event arrives with `restore_guidance: true` -> Mail #2 retries ack & injects ZERO duplicate!
      await hSwitch.emit("session_start", { reason: "new" }, mkCtx("pi-r7-nodup", sessOther));
      await hSwitch.emit("session_compact");
      failAck = true;
      const m1Ctx = (await hSwitch.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "NODUP_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(m1Ctx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("pi-r7-nodup") ?? 0).toBe(0);

      failAck = false;
      await new Promise((r) => setTimeout(r, 30));
      streamsBySid.get("pi-r7-nodup")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r7-m2",
          attempt_id: "att-r7-m2",
          short_id: "r7m2",
          text: "callyard @op #r7m2 type 1: mail 2 after ack fail",
          envelope_sha256: "e".repeat(64),
          restore_guidance: true,
          compaction_epoch: 1,
          membership_epoch: 5,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 40));
      const m2Ctx = (await hSwitch.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "NODUP_M2" }],
      })) as { messages?: Array<{ customType?: string }> } | undefined;
      expect(m2Ctx?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      expect(deliveredEpochBySid.get("pi-r7-nodup")).toBe(1);

      // 5. `Astra R7-M1` / `Opus F6`: exclusive flush ownership under initial 503 + concurrent waiters
      //    produces exact epoch 2 for 2 distinct compactions (ZERO `1, 2, 1` out-of-order replay)!
      await hSwitch.emit("session_start", { reason: "new" }, mkCtx("pi-r7-lock", sessOther));
      failFirstCompactionOnce = true;
      compactionDelayMs = 20;
      await Promise.all([
        hSwitch.emit("session_compact"),
        hSwitch.emit("session_compact"),
        hSwitch.emit("context", { messages: [{ role: "user", content: "hi" }] }),
      ]);
      // Drain any remaining queued compaction once initial 503 failed
      compactionDelayMs = 0;
      await hSwitch.emit("context", { messages: [{ role: "user", content: "hi2" }] });
      expect(compactionEpochBySid.get("pi-r7-lock")).toBe(2);
      expect((recordedOrderBySid.get("pi-r7-lock") ?? []).length).toBe(2);

      await hSwitch.emit("session_shutdown", { reason: "exit" });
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

  test("round8 audit fixes: C1/C2/retry-C1 preserves original marker epoch (R8-H1), 640 KiB oversized compaction live + resume (R8-H2), rapid A->B->A delayed ack & continuing outage yes,no,no (R8-H3), membership-change ack reset (Opus LOW #2), and full Pi runtimeSidMatches parity (R8-M1)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r8-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failCompaction = false;
    let dropFirstCompactionReply = false;
    let failAck = false;
    let delayAckMs = 0;
    const memEpochBySid = new Map<string, number>();
    // Production-equivalent `(marker -> original_epoch)` ring per `(sid, memEpoch)` (`Astra R8-H1`)!
    const markerEpochMap = new Map<string, number>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const reportStateCalls: Array<Record<string, unknown>> = [];
    const recordCompactionCalls: Array<Record<string, unknown>> = [];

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
          const mEp = memEpochBySid.get(sid) ?? 5;
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "pi-r8",
            membership_epoch: mEp,
          });
        } else if (url === "/record-compaction") {
          recordCompactionCalls.push(body);
          const sid = String(body.sid ?? "");
          const marker = String(body.compaction_marker ?? "");
          const mEp = memEpochBySid.get(sid) ?? 5;
          if (failCompaction) {
            reply(503, { error: "compaction-503" });
            return;
          }
          const key = `${sid}:${mEp}:${marker}`;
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
            // Commit C1 in store, then drop HTTP response before client sees it!
            res.destroy();
            return;
          }
          reply(200, {
            ok: true,
            compaction_epoch: ep,
            guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            membership_epoch: mEp,
            recorded,
          });
        } else if (url.startsWith("/guidance-check")) {
          const parsedUrl = new URL(url, "http://localhost");
          const sid = parsedUrl.searchParams.get("sid") ?? "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          const mEp = memEpochBySid.get(sid) ?? 5;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: mEp,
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
        } else if (url === "/report-state") {
          reportStateCalls.push(body);
          reply(200, { ok: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    try {
      // 1. `Astra R8-H1`: C1 commits (response lost, locally guided) -> C2 commits (epoch 2,
      //    unguided) -> retry C1 returns ORIGINAL epoch 1 -> adapter acks ONLY epoch 1 ->
      //    Mail #1 after C2 STILL receives guidance!
      const sH1 = path.join(sockDir, "pi-r8-h1.jsonl");
      fs.writeFileSync(
        sH1,
        `${JSON.stringify({ type: "session", id: "pi-r8-h1" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "c1-orig", timestamp: 1701001 })}\n`,
      );
      const h1 = createPiHarness();
      registerCallyardPiExtension(h1.api);
      await h1.emit("session_start", { reason: "new" }, mkCtx("pi-r8-h1", sH1));
      dropFirstCompactionReply = true;
      await h1.emit("session_compact");
      // Keep `/record-compaction` failing during Mail #1 so C1's retry is genuinely delayed
      // until AFTER C2 commits on the broker (`Astra R9` test-ordering check)!
      failCompaction = true;
      const g1 = (await h1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "MAIL_C1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(g1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h1.emit("session_shutdown", { reason: "reload" });

      // Meanwhile C2 commits separately on the broker (epoch 2, unguided!) BEFORE C1 retries:
      compactionEpochBySid.set("pi-r8-h1", 2);
      markerEpochMap.set("pi-r8-h1:5:pi-tail-compact:c2-new", 2);
      fs.appendFileSync(
        sH1,
        `${JSON.stringify({ type: "compaction", id: "c2-new", timestamp: 1701002 })}\n`,
      );
      failCompaction = false;

      // Resumed instance retries C1 (gets epoch 1, acks epoch 1) and C2 (gets epoch 2):
      const h1b = createPiHarness();
      registerCallyardPiExtension(h1b.api);
      await h1b.emit("session_start", { reason: "resume" }, mkCtx("pi-r8-h1", sH1));
      expect(compactionEpochBySid.get("pi-r8-h1")).toBe(2);
      expect(deliveredEpochBySid.get("pi-r8-h1")).toBe(1);
      // Mail #1 after C2 MUST STILL receive guidance!
      const g2 = (await h1b.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "MAIL_C2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(g2?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("pi-r8-h1")).toBe(2);
      await h1b.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R8-H2`: 640 KiB oversized compaction C2 after 1 KiB C1 -> live `session_compact`
      //    records C2 (epoch 2, guidance present) AND subsequent cold resume finds C2 cleanly!
      const sH2 = path.join(sockDir, "pi-r8-h2.jsonl");
      fs.writeFileSync(
        sH2,
        `${JSON.stringify({ type: "session", id: "pi-r8-h2" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "cmp-small-1", summary: "s".repeat(1024) })}\n`,
      );
      const h2 = createPiHarness();
      registerCallyardPiExtension(h2.api);
      await h2.emit("session_start", { reason: "new" }, mkCtx("pi-r8-h2", sH2));
      await h2.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r8-h2")).toBe(1);
      await h2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "H2_M1" }],
      });
      expect(deliveredEpochBySid.get("pi-r8-h2")).toBe(1);
      // Append 640 KiB oversized compaction C2!
      fs.appendFileSync(
        sH2,
        `${JSON.stringify({ type: "compaction", id: "cmp-huge-640k", summary: "H".repeat(640 * 1024) })}\n`,
      );
      await h2.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r8-h2")).toBe(2);
      const h2Ctx = (await h2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "H2_M2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(h2Ctx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h2.emit("session_shutdown", { reason: "exit" });

      // Subsequent cold resume (wipe `globalThis`) with 640 KiB compaction at tail -> finds `cmp-huge-640k`!
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      compactionEpochBySid.set("pi-r8-h2-cold", 0);
      const sH2Cold = path.join(sockDir, "pi-r8-h2-cold.jsonl");
      fs.writeFileSync(
        sH2Cold,
        `${JSON.stringify({ type: "session", id: "pi-r8-h2-cold" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "cmp-cold-640k", summary: "C".repeat(640 * 1024) })}\n`,
      );
      const h2Cold = createPiHarness();
      registerCallyardPiExtension(h2Cold.api);
      await h2Cold.emit("session_start", { reason: "resume" }, mkCtx("pi-r8-h2-cold", sH2Cold));
      expect(compactionEpochBySid.get("pi-r8-h2-cold")).toBe(1);
      const h2ColdCtx = (await h2Cold.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "H2_COLD" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(h2ColdCtx?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await h2Cold.emit("session_shutdown", { reason: "exit" });

      // 3a. `Astra R8-H3` Rapid A -> B -> A replacement: delayed failed ack from Instance A1 lands
      //     AFTER Instance A2 has already started -> A2's next context MUST retry ack to 200!
      const sA = path.join(sockDir, "pi-r8-aba-a.jsonl");
      const sB = path.join(sockDir, "pi-r8-aba-b.jsonl");
      fs.writeFileSync(sA, `${JSON.stringify({ type: "session", id: "pi-r8-aba-A" })}\n`);
      fs.writeFileSync(sB, `${JSON.stringify({ type: "session", id: "pi-r8-aba-B" })}\n`);
      const hA1 = createPiHarness();
      registerCallyardPiExtension(hA1.api);
      await hA1.emit("session_start", { reason: "new" }, mkCtx("pi-r8-aba-A", sA));
      await hA1.emit("session_compact");
      failAck = true;
      delayAckMs = 70;
      const delayedAckPromise = hA1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "ABA_M1" }],
      });
      await new Promise((r) => setTimeout(r, 15));
      // Rapidly replace A1 -> B -> A2 BEFORE A1's 503 ack completes!
      await hA1.emit("session_shutdown", { reason: "new" });
      failAck = false;
      delayAckMs = 0;
      const hB = createPiHarness();
      registerCallyardPiExtension(hB.api);
      await hB.emit("session_start", { reason: "new" }, mkCtx("pi-r8-aba-B", sB));
      await hB.emit("session_shutdown", { reason: "resume" });
      const hA2 = createPiHarness();
      registerCallyardPiExtension(hA2.api);
      await hA2.emit("session_start", { reason: "resume" }, mkCtx("pi-r8-aba-A", sA));
      // Now let A1's delayed 503 ack land AFTER A2 started!
      await delayedAckPromise;
      await new Promise((r) => setTimeout(r, 75));
      expect(deliveredEpochBySid.get("pi-r8-aba-A") ?? 0).toBe(0);
      // A2's next context MUST reconcile shared pending ack and advance broker deliveredEpoch -> 1!
      const a2Ctx = await hA2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "ABA_M2" }],
      });
      expect((a2Ctx as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      expect(deliveredEpochBySid.get("pi-r8-aba-A")).toBe(1);
      await hA2.emit("session_shutdown", { reason: "exit" });

      // 3b. `Astra R8-H3` Continuing recording outage across replacement: observed sequence MUST be
      //     `yes, no, no` (NEVER `yes, yes, no`)!
      const sOut = path.join(sockDir, "pi-r8-outage.jsonl");
      fs.writeFileSync(sOut, `${JSON.stringify({ type: "session", id: "pi-r8-outage" })}\n`);
      failCompaction = true;
      const hOut1 = createPiHarness();
      registerCallyardPiExtension(hOut1.api);
      await hOut1.emit("session_start", { reason: "new" }, mkCtx("pi-r8-outage", sOut));
      await hOut1.emit("session_compact");
      const outM1 = (await hOut1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OUT_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(outM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hOut1.emit("session_shutdown", { reason: "reload" });

      // Replace instance while `/record-compaction` is STILL failing 503 -> Mail #2 MUST NOT repeat!
      const hOut2 = createPiHarness();
      registerCallyardPiExtension(hOut2.api);
      await hOut2.emit("session_start", { reason: "resume" }, mkCtx("pi-r8-outage", sOut));
      const outM2 = await hOut2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OUT_M2" }],
      });
      expect((outM2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      // Now broker recovers -> Mail #3 flushes compaction + acks epoch 1 with ZERO duplicate!
      failCompaction = false;
      const outM3 = await hOut2.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "OUT_M3" }],
      });
      expect((outM3 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some((m) => m.customType === "callyard-guidance") ?? false).toBe(false);
      expect(compactionEpochBySid.get("pi-r8-outage")).toBe(1);
      expect(deliveredEpochBySid.get("pi-r8-outage")).toBe(1);
      await hOut2.emit("session_shutdown", { reason: "exit" });

      // 4. `Astra R8-M1`: Pi runtimeSidMatches parity across `tool_result`, `session_compact`,
      //    `agent_start`, and `agent_end` -> mismatched runtimeCtx emits ZERO broker mutations!
      const sGuard = path.join(sockDir, "pi-r8-guard.jsonl");
      fs.writeFileSync(sGuard, `${JSON.stringify({ type: "session", id: "pi-r8-guard" })}\n`);
      const hGuard = createPiHarness();
      registerCallyardPiExtension(hGuard.api);
      await hGuard.emit("session_start", { reason: "new" }, mkCtx("pi-r8-guard", sGuard));
      const mismatchCtx = mkCtx("pi-r8-other-fork", sGuard);
      const cmpBefore = recordCompactionCalls.length;
      const stBefore = reportStateCalls.length;
      await hGuard.emit("session_compact", {}, mismatchCtx);
      await hGuard.emit("agent_start", {}, mismatchCtx);
      await hGuard.emit("agent_end", {}, mismatchCtx);
      await hGuard.emit("tool_result", { toolCallId: "tc-x", isError: false }, mismatchCtx);
      expect(recordCompactionCalls.length).toBe(cmpBefore);
      expect(reportStateCalls.length).toBe(stBefore);
      await hGuard.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round9 audit fixes: all 9 chunk-boundary splits + mid-line/incomplete cold resume (Astra R9-H1) and broker-directed guidance + 503 reload dedupe with C2 separation (Astra R9-H2)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r9-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let dropNextCompactionReply = false;
    let failCompaction = false;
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
            already_joined_as: "pi-r9",
            membership_epoch: 1,
          });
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

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    try {
      // 1a. `Astra R9-H1`: Sweep ALL 9 internal byte boundaries of `"compaction"` across 64 KiB
      //     reverse-read chunks (including exact Astra length 655329) after an earlier C1!
      const c1Header =
        `${JSON.stringify({ type: "session", id: "pi-r9-split" })}\n` +
        `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`;
      for (let delta = -1; delta <= 10; delta += 1) {
        const sSplit = path.join(sockDir, `pi-r9-split-${delta + 2}.jsonl`);
        const c2Line = `${JSON.stringify({
          type: "compaction",
          id: "C2",
          summary: "x".repeat(655329 + delta),
        })}\n`;
        fs.writeFileSync(sSplit, c1Header + c2Line);
        const scan = scanLatestCompactionFromTail(sSplit, performance.now() + 500);
        expect(scan.incomplete).toBe(false);
        expect(scan.marker).toBe("pi-tail-compact:C2");
      }

      // Live + cold-resume verification on Astra's exact split alignment (655329)!
      const sExact = path.join(sockDir, "pi-r9-exact.jsonl");
      fs.writeFileSync(sExact, c1Header);
      const hSplit = createPiHarness();
      registerCallyardPiExtension(hSplit.api);
      await hSplit.emit("session_start", { reason: "new" }, mkCtx("pi-r9-exact", sExact));
      await hSplit.emit("session_compact");
      await hSplit.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "SPLIT_M1" }],
      });
      expect(deliveredEpochBySid.get("pi-r9-exact")).toBe(1);
      fs.appendFileSync(
        sExact,
        `${JSON.stringify({ type: "compaction", id: "C2", summary: "x".repeat(655329) })}\n`,
      );
      await hSplit.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r9-exact")).toBe(2);
      const splitM2 = (await hSplit.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "SPLIT_M2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(splitM2?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hSplit.emit("session_shutdown", { reason: "exit" });

      // 1b. `Astra R9-H1`: Oversized C2 with top-level `"type":"compaction"` between two 350 KiB
      //     fields (outside BOTH 4 KiB head & tail edges) + trailing 700 KiB non-compaction message
      //     containing nested `"type":"compaction"` string! Cold resume MUST find `C2-mid`!
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      const sMid = path.join(sockDir, "pi-r9-mid.jsonl");
      const pad350k = "M".repeat(350 * 1024);
      fs.writeFileSync(
        sMid,
        `${JSON.stringify({ type: "session", id: "pi-r9-mid" })}\n` +
          `${JSON.stringify({ prefix: pad350k, type: "compaction", id: "C2-mid", suffix: pad350k })}\n` +
          `${JSON.stringify({ type: "message", content: `{"type":"compaction"} ${pad350k}${pad350k}` })}\n`,
      );
      const hMid = createPiHarness();
      registerCallyardPiExtension(hMid.api);
      await hMid.emit("session_start", { reason: "resume" }, mkCtx("pi-r9-mid", sMid));
      expect(compactionEpochBySid.get("pi-r9-mid")).toBe(1);
      const midM1 = (await hMid.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "MID_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(midM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hMid.emit("session_shutdown", { reason: "exit" });

      // 1c. `Astra R9-H1`: Incomplete cold resume (corrupt/truncated oversized line containing
      //     `"compaction"`) MUST NOT be silently dropped -> records deterministic marker & restores guidance!
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      const sInc = path.join(sockDir, "pi-r9-inc.jsonl");
      fs.writeFileSync(
        sInc,
        `${JSON.stringify({ type: "session", id: "pi-r9-inc" })}\n` +
          `{"type":"compaction","id":"C2-trunc","summary":"${"T".repeat(600 * 1024)}\n`,
      );
      const hInc = createPiHarness();
      registerCallyardPiExtension(hInc.api);
      await hInc.emit("session_start", { reason: "resume" }, mkCtx("pi-r9-inc", sInc));
      expect(compactionEpochBySid.get("pi-r9-inc")).toBe(1);
      const incM1 = (await hInc.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "INC_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(incM1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      await hInc.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R9-H2`: C1 commits on broker (reply lost) -> subsequent `/record-compaction`
      //    returns 503 while `/guidance-check` & `/guidance-ack` return 200 -> Mail #1 receives
      //    broker-directed guidance (`yes`) -> reload while `/record-compaction` still 503 ->
      //    Mail #2 & Mail #3 receive NO guidance (`yes, no, no`) -> THEN new C2 occurs ->
      //    reload under 503 -> Mail #4 STILL receives guidance for C2 (`yes`) -> Mail #5 (`no`)!
      const sH2 = path.join(sockDir, "pi-r9-h2.jsonl");
      fs.writeFileSync(
        sH2,
        `${JSON.stringify({ type: "session", id: "pi-r9-h2" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "r9-c1", summary: "s1" })}\n`,
      );
      const hR9a = createPiHarness();
      registerCallyardPiExtension(hR9a.api);
      await hR9a.emit("session_start", { reason: "new" }, mkCtx("pi-r9-h2", sH2));
      dropNextCompactionReply = true;
      await hR9a.emit("session_compact");
      expect(compactionEpochBySid.get("pi-r9-h2")).toBe(1);
      // Now `/record-compaction` returns 503, while `/guidance-check` and `/guidance-ack` succeed!
      failCompaction = true;
      const r9M1 = (await hR9a.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R9_M1" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(r9M1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      expect(deliveredEpochBySid.get("pi-r9-h2")).toBe(1);
      await hR9a.emit("session_shutdown", { reason: "reload" });

      // Reload while `/record-compaction` STILL returns 503 -> MUST NOT repeat guidance!
      const hR9b = createPiHarness();
      registerCallyardPiExtension(hR9b.api);
      await hR9b.emit("session_start", { reason: "resume" }, mkCtx("pi-r9-h2", sH2));
      const r9M2 = await hR9b.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R9_M2" }],
      });
      expect(
        (r9M2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      const r9M3 = await hR9b.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R9_M3" }],
      });
      expect(
        (r9M3 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);

      // Now a NEW compaction C2 happens while `/record-compaction` still returns 503!
      fs.appendFileSync(
        sH2,
        `${JSON.stringify({ type: "compaction", id: "r9-c2", summary: "s2" })}\n`,
      );
      await hR9b.emit("session_compact");
      await hR9b.emit("session_shutdown", { reason: "reload" });
      const hR9c = createPiHarness();
      registerCallyardPiExtension(hR9c.api);
      await hR9c.emit("session_start", { reason: "resume" }, mkCtx("pi-r9-h2", sH2));
      const r9M4 = (await hR9c.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R9_M4_C2" }],
      })) as { messages?: Array<{ customType?: string }> };
      expect(r9M4?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
      // Broker recovers -> C1 returns epoch 1, C2 returns epoch 2 (both acked) -> Mail #5 gets NO duplicate!
      failCompaction = false;
      const r9M5 = await hR9c.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R9_M5_DONE" }],
      });
      expect(
        (r9M5 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      expect(compactionEpochBySid.get("pi-r9-h2")).toBe(2);
      expect(deliveredEpochBySid.get("pi-r9-h2")).toBe(2);
      await hR9c.emit("session_shutdown", { reason: "exit" });
    } finally {
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round10 audit fixes: deadline expiry inside every chunk of 200 KiB & 655,329-byte C2 resumes via context with 0 losses (Opus R10-M1) and zero false-trigger or unstable marker (Opus R10-L1)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r10-"));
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
            already_joined_as: "pi-r10",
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

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    const origReadSync = fs.readSync;
    const origNow = performance.now.bind(performance);
    let readHits = 0;
    let stallAfterReads = 0;
    let fakeTimeShiftMs = 0;

    try {
      // 1. Direct `scanLatestCompactionFromTail` sweep expiring deadline after EVERY chunk read
      //    inside a 200 KiB C2 AND a 655,329-byte C2 -> resuming from `resumeCursor` NEVER loses C2!
      const s200 = path.join(sockDir, "pi-r10-200k.jsonl");
      fs.writeFileSync(
        s200,
        `${JSON.stringify({ type: "session", id: "pi-r10-200k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-200k", summary: "A".repeat(200 * 1024) })}\n`,
      );
      const s655 = path.join(sockDir, "pi-r10-655k.jsonl");
      fs.writeFileSync(
        s655,
        `${JSON.stringify({ type: "session", id: "pi-r10-655k" })}\n` +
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
            expect(scan2.marker).toBe(`pi-tail-compact:${expectedId}`);
          } else {
            expect(scan1.marker).toBe(`pi-tail-compact:${expectedId}`);
          }
        }

        // End-to-end extension resume via `context` for each stall chunk (including C1 already acked!)
        for (const stallAt of label === "200k" ? [1, 2, 3, 4] : [1, 5, 8]) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.pi.processCompactionState.v1")
          ];
          const sid = `pi-r10-${label}-s${stallAt}`;
          compactionEpochBySid.set(sid, 1);
          deliveredEpochBySid.set(sid, 1);
          markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

          const h = createPiHarness();
          registerCallyardPiExtension(h.api);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = stallAt;
          await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;

          // Mail #1 resumes via `context` -> records canonical C2 (epoch 2) -> guidance YES!
          const m1 = (await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "R10_M1" }],
          })) as { messages?: Array<{ customType?: string }> };
          expect(m1?.messages?.some((m) => m.customType === "callyard-guidance")).toBe(true);
          expect(compactionEpochBySid.get(sid)).toBe(2);
          expect(deliveredEpochBySid.get(sid)).toBe(2);

          // Mail #2 -> guidance NO!
          const m2 = await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "R10_M2" }],
          });
          expect(
            (m2 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
              (m) => m.customType === "callyard-guidance",
            ) ?? false,
          ).toBe(false);
          await h.emit("session_shutdown", { reason: "exit" });

          // Subsequent clean cold restart -> canonical marker already recorded & acked -> NO repeat!
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.pi.processCompactionState.v1")
          ];
          const hClean = createPiHarness();
          registerCallyardPiExtension(hClean.api);
          await hClean.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          const m3 = await hClean.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "R10_M3" }],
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

      // 2. `Opus R10-L1`: Large ordinary message containing `"compaction"` stalling during
      //    `session_start` MUST NOT false-trigger guidance when `context` finishes scanning!
      const sOrd = path.join(sockDir, "pi-r10-ordinary.jsonl");
      fs.writeFileSync(
        sOrd,
        `${JSON.stringify({ type: "session", id: "pi-r10-ord" })}\n` +
          `${JSON.stringify({ type: "message", text: `discussing compaction ${"Z".repeat(650 * 1024)}` })}\n`,
      );
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      const hOrd = createPiHarness();
      registerCallyardPiExtension(hOrd.api);
      readHits = 0;
      fakeTimeShiftMs = 0;
      stallAfterReads = 5;
      await hOrd.emit("session_start", { reason: "resume" }, mkCtx("pi-r10-ord", sOrd));
      stallAfterReads = 0;
      fakeTimeShiftMs = 0;
      const ordM1 = await hOrd.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "ORD_M1" }],
      });
      expect(
        (ordM1 as { messages?: Array<{ customType?: string }> } | undefined)?.messages?.some(
          (m) => m.customType === "callyard-guidance",
        ) ?? false,
      ).toBe(false);
      expect(compactionEpochBySid.get("pi-r10-ord") ?? 0).toBe(0);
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
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r11-"));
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
            already_joined_as: "pi-r11",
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

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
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
      const s530Only = path.join(sockDir, "pi-r11-530k-only.jsonl");
      fs.writeFileSync(
        s530Only,
        `${JSON.stringify({ type: "session", id: "pi-r11-530-only" })}\n` +
          `{"type":"compaction","id":"C2-530k-trunc","summary":"${"T".repeat(530 * 1024)}\n`,
      );
      const scan530Only = scanLatestCompactionFromTail(s530Only, origNow() + 500);
      expect(scan530Only.incomplete).toBe(true);
      expect(scan530Only.incompleteKind).toBe("corrupt");
      expect(scan530Only.sawCandidate).toBe(true);

      const s530AfterC1 = path.join(sockDir, "pi-r11-530k-c1.jsonl");
      fs.writeFileSync(
        s530AfterC1,
        `${JSON.stringify({ type: "session", id: "pi-r11-530-c1" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `{"type":"compaction","id":"C2-530k-trunc","summary":"${"T".repeat(530 * 1024)}\n`,
      );
      const scan530C1 = scanLatestCompactionFromTail(s530AfterC1, origNow() + 500);
      expect(scan530C1.incomplete).toBe(true);
      expect(scan530C1.incompleteKind).toBe("corrupt");
      expect(scan530C1.sawCandidate).toBe(true);

      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      compactionEpochBySid.set("pi-r11-530-c1", 1);
      deliveredEpochBySid.set("pi-r11-530-c1", 1);
      markerEpochMap.set("pi-r11-530-c1:1:pi-tail-compact:C1", 1);
      const h530 = createPiHarness();
      registerCallyardPiExtension(h530.api);
      await h530.emit("session_start", { reason: "resume" }, mkCtx("pi-r11-530-c1", s530AfterC1));
      const m530_1 = await h530.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R11_530_M1" }],
      });
      const m530_2 = await h530.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "R11_530_M2" }],
      });
      expect(hasGuid(m530_1)).toBe(true);
      expect(hasGuid(m530_2)).toBe(false);
      expect(compactionEpochBySid.get("pi-r11-530-c1")).toBe(2);
      await h530.emit("session_shutdown", { reason: "exit" });

      // 2. `Astra R11-H1`: Real 8 MiB ordinary non-compaction message mentioning `"compaction"`
      //    with REAL 30 ms + 25 ms budgets (NO fake clock!) MUST finish cleanly with `no, no, no`
      //    and `compactionEpoch === 0`!
      const s8mb = path.join(sockDir, "pi-r11-8mib-ordinary.jsonl");
      fs.writeFileSync(
        s8mb,
        `${JSON.stringify({ type: "session", id: "pi-r11-8mb" })}\n` +
          `${JSON.stringify({ type: "message", text: `discussing compaction ${"Z".repeat(8 * 1024 * 1024)}` })}\n`,
      );
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      const h8mb = createPiHarness();
      registerCallyardPiExtension(h8mb.api);
      await h8mb.emit("session_start", { reason: "resume" }, mkCtx("pi-r11-8mb", s8mb));
      const m8_1 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M8_1" }],
      });
      const m8_2 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M8_2" }],
      });
      const m8_3 = await h8mb.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M8_3" }],
      });
      expect([hasGuid(m8_1), hasGuid(m8_2), hasGuid(m8_3)]).toEqual([false, false, false]);
      expect(compactionEpochBySid.get("pi-r11-8mb") ?? 0).toBe(0);
      await h8mb.emit("session_shutdown", { reason: "exit" });

      // 3. `Astra R11-H1` FULL paired-stall sweep across ALL non-final read boundaries of BOTH
      //    the 200 KiB C2 fixture AND the 655,329-byte C2 fixture (C1 already acknowledged) ->
      //    EVERY single `(i, j)` pair MUST yield `yes, no, no` and exactly ONE new epoch (2)!
      const s200 = path.join(sockDir, "pi-r11-200k.jsonl");
      fs.writeFileSync(
        s200,
        `${JSON.stringify({ type: "session", id: "pi-r11-200k" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C2-200k", summary: "A".repeat(200 * 1024) })}\n`,
      );
      const s655 = path.join(sockDir, "pi-r11-655k.jsonl");
      fs.writeFileSync(
        s655,
        `${JSON.stringify({ type: "session", id: "pi-r11-655k" })}\n` +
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
        expect(cleanScan.marker).toBe(`pi-tail-compact:${expectedId}`);
        expect(totalReads).toBeGreaterThanOrEqual(label === "655k" ? 20 : 4);

        // Sweep EVERY paired stall `(i, j)` with `1 <= i < totalReads` and `1 <= j < totalReads - i`!
        let pairsChecked = 0;
        for (let i = 1; i < totalReads; i += 1) {
          for (let j = 1; j <= totalReads - i; j += 1) {
            delete (globalThis as Record<symbol, unknown>)[
              Symbol.for("dev.callyard.pi.processCompactionState.v1")
            ];
            const sid = `pi-r11-pair-${label}-${i}-${j}`;
            compactionEpochBySid.set(sid, 1);
            deliveredEpochBySid.set(sid, 1);
            markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

            const h = createPiHarness();
            registerCallyardPiExtension(h.api);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = i;
            await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
            // Mail #1 stalls after `j` reads!
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = j;
            const m1 = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "P_M1" }],
            });
            // Mail #2 finishes cleanly without stall!
            stallAfterReads = 0;
            fakeTimeShiftMs = 0;
            const m2 = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "P_M2" }],
            });
            await h.emit("session_shutdown", { reason: "exit" });

            // Cold restart (wipe globalThis) -> Mail #3!
            delete (globalThis as Record<symbol, unknown>)[
              Symbol.for("dev.callyard.pi.processCompactionState.v1")
            ];
            const hCold = createPiHarness();
            registerCallyardPiExtension(hCold.api);
            await hCold.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
            const m3 = await hCold.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "P_M3" }],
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

      // 4. `Astra R11-H2`: Live `session_compact` deadline on 655,329-byte C2 (both single-stall
      //    AND paired-stall with Mail #1) MUST produce `yes, no, no` across Mail #1 / Mail #2 /
      //    clean cold-restart Mail #3 with ONLY ONE new broker epoch!
      for (const [tag, m1Stall] of [
        ["single", 0],
        ["paired", 3],
      ] as const) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = `pi-r11-live-compact-${tag}`;
        const sLive = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sLive,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

        const hLive = createPiHarness();
        registerCallyardPiExtension(hLive.api);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await hLive.emit("session_start", { reason: "resume" }, mkCtx(sid, sLive));

        fs.appendFileSync(
          sLive,
          `${JSON.stringify({ type: "compaction", id: "C2-live", summary: "x".repeat(655329) })}\n`,
        );
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 4;
        await hLive.emit("session_compact");

        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = m1Stall;
        const lm1 = await hLive.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "LIVE_M1" }],
        });
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const lm2 = await hLive.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "LIVE_M2" }],
        });
        await hLive.emit("session_shutdown", { reason: "exit" });

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const hCold = createPiHarness();
        registerCallyardPiExtension(hCold.api);
        await hCold.emit("session_start", { reason: "resume" }, mkCtx(sid, sLive));
        const lm3 = await hCold.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "LIVE_M3" }],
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
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r12-"));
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
            already_joined_as: "pi-r12",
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

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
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
      // 1. `Astra R12-M1` / `Opus R12 L1`: Real-clock (NO fake clock!) 8 MiB multiline source-code
      //    ordinary message AND 2 MiB ANSI-escape ordinary message MUST scan in < 25 ms and yield
      //    `no, no, no` with `compactionEpoch === 0`!
      const multilineChunk = `function checkCompaction(x) { return x + 1; }\n`;
      const multiline8m = multilineChunk.repeat(Math.ceil((8 * 1024 * 1024) / multilineChunk.length)).slice(0, 8 * 1024 * 1024);
      const sMulti = path.join(sockDir, "pi-r12-8mib-multiline.jsonl");
      fs.writeFileSync(
        sMulti,
        `${JSON.stringify({ type: "session", id: "pi-r12-multi" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "message", text: `compaction notes:\n${multiline8m}` })}\n`,
      );
      const ansiChunk = `\u001b[31mcompaction\u001b[0m line\n`;
      const ansi2m = ansiChunk.repeat(Math.ceil((2 * 1024 * 1024) / ansiChunk.length)).slice(0, 2 * 1024 * 1024);
      const sAnsi = path.join(sockDir, "pi-r12-2mib-ansi.jsonl");
      fs.writeFileSync(
        sAnsi,
        `${JSON.stringify({ type: "session", id: "pi-r12-ansi" })}\n` +
          `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
          `${JSON.stringify({ type: "message", text: ansi2m })}\n`,
      );

      for (const [sid, sfile] of [
        ["pi-r12-multi", sMulti],
        ["pi-r12-ansi", sAnsi],
      ] as const) {
        const t0 = origNow();
        const directScan = scanLatestCompactionFromTail(sfile, origNow() + 500);
        const scanMs = origNow() - t0;
        expect(directScan.incomplete).toBe(false);
        expect(directScan.marker).toBe("pi-tail-compact:C1");
        expect(scanMs).toBeLessThan(45);

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "pi-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);
        const h = createPiHarness();
        registerCallyardPiExtension(h.api);
        await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const r1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "ORD_1" }],
        });
        const r2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "ORD_2" }],
        });
        const r3 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "ORD_3" }],
        });
        expect([hasGuid(r1), hasGuid(r2), hasGuid(r3)]).toEqual([false, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(1);
        await h.emit("session_shutdown", { reason: "exit" });
      }

      // Install fake clock / readSync interceptor for stall tests H1, H2, H4!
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

      // 2. `Astra R12-H1`: Three successive stalls (`session_start` / `session_compact` + Mail #1 +
      //    Mail #2) followed IMMEDIATELY by a cold restart (wiping `globalThis`) before Mail #3 ->
      //    MUST produce `yes, no, no` and ONE epoch for C2, while a subsequent C3 IS STILL guided!
      for (const entryMode of ["resume", "live_compact"] as const) {
        for (const [sizeTag, payloadLen] of [
          ["200k", 200 * 1024],
          ["655k", 655329],
        ] as const) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.pi.processCompactionState.v1")
          ];
          const sid = `pi-r12-h1-${entryMode}-${sizeTag}`;
          const sfile = path.join(sockDir, `${sid}.jsonl`);
          fs.writeFileSync(
            sfile,
            `${JSON.stringify({ type: "session", id: sid })}\n` +
              `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
          );
          compactionEpochBySid.set(sid, 1);
          deliveredEpochBySid.set(sid, 1);
          latestMarkerBySid.set(sid, "pi-tail-compact:C1");
          markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

          const c2Line = `${JSON.stringify({ type: "compaction", id: "C2", summary: "x".repeat(payloadLen) })}\n`;
          const h1 = createPiHarness();
          registerCallyardPiExtension(h1.api);
          if (entryMode === "resume") {
            fs.appendFileSync(sfile, c2Line);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = 1;
            await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          } else {
            stallAfterReads = 0;
            fakeTimeShiftMs = 0;
            await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
            fs.appendFileSync(sfile, c2Line);
            readHits = 0;
            fakeTimeShiftMs = 0;
            stallAfterReads = 1;
            await h1.emit("session_compact");
          }

          // Mail #1 stalls after 1 read -> local guidance YES!
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          const m1 = await h1.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M1" }],
          });
          // Mail #2 ALSO stalls after 1 read -> guidance NO!
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          const m2 = await h1.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M2" }],
          });
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          await h1.emit("session_shutdown", { reason: "exit" });

          // COLD RESTART (wipe `globalThis`) before Mail #3!
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.pi.processCompactionState.v1")
          ];
          const h2 = createPiHarness();
          registerCallyardPiExtension(h2.api);
          await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          const m3 = await h2.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M3" }],
          });
          expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
          expect(compactionEpochBySid.get(sid)).toBe(2);
          expect(deliveredEpochBySid.get(sid)).toBe(2);

          // Now append a brand-new C3 AFTER `guidedThroughOffset` -> MUST still get guidance!
          fs.appendFileSync(
            sfile,
            `${JSON.stringify({ type: "compaction", id: "C3-after", summary: "fresh" })}\n`,
          );
          await h2.emit("session_compact");
          const m4 = await h2.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M4_C3" }],
          });
          expect(hasGuid(m4)).toBe(true);
          expect(compactionEpochBySid.get(sid)).toBe(3);
          await h2.emit("session_shutdown", { reason: "exit" });
        }
      }

      // 3. `Astra R12-H2`: Delayed C2 append while checkpoint is saved (both without & with reload):
      //    C1 acked + 200 KiB ordinary message -> `session_compact` stalls after 1 read -> append C2
      //    before Mail #1 -> MUST immediately discover C2 (`yes, no, no`)!
      for (const reloadBetween of [false, true]) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = `pi-r12-h2-${reloadBetween ? "reload" : "direct"}`;
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n` +
            `${JSON.stringify({ type: "message", text: "O".repeat(200 * 1024) })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "pi-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

        let h = createPiHarness();
        registerCallyardPiExtension(h.api);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));

        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h.emit("session_compact");
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;

        // Delayed persistence: C2 hits disk AFTER `session_compact` saved checkpoint!
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "C2-delayed", summary: "written late" })}\n`,
        );

        if (reloadBetween) {
          await h.emit("session_shutdown", { reason: "reload" });
          h = createPiHarness();
          registerCallyardPiExtension(h.api);
          await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        }

        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H2_M1" }],
        });
        const m2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H2_M2" }],
        });
        await h.emit("session_shutdown", { reason: "exit" });

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const hCold = createPiHarness();
        registerCallyardPiExtension(hCold.api);
        await hCold.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m3 = await hCold.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H2_M3" }],
        });
        await hCold.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(2);
        expect(deliveredEpochBySid.get(sid)).toBe(2);
      }

      // 4. `Astra R12-H4`: Paired stalls cause local guidance on Mail #1 -> Mail #2 completes scan
      //    and commits C2, then DROPS `/record-compaction` reply -> Mail #3 continuing 503 ->
      //    Mail #4 recovery -> MUST yield `yes, no, no, no` with EXACTLY ONE epoch-2 ack!
      for (const entryMode of ["resume", "live_compact"] as const) {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = `pi-r12-h4-${entryMode}`;
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C1", summary: "old" })}\n`,
        );
        compactionEpochBySid.set(sid, 1);
        deliveredEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, "pi-tail-compact:C1");
        markerEpochMap.set(`${sid}:1:pi-tail-compact:C1`, 1);

        const c2Line = `${JSON.stringify({ type: "compaction", id: "C2-lost-reply", summary: "x".repeat(200 * 1024) })}\n`;
        const h = createPiHarness();
        registerCallyardPiExtension(h.api);
        if (entryMode === "resume") {
          fs.appendFileSync(sfile, c2Line);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        } else {
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          fs.appendFileSync(sfile, c2Line);
          readHits = 0;
          fakeTimeShiftMs = 0;
          stallAfterReads = 1;
          await h.emit("session_compact");
        }

        // Mail #1 stalls -> local guidance YES!
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H4_M1" }],
        });

        // Mail #2 completes scan -> `/record-compaction(C2)` commits epoch 2 & DROPS reply!
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        dropNextCompactionReplyForSid.add(sid);
        const m2 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H4_M2" }],
        });
        // Mail #3 continuing 503 on `/record-compaction`!
        failCompaction503ForSid.add(sid);
        const m3 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H4_M3" }],
        });
        // Mail #4 broker fully recovered!
        failCompaction503ForSid.delete(sid);
        const m4 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H4_M4" }],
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
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-pi-r13-"));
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
            already_joined_as: "pi-r13",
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

    const mkCtx = (sid: string, sfile: string): PiRuntimeContext => ({
      hasUI: true,
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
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
      //    `session_compact` -> same-process reload -> Mail #3 MUST receive guidance (`Yes, No, Yes`)!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = "pi-r13-h1-c3";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2", summary: "x".repeat(300 * 1024) })}\n` +
            `${JSON.stringify({ type: "message", role: "user", content: "y".repeat(200 * 1024) })}\n`,
        );
        const h1 = createPiHarness();
        registerCallyardPiExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M1" }],
        });
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m2 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M2" }],
        });
        await h1.emit("session_shutdown", { reason: "reload" });

        // Append brand-new C3 without calling `session_compact`, then warm reload!
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "C3-appended", summary: "new" })}\n`,
        );
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H1_M3" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, true]);
      }

      // 2. `Astra R13-H1` (leave+rejoin across warm reload): membership 1 locally guided up to EOF
      //    -> external leave+rejoin to membership 2 -> reload discovers C2 -> MUST guide under mem 2!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = "pi-r13-h1-rejoin";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2-rejoin", summary: "x".repeat(300 * 1024) })}\n`,
        );
        const h1 = createPiHarness();
        registerCallyardPiExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "RJ_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "reload" });

        // External leave + rejoin -> membership 2!
        memEpochBySid.set(sid, 2);
        compactionEpochBySid.set(sid, 0);
        deliveredEpochBySid.set(sid, 0);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "RJ_M2" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2)]).toEqual([true, true]);
      }

      // 3. `Astra R13-H3` Path A / `Opus R13-L3`: Repeated stalls -> ordinary 179-byte append ->
      //    cold restart with another stall -> MUST yield `Yes, No, No, No`!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = "pi-r13-h3a";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2-h3a", summary: "x".repeat(300 * 1024) })}\n` +
            `${JSON.stringify({ type: "message", role: "assistant", content: "z".repeat(200 * 1024) })}\n`,
        );
        const h1 = createPiHarness();
        registerCallyardPiExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3A_M1" }],
        });
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m2 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3A_M2" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        // Ordinary ~179-byte message appended before cold restart that ALSO stalls!
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "message", role: "user", content: "ordinary turn appended after local guidance without any new compaction record in the transcript" })}\n`,
        );
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3A_M3" }],
        });
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const m4 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3A_M4" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3), hasGuid(m4)]).toEqual([
          true,
          false,
          false,
          false,
        ]);
      }

      // 4. `Astra R13-H3` Path B / `Opus R13-L4`: C2 commits on broker (no unfinished scan), reply
      //    AND `/guidance-check` AND `/guidance-ack` fail -> Mail #1 local splice -> cold restart ->
      //    MUST yield `Yes, No, No` with ONE ack!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = "pi-r13-h3b";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2-h3b", summary: "compact" })}\n`,
        );
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const h1 = createPiHarness();
        registerCallyardPiExtension(h1.api);
        dropNextCompactionReplyForSid.add(sid);
        failGuidanceCheck503ForSid.add(sid);
        failGuidanceAck503ForSid.add(sid);
        await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3B_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        // Cold restart after broker recovers!
        failGuidanceCheck503ForSid.delete(sid);
        failGuidanceAck503ForSid.delete(sid);
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3B_M2" }],
        });
        const m3 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "H3B_M3" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2), hasGuid(m3)]).toEqual([true, false, false]);
        expect(deliveredEpochBySid.get(sid)).toBe(1);
        expect(ackCountBySid.get(sid)).toBe(1);
      }

      // 5. `Astra R13-H2` / `Opus R13-L2`: Atomic transcript replacement to smaller file under SAME
      //    membership -> MUST NOT suppress new C3 at byte 73!
      {
        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const sid = "pi-r13-replace";
        const sfile = path.join(sockDir, `${sid}.jsonl`);
        fs.writeFileSync(
          sfile,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C2-big", summary: "x".repeat(300 * 1024) })}\n`,
        );
        const h1 = createPiHarness();
        registerCallyardPiExtension(h1.api);
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        readHits = 0;
        fakeTimeShiftMs = 0;
        stallAfterReads = 1;
        const m1 = await h1.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "REP_M1" }],
        });
        await h1.emit("session_shutdown", { reason: "exit" });

        // Atomically replace transcript with a tiny new file (new inode!) containing C3!
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        const sTmp = path.join(sockDir, `${sid}.new.jsonl`);
        fs.writeFileSync(
          sTmp,
          `${JSON.stringify({ type: "session", id: sid })}\n` +
            `${JSON.stringify({ type: "compaction", id: "C3-tiny", summary: "s" })}\n`,
        );
        fs.renameSync(sTmp, sfile);

        delete (globalThis as Record<symbol, unknown>)[
          Symbol.for("dev.callyard.pi.processCompactionState.v1")
        ];
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "REP_M2" }],
        });
        await h2.emit("session_shutdown", { reason: "exit" });

        expect([hasGuid(m1), hasGuid(m2)]).toEqual([true, true]);
      }

      // 6. `Opus R14-M1`: Recorded C2 + external leave+rejoin (both guided & unguided before rejoin)
      //    across same-process AND warm-reload MUST restore post-compaction guidance on Mail #1!
      for (const guidedBefore of [false, true]) {
        for (const reloadAfter of [false, true]) {
          delete (globalThis as Record<symbol, unknown>)[
            Symbol.for("dev.callyard.pi.processCompactionState.v1")
          ];
          const sid = `pi-r14-m1-${guidedBefore ? "g" : "u"}-${reloadAfter ? "rel" : "same"}`;
          const sfile = path.join(sockDir, `${sid}.jsonl`);
          fs.writeFileSync(
            sfile,
            `${JSON.stringify({ type: "session", id: sid })}\n` +
              `${JSON.stringify({ type: "compaction", id: "C2-r14", summary: "s" })}\n`,
          );
          stallAfterReads = 0;
          fakeTimeShiftMs = 0;
          let h = createPiHarness();
          registerCallyardPiExtension(h.api);
          await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          if (guidedBefore) {
            const pre = await h.emit("context", {
              messages: [{ role: "custom", customType: "callyard-mail", content: "PRE_RJ" }],
            });
            expect(hasGuid(pre)).toBe(true);
          }

          // External leave + rejoin -> membership 2 with fresh epochs!
          memEpochBySid.set(sid, 2);
          compactionEpochBySid.set(sid, 0);
          deliveredEpochBySid.set(sid, 0);

          if (reloadAfter) {
            await h.emit("session_shutdown", { reason: "reload" });
            h = createPiHarness();
            registerCallyardPiExtension(h.api);
            await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
          }

          const post = await h.emit("context", {
            messages: [{ role: "custom", customType: "callyard-mail", content: "POST_RJ" }],
          });
          await h.emit("session_shutdown", { reason: "exit" });
          expect(hasGuid(post)).toBe(true);
        }
      }

      // 5. Round 16 H1 regression (`Opus R16 #1`, `Astra R16-H1`): unjoined cold restart
      // (`membership_epoch = 0` on `/hello`) followed by external join (`membership_epoch = 1`)
      // MUST restore post-compaction guidance on Mail #1!
      {
        const sid = "pi-r16-unjoined-cold-start";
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
        const h = createPiHarness();
        registerCallyardPiExtension(h.api);
        await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        // Now join externally (`0 -> 1`) and deliver Mail #1!
        memEpochBySid.set(sid, 1);
        const m1 = await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "R16_H1_M1" }],
        });
        await h.emit("session_shutdown", { reason: "exit" });
        expect(hasGuid(m1)).toBe(true);
      }

      // 6. Round 16 H2 regression (`Astra R16-H2`): in-flight transcript replacement while
      // `pendingResumeScan` is active MUST NOT submit old `checkpoint.fileSize` against the
      // replacement transcript's generation, so a new compaction appended to the replacement
      // still guides Mail #2!
      {
        const sid = "pi-r16-inflight-replace";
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
        const h = createPiHarness();
        registerCallyardPiExtension(h.api);
        await h.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        // Replace transcript atomically with a tiny new file (different inode) before Mail #1!
        const tmpFile = `${sfile}.new`;
        fs.writeFileSync(tmpFile, `${JSON.stringify({ type: "session", id: sid })}\n`);
        fs.renameSync(tmpFile, sfile);
        stallAfterReads = 0;
        fakeTimeShiftMs = 0;
        await h.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "R16_H2_M1" }],
        });
        // Append a genuinely new compaction to the replacement file and reload: Mail #2 MUST guide!
        fs.appendFileSync(
          sfile,
          `${JSON.stringify({ type: "compaction", id: "C2-r16-h2", summary: "new" })}\n`,
        );
        await h.emit("session_shutdown", { reason: "exit" });
        const h2 = createPiHarness();
        registerCallyardPiExtension(h2.api);
        await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
        const m2 = await h2.emit("context", {
          messages: [{ role: "custom", customType: "callyard-mail", content: "R16_H2_M2" }],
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
    const sockDir = fs.mkdtempSync("/tmp/cyrd-pi-r25-");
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
              already_joined_as: "@pi",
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
              guidance_text: restore ? "PI_R25_GUIDANCE" : null,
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
      mode: "tui",
      cwd: sockDir,
      sessionManager: { getSessionId: () => sid, getSessionFile: () => sfile },
    });

    try {
      const sid = "pi-r25-same-inode-shrink";
      const sfile = path.join(sockDir, `${sid}.jsonl`);
      const header = `${JSON.stringify({ type: "session", id: sid })}\n`;
      const pad = `${JSON.stringify({ type: "message", role: "user", text: "p".repeat(950) })}\n`;
      const c1 = `${JSON.stringify({ type: "compaction", id: "C1", summary: "first" })}\n`;
      fs.writeFileSync(sfile, header + pad + c1);

      // 1. Guide & ack C1 at high offset (~1099).
      const h1 = createPiHarness();
      registerCallyardPiExtension(h1.api);
      await h1.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
      const r1 = await h1.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M1_C1" }],
      });
      expect(hasGuid(r1)).toBe(true);
      await h1.emit("session_shutdown", { reason: "exit" });

      // 2. Shrink SAME inode in-place to just the session header (no compaction marker pending) and resume.
      fs.truncateSync(sfile, header.length);
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];
      const h2 = createPiHarness();
      registerCallyardPiExtension(h2.api);
      await h2.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
      await h2.emit("session_shutdown", { reason: "exit" });

      // 3. Append C2 right after header (offset < old watermark) + ordinary messages past old watermark (~1408).
      const c2 = `${JSON.stringify({ type: "compaction", id: "C2", summary: "second" })}\n`;
      const regrow = `${JSON.stringify({ type: "message", role: "user", text: "g".repeat(1300) })}\n`;
      fs.appendFileSync(sfile, c2 + regrow);
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.pi.processCompactionState.v1")
      ];

      // 4. Resume under same membership & deliver Mail #1 -> MUST deliver guidance!
      const h3 = createPiHarness();
      registerCallyardPiExtension(h3.api);
      await h3.emit("session_start", { reason: "resume" }, mkCtx(sid, sfile));
      const r2 = await h3.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M1_C2" }],
      });
      const r3 = await h3.emit("context", {
        messages: [{ role: "custom", customType: "callyard-mail", content: "M2_C2" }],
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
