import { describe, expect, mock, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type {
  OpenCodeCommandEditor,
  OpenCodeCommandExecContext,
  OpenCodeContextEvent,
  OpenCodeMessageRecord,
  OpenCodePluginContext,
  OpenCodeSessionRecord,
  OpenCodeToolEvent,
} from "@opencode/plugin";
import {
  buildTicketedCommand,
  classifyOpenCodeSessionWith,
  classifyOpenCodeToolBefore,
  deterministicSyntheticId,
  extractCommandInvocation,
  extractLatestCompletedCompaction,
  extractSyntheticIncomingEnvelope,
  isOpenCodeCompactionComplete,
  parseSlashArgs,
  verifySocketHygiene,
} from "../src/core.ts";

// Provide runtime stub for `@opencode/plugin` so we test the REAL production `src/index.ts`!
mock.module("@opencode/plugin", () => ({
  Plugin: {
    define: (spec: unknown) => spec,
  },
}));

const { setupCallyardOpenCodePlugin } = await import("../src/index.ts");

interface MockBroker {
  sockDir: string;
  server: http.Server;
  requests: Array<{ method: string; url: string; body: Record<string, unknown> }>;
  pushEventToSid: (sid: string, ev: Record<string, unknown>) => void;
  setStall: (v: boolean) => void;
  close: () => Promise<void>;
}

async function startMockOpenCodeBroker(): Promise<MockBroker> {
  const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-mb-"));
  fs.chmodSync(sockDir, 0o700);
  const sockPath = path.join(sockDir, "plugin.sock");
  const requests: Array<{ method: string; url: string; body: Record<string, unknown> }> = [];
  const streamsBySid = new Map<string, http.ServerResponse>();
  let stallMode = false;
  let attSeq = 0;
  const compactionEpochBySid = new Map<string, number>();
  const guidedEpochBySid = new Map<string, number>();
  const seenMarkersBySid = new Map<string, Set<string>>();

  const server = http.createServer((req, res) => {
    const url = req.url || "/";
    if (stallMode) return;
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
          conversation_id: `conv-${String(body.sid)}`,
          attachment_id: `att-${attSeq}`,
          attachment_gen: attSeq,
          hook_token: `tok-${attSeq}`,
        });
      } else if (url === "/cmd") {
        sendJson(200, { ok: true, output: `OC_CMD:${String(body.sid)}:${JSON.stringify(body.args)}` });
      } else if (url === "/authorize-call") {
        sendJson(200, { ok: true, ticket: "ctk_test_oc", expires_at: 9999999999 });
      } else if (url === "/record-compaction") {
        const sid = String(body.sid || "");
        const marker = typeof body.compaction_marker === "string" ? body.compaction_marker : "";
        let set = seenMarkersBySid.get(sid);
        if (!set) {
          set = new Set<string>();
          seenMarkersBySid.set(sid, set);
        }
        let recorded = true;
        let ep = compactionEpochBySid.get(sid) ?? 0;
        if (marker && set.has(marker)) {
          recorded = false;
        } else {
          if (marker) set.add(marker);
          ep += 1;
          compactionEpochBySid.set(sid, ep);
        }
        sendJson(200, { ok: true, compaction_epoch: ep, recorded });
      } else if (url.startsWith("/guidance-check")) {
        const u = new URL(url, "http://localhost");
        const sid = u.searchParams.get("sid") || "";
        const comp = compactionEpochBySid.get(sid) ?? 0;
        const guided = guidedEpochBySid.get(sid) ?? 0;
        const restore = comp > guided;
        sendJson(200, {
          restore_guidance: restore,
          compaction_epoch: comp,
          guidance_delivered_epoch: guided,
          guidance_text: restore ? "OC_STANDING_GUIDANCE" : null,
        });
      } else if (url === "/guidance-ack") {
        const sid = String(body.sid || "");
        const ep = Number(body.epoch || 0);
        guidedEpochBySid.set(sid, Math.max(guidedEpochBySid.get(sid) ?? 0, ep));
        sendJson(200, { ok: true, guidance_delivered_epoch: guidedEpochBySid.get(sid) });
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
    pushEventToSid(sid, ev) {
      const r = streamsBySid.get(sid);
      if (r) r.write(`${JSON.stringify(ev)}\n`);
    },
    setStall(v) {
      stallMode = v;
    },
    async close() {
      for (const r of streamsBySid.values()) {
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

describe("opencode-plugin core contracts", () => {
  test("fail-closed parentID lookup negative controls (ADR-0009)", async () => {
    const okRoot = await classifyOpenCodeSessionWith(
      async () => ({ data: { id: "ses_root_1", parentID: null } }),
      "ses_root_1",
    );
    expect(okRoot).toEqual({
      knownRoot: true,
      parentID: null,
      isFork: false,
      lookupFailed: false,
    });

    const negEmpty = await classifyOpenCodeSessionWith(async () => ({}), "ses_target");
    expect(negEmpty.knownRoot).toBe(false);
    expect(negEmpty.lookupFailed).toBe(true);

    const negMismatch = await classifyOpenCodeSessionWith(
      async () => ({ id: "ses_other", parentID: null }),
      "ses_target",
    );
    expect(negMismatch.knownRoot).toBe(false);
    expect(negMismatch.lookupFailed).toBe(true);

    const negNull = await classifyOpenCodeSessionWith(async () => null, "ses_target");
    expect(negNull.knownRoot).toBe(false);
    expect(negNull.lookupFailed).toBe(true);

    const negReject = await classifyOpenCodeSessionWith(async () => {
      throw new Error("transport error");
    }, "ses_target");
    expect(negReject.knownRoot).toBe(false);
    expect(negReject.lookupFailed).toBe(true);

    const child = await classifyOpenCodeSessionWith(
      async () => ({ id: "ses_child_2", parentID: "ses_root_1" }),
      "ses_child_2",
    );
    expect(child.knownRoot).toBe(false);
    expect(child.parentID).toBe("ses_root_1");
    expect(child.lookupFailed).toBe(false);

    const forked = await classifyOpenCodeSessionWith(
      async () => ({
        id: "ses_fork_3",
        parentID: null,
        fork: { sessionID: "ses_root_1" },
      }),
      "ses_fork_3",
    );
    expect(forked.knownRoot).toBe(true);
    expect(forked.isFork).toBe(true);
    expect(forked.parentID).toBeNull();
  });

  test("blocks subagents, unverified sessions, and missing call/message IDs in execute.before", async () => {
    const rootCls = await classifyOpenCodeSessionWith(
      async () => ({ id: "ses_root_1", parentID: null }),
      "ses_root_1",
    );
    const childCls = await classifyOpenCodeSessionWith(
      async () => ({ id: "ses_child_2", parentID: "ses_root_1" }),
      "ses_child_2",
    );
    const failedCls = await classifyOpenCodeSessionWith(null, "ses_root_1");

    expect(
      classifyOpenCodeToolBefore(
        "ses_child_2",
        childCls,
        "shell",
        "callyard joinas sub -- 'bad'",
        "call-1",
        "msg-1",
      ).kind,
    ).toBe("deny");

    expect(
      classifyOpenCodeToolBefore(
        "ses_root_1",
        failedCls,
        "shell",
        "callyard send @claude hi",
        "call-2",
        "msg-2",
      ).kind,
    ).toBe("deny");

    expect(
      classifyOpenCodeToolBefore(
        "ses_root_1",
        rootCls,
        "shell",
        "callyard daemon start",
        "call-3",
        "msg-3",
      ).kind,
    ).toBe("deny");

    // Missing callId / messageId fails closed (`O-L1`)
    expect(
      classifyOpenCodeToolBefore(
        "ses_root_1",
        rootCls,
        "shell",
        "callyard list",
        "",
        "msg-3",
      ).kind,
    ).toBe("deny");

    expect(
      classifyOpenCodeToolBefore(
        "ses_root_1",
        rootCls,
        "shell",
        "callyard list && rm -rf /",
        "call-4",
        "msg-4",
      ).kind,
    ).toBe("ignore");

    const ok = classifyOpenCodeToolBefore(
      "ses_root_1",
      rootCls,
      "shell",
      "callyard send @claude 'hello'",
      "call-5",
      "msg-5",
    );
    expect(ok.kind).toBe("authorize");
    if (ok.kind === "authorize") {
      expect(ok.correlationKey).toBe("call-5:ses_root_1:msg-5");
      const cmd = buildTicketedCommand("/usr/local/bin/callyard", "tok-oc", ok.argv);
      expect(cmd).toContain("CALLYARD_CALL_TICKET='tok-oc'");
    }
  });

  test("enforces strict compaction predicate, join-event envelopes, slash parsing, and deterministic IDs", () => {
    expect(
      isOpenCodeCompactionComplete(
        "completed",
        "Compacted summary",
        1797880000,
        "succeeded",
        1797880005,
      ),
    ).toBe(true);
    expect(
      isOpenCodeCompactionComplete("completed", "   ", 1797880000, "succeeded", 1797880005),
    ).toBe(false);
    expect(isOpenCodeCompactionComplete("completed", "sum", 0, "succeeded", 10)).toBe(false);
    expect(isOpenCodeCompactionComplete("completed", "sum", 100, "succeeded", 99)).toBe(false);
    expect(isOpenCodeCompactionComplete("pending", "sum", 100, "succeeded", 105)).toBe(false);

    const detected = extractLatestCompletedCompaction(
      [{ id: "cmp-1", type: "compaction", status: "completed", summary: "ok", time: { created: 100 } }],
      { status: { type: "idle", outcome: "succeeded", time: { updated: 105 } } },
    );
    expect(detected?.marker).toBe("cmp-1:100");

    const id1 = deterministicSyntheticId("dlv-abc-123");
    const id2 = deterministicSyntheticId("dlv-abc-123");
    const id3 = deterministicSyntheticId("dlv-abc-456");
    expect(id1).toBe(id2);
    expect(id1).not.toBe(id3);
    expect(id1.startsWith("msg_01cy")).toBe(true);

    // Canonical join-event synthetic envelope (`A-M5`)
    const joinEnv = "callyard event join @claude #e9z: joining for review";
    expect(extractSyntheticIncomingEnvelope("synthetic", joinEnv)?.shortId).toBe("e9z");
    expect(extractSyntheticIncomingEnvelope("user", joinEnv, false)).toBeNull();

    // Command payload extraction supports OpenCode 2.6 single-object AND 2-arg invocations (`O-H6`)
    expect(
      extractCommandInvocation({ sessionID: "ses_1", prompt: { text: "joinas 'a b'" } }),
    ).toEqual({ sid: "ses_1", rawArgs: "joinas 'a b'" });
    expect(extractCommandInvocation("list", undefined)).toEqual({ sid: null, rawArgs: "list" });
    expect(parseSlashArgs("joinas 'a b'")).toEqual({
      ok: true,
      args: ["joinas", "a b"],
      mutating: true,
    });
  });

  test("enforces 0700 socket directory hygiene", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-hyg-"));
    try {
      fs.chmodSync(tmp, 0o755);
      expect(verifySocketHygiene(path.join(tmp, "plugin.sock")).ok).toBe(false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("opencode-plugin production handler lifecycle tests (A-M11)", () => {
  test("never auto-attaches historical sessions, binds /callyard per-session, restores guidance BEFORE Mail #1, reports working mid-turn, and enforces <= 150ms", async () => {
    const broker = await startMockOpenCodeBroker();
    const prevRuntime = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = broker.sockDir;

    const sessionHooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
    const toolHooks = new Map<string, (ev: OpenCodeToolEvent) => Promise<void> | void>();
    let callyardCmd:
      | ((argOrPayload?: string | OpenCodeCommandExecContext, execCtx?: unknown) => Promise<unknown> | unknown)
      | null = null;
    const syntheticCalls: Array<{
      sessionID: string;
      id?: string;
      text: string;
      description: string;
      resume: boolean;
    }> = [];
    let sessionListCalled = false;
    let stallSessionGet = false;

    const sessions = new Map<string, OpenCodeSessionRecord>([
      ["ses_hist", { id: "ses_hist", parentID: null }],
      [
        "ses_A",
        {
          id: "ses_A",
          parentID: null,
          status: { type: "idle", outcome: "succeeded", time: { updated: 205 } },
        },
      ],
      ["ses_B", { id: "ses_B", parentID: null }],
      ["ses_child", { id: "ses_child", parentID: "ses_A" }],
    ]);
    const messagesBySid = new Map<string, OpenCodeMessageRecord[]>([
      ["ses_A", []],
      ["ses_B", []],
    ]);

    const ctx: OpenCodePluginContext = {
      location: { directory: broker.sockDir },
      session: {
        async list() {
          sessionListCalled = true;
          return Array.from(sessions.values());
        },
        async get({ sessionID }) {
          if (stallSessionGet) {
            await new Promise((r) => setTimeout(r, 500));
          }
          const rec = sessions.get(sessionID);
          return rec ? { data: rec } : null;
        },
        async context({ sessionID }) {
          return { data: messagesBySid.get(sessionID) ?? [] };
        },
        async synthetic(args) {
          syntheticCalls.push({
            sessionID: args.sessionID,
            id: args.id,
            text: args.text,
            description: args.description,
            resume: args.resume,
          });
          return { id: args.id ?? "msg_cmd_out" };
        },
        hook(ev, fn) {
          sessionHooks.set(ev, fn);
        },
      },
      tool: {
        hook(ev, fn) {
          toolHooks.set(ev, fn);
        },
      },
      command: {
        async transform(fn) {
          const editor: OpenCodeCommandEditor = {
            add(cmd) {
              if (cmd.name === "callyard") callyardCmd = cmd.execute;
            },
          };
          await fn(editor);
        },
      },
    };

    let dispose: (() => void) | null = null;
    try {
      dispose = await setupCallyardOpenCodePlugin(ctx);

      // 1. ZERO startup auto-attach of historical sessions (`O-H7`, `A-M9`)!
      expect(sessionListCalled).toBe(false);
      expect(broker.requests.filter((r) => r.url === "/hello").length).toBe(0);

      // 2. Active observation attaches ONLY ses_A and ses_B, never ses_hist.
      await sessionHooks.get("context")!({ sessionID: "ses_A", messages: [] });
      await sessionHooks.get("context")!({ sessionID: "ses_B", messages: [] });
      await new Promise((r) => setTimeout(r, 30));
      const hellos = broker.requests.filter((r) => r.url === "/hello").map((r) => r.body.sid);
      expect(hellos).toEqual(["ses_A", "ses_B"]);

      // 3. Per-session `/callyard` binding (`O-H6`, `A-M3`): even though ses_B was touched LAST,
      //    invoking `/callyard` for ses_A MUST execute as ses_A with op_id, and missing sid fails closed!
      expect(callyardCmd).not.toBeNull();
      const missingSidOut = await callyardCmd!("list");
      expect(String(missingSidOut)).toContain("fail-closed");

      const childCmdOut = await callyardCmd!({
        sessionID: "ses_child",
        prompt: { text: "list" },
      });
      expect(String(childCmdOut)).toContain("denied");

      const cmdAOut = await callyardCmd!({
        sessionID: "ses_A",
        prompt: { text: "joinas alpha 'session A'" },
      });
      expect(String(cmdAOut)).toContain("OC_CMD:ses_A:");
      const cmdAReq = broker.requests.find((r) => r.url === "/cmd" && r.body.sid === "ses_A");
      expect(cmdAReq?.body.args).toEqual(["joinas", "alpha", "session A"]);
      expect(typeof cmdAReq?.body.op_id).toBe("string");
      // OpenCode 2.6 discards `execute()` return values on 204 `/command`, so plugin also emits a
      // zero-token (`resume: false`) synthetic notice without a `msg_01cy` peer-mail ID.
      const cmdSynthetics = syntheticCalls.filter((c) => !c.resume);
      expect(cmdSynthetics.length).toBe(1);
      expect(cmdSynthetics[0].id).toBeUndefined();
      expect(cmdSynthetics[0].description).toBe("callyard /callyard command output");
      expect(cmdSynthetics[0].text).toContain("OC_CMD:ses_A:");

      // 4. Pre-Mail-#1 compaction sync (`O-H5`, `A-H3`, `O-M9`):
      //    Compaction occurs while ses_A is idle (NO `session.context` hook has fired yet!).
      //    Push Mail #1 AND Mail #2 back-to-back simultaneously over `/events` with `restore_guidance: false`!
      //    Serialized `outboundChain` MUST sync compaction from `ctx.session.context` + native OpenCode 2.6
      //    `{ outcome, time: { busy, idle } }`, restore guidance ONLY on Mail #1, ack guidance, and
      //    debounce Mail #2 with ZERO race!
      sessions.set("ses_A", {
        id: "ses_A",
        parentID: null,
        outcome: "succeeded",
        time: { created: 100, updated: 200, busy: 200, idle: 205 },
      });
      messagesBySid.set("ses_A", [
        {
          id: "cmp-idle-1",
          type: "compaction",
          status: "completed",
          summary: "Idle compacted summary",
          time: { created: 200 },
        },
      ]);
      broker.pushEventToSid("ses_A", {
        delivery_id: "dlv-oc-1",
        attempt_id: "att-oc-1",
        short_id: "o1a",
        text: "callyard @pi #o1a type 2: first post-compaction mail",
        envelope_sha256: "c".repeat(64),
        restore_guidance: false,
        compaction_epoch: 0,
      });
      broker.pushEventToSid("ses_A", {
        delivery_id: "dlv-oc-2",
        attempt_id: "att-oc-2",
        short_id: "o2b",
        text: "callyard @pi #o2b type 1: second mail",
        envelope_sha256: "d".repeat(64),
        restore_guidance: false,
        compaction_epoch: 0,
      });
      await new Promise((r) => setTimeout(r, 120));
      const mailSynthetics = syntheticCalls.filter((c) => c.resume);
      expect(mailSynthetics.length).toBe(2);
      expect(mailSynthetics[0].text).toContain("OC_STANDING_GUIDANCE");
      expect(mailSynthetics[0].text).toContain("first post-compaction mail");
      expect(mailSynthetics[1].text).not.toContain("OC_STANDING_GUIDANCE");
      expect(mailSynthetics[1].text).toContain("second mail");

      // Even if `session.context` fires later with the same compaction, durable marker dedups!
      const cmpCountBefore = broker.requests.filter((r) => r.url === "/record-compaction").length;
      await sessionHooks.get("context")!({
        sessionID: "ses_A",
        session: sessions.get("ses_A"),
        messages: messagesBySid.get("ses_A"),
      });
      expect(broker.requests.filter((r) => r.url === "/record-compaction").length).toBe(
        cmpCountBefore,
      );

      // 5. `tool.execute.before` -> `tool.execute.after` correlates `tool_use_id` AND reports
      //    `"working"` (NEVER `"idle"` mid-turn, `O-M9`, `A-M7`)!
      const toolArgs = { command: "callyard list" };
      await toolHooks.get("execute.before")!({
        id: "call-oc-7",
        tool: "shell",
        sessionID: "ses_A",
        messageID: "msg-oc-9",
        args: toolArgs,
      });
      expect(toolArgs.command).toContain("CALLYARD_CALL_TICKET='ctk_test_oc'");

      await toolHooks.get("execute.after")!({
        id: "call-oc-7",
        tool: "shell",
        sessionID: "ses_A",
        messageID: "msg-oc-9",
        status: "completed",
      });
      const afterReq = broker.requests.find(
        (r) => r.url === "/report-state" && r.body.tool_use_id === "call-oc-7:ses_A:msg-oc-9",
      );
      expect(afterReq?.body.state).toBe("working");
      expect(afterReq?.body.tool_outcome).toBe("ok");

      // 6. Wall-clock <= 150 ms under stalled daemon AND stalled `session.get` (`O-H8`, `A-H5`)!
      broker.setStall(true);
      const t0 = performance.now();
      await sessionHooks.get("context")!({ sessionID: "ses_A", messages: [] });
      expect(performance.now() - t0).toBeLessThan(150);

      stallSessionGet = true;
      const t1 = performance.now();
      await sessionHooks.get("context")!({ sessionID: "ses_A", messages: [] });
      expect(performance.now() - t1).toBeLessThan(150);
      stallSessionGet = false;
      broker.setStall(false);

      // 7. `session.deleted` cleanly stops bridge and posts `/session-end` (`A-M9`)!
      await sessionHooks.get("deleted")!({ sessionID: "ses_B" });
      expect(
        broker.requests.some((r) => r.url === "/session-end" && r.body.sid === "ses_B"),
      ).toBe(true);
    } finally {
      dispose?.();
      if (prevRuntime === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRuntime;
      await broker.close();
    }
  });

  test("round2 audit fixes: failed compaction still guides Mail #1, duplicate queued restore_guidance debounced, bridge stop during pre-sync aborts synthetic, execution.succeeded reports idle, observe retries until matched, and mutating aliases + op_id", async () => {
    for (const alias of ["iam x", "cya", "on join", "off join", "prepare-restart now"]) {
      const p = parseSlashArgs(alias);
      expect(p.ok && p.mutating).toBe(true);
    }
    expect(parseSlashArgs("prepare-restart --status")).toEqual({
      ok: true,
      args: ["prepare-restart", "--status"],
      mutating: false,
    });

    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r2-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const reqs: Array<{ url: string; body: Record<string, unknown> }> = [];
    const streamsBySid = new Map<string, http.ServerResponse>();
    let failCompaction = true;
    let observeMatched = false;
    let dropCmd = false;
    let attSeq = 0;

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
        reqs.push({ url, body });
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
          res.end(out);
        };
        if (url === "/hello") {
          attSeq += 1;
          reply(200, {
            ok: true,
            conversation_id: `conv-${String(body.sid)}`,
            attachment_id: `att-${attSeq}`,
            attachment_gen: 1,
            hook_token: `tok-${attSeq}`,
          });
        } else if (url === "/record-compaction") {
          if (failCompaction) {
            reply(503, { ok: false, error: "transient" });
          } else {
            reply(200, { ok: true, compaction_epoch: 1, recorded: true });
          }
        } else if (url.startsWith("/guidance-check")) {
          reply(200, {
            restore_guidance: false,
            compaction_epoch: 0,
            guidance_delivered_epoch: 0,
            guidance_text: null,
          });
        } else if (url === "/observe-prompt") {
          if (observeMatched) reply(200, { ok: true, matched: true, status: "accepted" });
          else reply(403, { ok: false, matched: false });
        } else if (url === "/cmd") {
          if (dropCmd) {
            res.destroy();
            return;
          }
          reply(200, { ok: true, output: "OK" });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));

    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const sessionHooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    let callyardCmd:
      | ((argOrPayload?: string | OpenCodeCommandExecContext, execCtx?: unknown) => Promise<unknown> | unknown)
      | null = null;
    let releaseContextGate: (() => void) | null = null;
    let blockNextContextRead = false;

    const busQueue: Array<{ type: string; data: { sessionID: string } }> = [];
    let busWake: (() => void) | null = null;
    let busDone = false;
    const busStream: AsyncIterable<{ type: string; data: { sessionID: string } }> = {
      [Symbol.asyncIterator]() {
        return {
          async next() {
            while (busQueue.length === 0 && !busDone) {
              await new Promise<void>((r) => {
                busWake = r;
              });
            }
            const next = busQueue.shift();
            if (!next) return { done: true as const, value: undefined };
            return { done: false as const, value: next };
          },
        };
      },
    };
    const pushBus = (ev: { type: string; data: { sessionID: string } }) => {
      busQueue.push(ev);
      const w = busWake;
      busWake = null;
      w?.();
    };

    const sessions = new Map<string, OpenCodeSessionRecord>([
      [
        "ses_r2_a",
        {
          id: "ses_r2_a",
          parentID: null,
          outcome: "succeeded",
          time: { created: 100, updated: 200, busy: 200, idle: 210 },
        },
      ],
      ["ses_r2_b", { id: "ses_r2_b", parentID: null }],
    ]);
    const msgsBySid = new Map<string, OpenCodeMessageRecord[]>([
      [
        "ses_r2_a",
        [
          {
            id: "cmp-fail-1",
            type: "compaction",
            status: "completed",
            summary: "compacted",
            time: { created: 200 },
          },
        ],
      ],
      ["ses_r2_b", []],
    ]);

    const ctx: OpenCodePluginContext = {
      location: { directory: sockDir },
      event: {
        async subscribe() {
          return busStream;
        },
      },
      session: {
        async get({ sessionID }) {
          const rec = sessions.get(sessionID);
          return rec ? { data: rec } : null;
        },
        async context({ sessionID }) {
          if (blockNextContextRead && sessionID === "ses_r2_b") {
            blockNextContextRead = false;
            await new Promise<void>((r) => {
              releaseContextGate = r;
            });
          }
          return { data: msgsBySid.get(sessionID) ?? [] };
        },
        async synthetic(args) {
          syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
          return { id: args.id };
        },
        hook(ev, fn) {
          sessionHooks.set(ev, fn);
        },
      },
      command: {
        async transform(fn) {
          await fn({
            add(c) {
              if (c.name === "callyard") callyardCmd = c.execute;
            },
          });
        },
      },
    };

    let dispose: (() => void) | null = null;
    try {
      dispose = await setupCallyardOpenCodePlugin(ctx);
      await sessionHooks.get("context")!({ sessionID: "ses_r2_a", messages: [] });
      await sessionHooks.get("context")!({ sessionID: "ses_r2_b", messages: [] });
      await new Promise((r) => setTimeout(r, 40));

      // 1. `Astra H4` (part 1): `/record-compaction` returns 503 AND `/guidance-check` returns false,
      //    yet Mail #1 MUST STILL receive `STANDING_GUIDANCE` locally!
      streamsBySid.get("ses_r2_a")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-f1",
          attempt_id: "att-f1",
          short_id: "f1a",
          text: "callyard @pi #f1a type 2: mail 1 while cmp fails",
          envelope_sha256: "a".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 80));
      expect(syntheticCalls.length).toBe(1);
      expect(syntheticCalls[0].text).toContain("Callyard standing guidance");

      // 2. `Astra H4` (part 2): TWO queued events BOTH carrying `restore_guidance: true, compaction_epoch: 2`
      //    on `ses_r2_b` MUST only prepend guidance to the FIRST event (second is debounced)!
      streamsBySid.get("ses_r2_b")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-d1",
          attempt_id: "att-d1",
          short_id: "d1a",
          text: "callyard @pi #d1a type 1: queued 1",
          envelope_sha256: "b".repeat(64),
          restore_guidance: true,
          compaction_epoch: 2,
          guidance_text: "QUEUED_GUIDANCE_ONCE",
        })}\n` +
          `${JSON.stringify({
            delivery_id: "dlv-d2",
            attempt_id: "att-d2",
            short_id: "d2b",
            text: "callyard @pi #d2b type 1: queued 2",
            envelope_sha256: "c".repeat(64),
            restore_guidance: true,
            compaction_epoch: 2,
            guidance_text: "QUEUED_GUIDANCE_ONCE",
          })}\n`,
      );
      await new Promise((r) => setTimeout(r, 120));
      const bCalls = syntheticCalls.filter((c) => c.sessionID === "ses_r2_b");
      expect(bCalls.length).toBe(2);
      expect(bCalls[0].text).toContain("QUEUED_GUIDANCE_ONCE");
      expect(bCalls[1].text).not.toContain("QUEUED_GUIDANCE_ONCE");

      // 3. `Opus M4`: bus `session.execution.succeeded` reports `state: "idle"` to broker!
      failCompaction = false;
      pushBus({ type: "session.execution.succeeded", data: { sessionID: "ses_r2_a" } });
      await new Promise((r) => setTimeout(r, 60));
      expect(
        reqs.some(
          (r) => r.url === "/report-state" && r.body.sid === "ses_r2_a" && r.body.state === "idle",
        ),
      ).toBe(true);

      // 4. `Astra M1`: `/observe-prompt` returning 403 (`matched: false`) does NOT mark observed locally,
      //    so the next `context` retries and succeeds on `200 { matched: true }`!
      const synMsg: OpenCodeMessageRecord = {
        id: "msg-obs-1",
        type: "synthetic",
        text: "callyard @pi #o9z type 1: retry observe",
      };
      await sessionHooks.get("context")!({ sessionID: "ses_r2_a", messages: [synMsg] });
      const obsCount1 = reqs.filter((r) => r.url === "/observe-prompt").length;
      observeMatched = true;
      await sessionHooks.get("context")!({ sessionID: "ses_r2_a", messages: [synMsg] });
      expect(reqs.filter((r) => r.url === "/observe-prompt").length).toBe(obsCount1 + 1);
      // Third call is now locally debounced because matched === true succeeded!
      await sessionHooks.get("context")!({ sessionID: "ses_r2_a", messages: [synMsg] });
      expect(reqs.filter((r) => r.url === "/observe-prompt").length).toBe(obsCount1 + 1);

      // 5. `Astra M3`: lost mutating `/cmd` surfaces `op_id`!
      dropCmd = true;
      const lostOut = String(
        await callyardCmd!({ sessionID: "ses_r2_a", prompt: { text: "iam oc-lost" } }),
      );
      expect(lostOut).toContain("op_id=op-");
      dropCmd = false;

      // 6. `Astra H7`: bridge stopped during async pre-sync ABORTS `ctx.session.synthetic`!
      blockNextContextRead = true;
      const beforeStopCount = syntheticCalls.length;
      streamsBySid.get("ses_r2_b")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-aborted",
          attempt_id: "att-aborted",
          short_id: "z9q",
          text: "callyard @pi #z9q type 1: must abort",
          envelope_sha256: "d".repeat(64),
          restore_guidance: false,
          compaction_epoch: 2,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 30));
      await sessionHooks.get("deleted")!({ sessionID: "ses_r2_b" });
      (releaseContextGate as (() => void) | null)?.();
      await new Promise((r) => setTimeout(r, 60));
      expect(syntheticCalls.length).toBe(beforeStopCount);
    } finally {
      busDone = true;
      (busWake as (() => void) | null)?.();
      dispose?.();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round3 audit fixes: /observer-end sends header (Opus H1), leave+rejoin resets guidance epoch (Opus M1), succeeded record + failed guidance-check restores guidance (Astra H5), command errors emit visible notice (Astra M5), and failed/aborted execution reports idle", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r3-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const reqs: Array<{
      url: string;
      headers: Record<string, string | string[] | undefined>;
      body: Record<string, unknown>;
    }> = [];
    const streamsBySid = new Map<string, http.ServerResponse>();
    let failGuidanceCheck = false;
    let currentMembershipEpoch = 1;
    let currentCompEpoch = 1;
    let currentRestore = true;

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
        reqs.push({ url, headers: { ...req.headers }, body });
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
          res.end(out);
        };
        if (url === "/hello") {
          if (body.sid === "ses_obs") {
            reply(403, { error: "active", observer_id: "obs-oc-9", observer_token: "otok-oc-9" });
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
          reply(200, { ok: true, compaction_epoch: currentCompEpoch, recorded: true });
        } else if (url.startsWith("/guidance-check")) {
          if (failGuidanceCheck) {
            reply(503, { error: "transient" });
          } else {
            reply(200, {
              restore_guidance: currentRestore,
              compaction_epoch: currentCompEpoch,
              guidance_delivered_epoch: currentRestore ? 0 : currentCompEpoch,
              membership_epoch: currentMembershipEpoch,
              joined: true,
              guidance_text: currentRestore ? "OC_R3_GUIDANCE" : null,
            });
          }
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));

    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const sessionHooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
    const syntheticCalls: Array<{ sessionID: string; text: string; resume: boolean }> = [];
    let callyardCmd:
      | ((argOrPayload?: string | OpenCodeCommandExecContext, execCtx?: unknown) => Promise<unknown> | unknown)
      | null = null;
    const busQueue: Array<{ type: string; data: { sessionID: string } }> = [];
    let busWake: (() => void) | null = null;
    let busDone = false;
    const busStream: AsyncIterable<{ type: string; data: { sessionID: string } }> = {
      [Symbol.asyncIterator]() {
        return {
          async next() {
            while (busQueue.length === 0 && !busDone) {
              await new Promise<void>((r) => {
                busWake = r;
              });
            }
            const next = busQueue.shift();
            if (!next) return { done: true as const, value: undefined };
            return { done: false as const, value: next };
          },
        };
      },
    };
    const pushBus = (ev: { type: string; data: { sessionID: string } }) => {
      busQueue.push(ev);
      const w = busWake;
      busWake = null;
      w?.();
    };

    const sessions = new Map<string, OpenCodeSessionRecord>([
      [
        "ses_rejoin",
        {
          id: "ses_rejoin",
          parentID: null,
          outcome: "succeeded",
          time: { created: 100, updated: 200, busy: 200, idle: 205 },
        },
      ],
      [
        "ses_failchk",
        {
          id: "ses_failchk",
          parentID: null,
          outcome: "succeeded",
          time: { created: 100, updated: 300, busy: 300, idle: 305 },
        },
      ],
      ["ses_obs", { id: "ses_obs", parentID: null }],
    ]);
    const msgsBySid = new Map<string, OpenCodeMessageRecord[]>([
      ["ses_rejoin", []],
      [
        "ses_failchk",
        [
          {
            id: "cmp-fc-1",
            type: "compaction",
            status: "completed",
            summary: "compacted",
            time: { created: 300 },
          },
        ],
      ],
      ["ses_obs", []],
    ]);

    const ctx: OpenCodePluginContext = {
      location: { directory: sockDir },
      event: {
        async subscribe() {
          return busStream;
        },
      },
      session: {
        async get({ sessionID }) {
          const rec = sessions.get(sessionID);
          return rec ? { data: rec } : null;
        },
        async context({ sessionID }) {
          return { data: msgsBySid.get(sessionID) ?? [] };
        },
        async synthetic(args) {
          syntheticCalls.push({ sessionID: args.sessionID, text: args.text, resume: args.resume });
          return { id: args.id ?? "msg_notice" };
        },
        hook(ev, fn) {
          sessionHooks.set(ev, fn);
        },
      },
      command: {
        async transform(fn) {
          await fn({
            add(c) {
              if (c.name === "callyard") callyardCmd = c.execute;
            },
          });
        },
      },
    };

    let dispose: (() => void) | null = null;
    try {
      dispose = await setupCallyardOpenCodePlugin(ctx);
      await sessionHooks.get("context")!({ sessionID: "ses_rejoin", messages: [] });
      await sessionHooks.get("context")!({ sessionID: "ses_failchk", messages: [] });
      await sessionHooks.get("context")!({ sessionID: "ses_obs", messages: [] });
      await new Promise((r) => setTimeout(r, 40));

      // 1. `Opus H1` / `Astra H1`: `/observer-end` sends `X-Callyard-Hook-Token` header!
      await sessionHooks.get("deleted")!({ sessionID: "ses_obs" });
      expect(
        reqs.some(
          (r) =>
            r.url === "/observer-end" &&
            r.body.observer_id === "obs-oc-9" &&
            r.headers["x-callyard-hook-token"] === "otok-oc-9",
        ),
      ).toBe(true);

      // 2. `Opus M1` / `Astra M2`: leave + rejoin resets guidance epoch via `membership_epoch`!
      //    Epoch (1, 1) delivers guidance once and debounces second mail in (1, 1).
      streamsBySid.get("ses_rejoin")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-m1-1",
          attempt_id: "att-m1-1",
          short_id: "r1a",
          text: "callyard @pi #r1a type 1: mem1 mail1",
          envelope_sha256: "a".repeat(64),
          restore_guidance: true,
          compaction_epoch: 1,
          membership_epoch: 1,
          guidance_text: "OC_R3_GUIDANCE",
        })}\n` +
          `${JSON.stringify({
            delivery_id: "dlv-m1-2",
            attempt_id: "att-m1-2",
            short_id: "r1b",
            text: "callyard @pi #r1b type 1: mem1 mail2",
            envelope_sha256: "b".repeat(64),
            restore_guidance: true,
            compaction_epoch: 1,
            membership_epoch: 1,
            guidance_text: "OC_R3_GUIDANCE",
          })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      // Now session leaves and rejoins (`membership_epoch: 2`, `compaction_epoch: 1`)!
      currentMembershipEpoch = 2;
      currentCompEpoch = 1;
      currentRestore = true;
      streamsBySid.get("ses_rejoin")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-m2-1",
          attempt_id: "att-m2-1",
          short_id: "r2a",
          text: "callyard @pi #r2a type 1: mem2 mail1",
          envelope_sha256: "c".repeat(64),
          restore_guidance: true,
          compaction_epoch: 1,
          membership_epoch: 2,
          guidance_text: "OC_R3_GUIDANCE",
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      const rejoinCalls = syntheticCalls.filter((c) => c.sessionID === "ses_rejoin");
      expect(rejoinCalls.length).toBe(3);
      expect(rejoinCalls[0].text).toContain("OC_R3_GUIDANCE");
      expect(rejoinCalls[1].text).not.toContain("OC_R3_GUIDANCE");
      expect(rejoinCalls[2].text).toContain("OC_R3_GUIDANCE");
      // `Astra H3`: durable `/guidance-ack` calls MUST carry the exact `membership_epoch` (`1`, then `2`)!
      const rejoinAcks = reqs.filter((r) => r.url === "/guidance-ack" && r.body.sid === "ses_rejoin");
      expect(rejoinAcks.length).toBeGreaterThanOrEqual(2);
      expect(rejoinAcks[0].body.membership_epoch).toBe(1);
      expect(rejoinAcks[1].body.membership_epoch).toBe(2);

      // 3. `Astra H5`: succeeded `/record-compaction` + failed `/guidance-check` STILL guides Mail #1!
      failGuidanceCheck = true;
      streamsBySid.get("ses_failchk")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-fc-1",
          attempt_id: "att-fc-1",
          short_id: "fc1",
          text: "callyard @pi #fc1 type 2: mail after failed check",
          envelope_sha256: "d".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      const fcCalls = syntheticCalls.filter((c) => c.sessionID === "ses_failchk");
      expect(fcCalls.length).toBe(1);
      expect(fcCalls[0].text).toContain("Callyard standing guidance");
      failGuidanceCheck = false;

      // 4. `Astra M5`: malformed `/callyard` error emits visible non-waking (`resume: false`) notice!
      const badCmdOut = String(
        await callyardCmd!({
          sessionID: "ses_rejoin",
          prompt: { text: "send @pi 'unterminated" },
        }),
      );
      expect(badCmdOut).toContain("malformed");
      expect(
        syntheticCalls.some(
          (c) => c.sessionID === "ses_rejoin" && !c.resume && c.text.includes("malformed"),
        ),
      ).toBe(true);

      // 5. `Opus LOW`: `session.execution.failed` & `session.execution.aborted` report `state: "idle"`!
      const idleBefore = reqs.filter(
        (r) => r.url === "/report-state" && r.body.sid === "ses_rejoin" && r.body.state === "idle",
      ).length;
      pushBus({ type: "session.execution.failed", data: { sessionID: "ses_rejoin" } });
      pushBus({ type: "session.execution.aborted", data: { sessionID: "ses_rejoin" } });
      await new Promise((r) => setTimeout(r, 80));
      const idleAfter = reqs.filter(
        (r) => r.url === "/report-state" && r.body.sid === "ses_rejoin" && r.body.state === "idle",
      ).length;
      expect(idleAfter).toBe(idleBefore + 2);
    } finally {
      busDone = true;
      (busWake as (() => void) | null)?.();
      dispose?.();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round5 audit fixes: late-200 and late-403 /hello after bridge stop detach within original deadline (Opus L5, Astra R5-H2) and /record-compaction supplies membership_epoch for required /guidance-ack (Astra R5-H3)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r5-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    const reqs: Array<{ url: string; headers: Record<string, string | string[] | undefined>; body: Record<string, unknown> }> = [];
    let releaseLate200: (() => void) | null = null;
    let releaseLate403: (() => void) | null = null;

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
        reqs.push({ url, headers: req.headers, body });
        const reply = (code: number, obj: Record<string, unknown>) => {
          const out = JSON.stringify(obj);
          res.writeHead(code, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(out),
          });
          res.end(out);
        };
        if (url === "/hello" && body.sid === "ses_late_200") {
          releaseLate200 = () =>
            reply(200, {
              ok: true,
              conversation_id: "conv-oc-l200",
              attachment_id: "att-oc-l200",
              attachment_gen: 1,
              hook_token: "tok-oc-l200",
            });
          return;
        }
        if (url === "/hello" && body.sid === "ses_late_403") {
          releaseLate403 = () =>
            reply(403, {
              code: "peer_pid_mismatch",
              observer_id: "obs-oc-l403",
              observer_token: "tok-obs-oc-l403",
            });
          return;
        }
        reply(200, { ok: true });
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const sessionHooks = new Map<string, (ev: Record<string, unknown>) => Promise<unknown> | unknown>();
    let dispose: (() => void) | undefined;
    try {
      dispose = await setupCallyardOpenCodePlugin({
        session: {
          hook: (event: string, fn: (ev: Record<string, unknown>) => Promise<unknown> | unknown) => {
            sessionHooks.set(event, fn);
          },
          get: async ({ sessionID }: { sessionID: string }) => ({ id: sessionID, directory: sockDir }),
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      });

      // Start both sessions whose `/hello` blocks until AFTER `session.deleted` stops their bridges!
      const p200 = sessionHooks.get("context")!({ sessionID: "ses_late_200", messages: [] });
      const p403 = sessionHooks.get("context")!({ sessionID: "ses_late_403", messages: [] });
      await new Promise((r) => setTimeout(r, 30));
      await sessionHooks.get("deleted")!({ sessionID: "ses_late_200" });
      await sessionHooks.get("deleted")!({ sessionID: "ses_late_403" });
      (releaseLate200 as (() => void) | null)?.();
      (releaseLate403 as (() => void) | null)?.();
      await Promise.all([p200, p403]);
      await new Promise((r) => setTimeout(r, 40));

      expect(
        reqs.some(
          (r) =>
            r.url === "/session-end" &&
            r.body.att === "att-oc-l200" &&
            r.headers["x-callyard-hook-token"] === "tok-oc-l200",
        ),
      ).toBe(true);
      expect(
        reqs.some(
          (r) =>
            r.url === "/observer-end" &&
            r.body.observer_id === "obs-oc-l403" &&
            r.headers["x-callyard-hook-token"] === "tok-obs-oc-l403",
        ),
      ).toBe(true);
    } finally {
      dispose?.();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round7 audit fixes: failed /guidance-ack retained and retried across Mail #2 and plugin restart with yes,no,no guidance (Astra R7-M2) and O_NOFOLLOW symlinked socket dir rejection", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r7-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const symLinkDir = path.join(os.tmpdir(), `cy-oc-r7-sym-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
    fs.symlinkSync(sockDir, symLinkDir);
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failGuidanceAckOnce = true;
    let compactionEpoch = 0;
    let deliveredEpoch = 0;
    let lastMarker = "";
    const streamsBySid = new Map<string, http.ServerResponse>();
    const ackCalls: Array<Record<string, unknown>> = [];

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${String(body.sid)}`,
            attachment_id: `att-${String(body.sid)}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${String(body.sid)}`,
            already_joined_as: "oc-r7",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const mk = String(body.compaction_marker ?? "");
          let recorded = false;
          if (mk !== lastMarker) {
            lastMarker = mk;
            compactionEpoch += 1;
            recorded = true;
          }
          reply(200, { ok: true, compaction_epoch: compactionEpoch, membership_epoch: 1, recorded });
        } else if (url.startsWith("/guidance-check")) {
          reply(200, {
            restore_guidance: compactionEpoch > deliveredEpoch,
            compaction_epoch: compactionEpoch,
            guidance_delivered_epoch: deliveredEpoch,
            membership_epoch: 1,
            joined: true,
            guidance_text: "OC_R7_GUIDANCE",
          });
        } else if (url === "/guidance-ack") {
          ackCalls.push(body);
          if (failGuidanceAckOnce) {
            failGuidanceAckOnce = false;
            reply(503, { error: "transient ack failure" });
            return;
          }
          deliveredEpoch = Math.max(deliveredEpoch, Number(body.epoch ?? 0));
          reply(200, { ok: true, guidance_delivered_epoch: deliveredEpoch });
        } else {
          // NOTE: Intentionally do NOT advance `deliveredEpoch` on `/ack` when original dispatch had
          // `restore_guidance: false` (matching `worker.rs:576-581` described in `Astra R7-M2`)!
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context() {
            return {
              data: [
                {
                  id: "cmp-oc-r7-1",
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: 200 },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    let dispose1: (() => void) | undefined;
    let dispose2: (() => void) | undefined;
    try {
      // 0. `ADR-0005/0008`: symlinked parent dir rejected via O_NOFOLLOW + fstat!
      expect(verifySocketHygiene(path.join(symLinkDir, "plugin.sock")).ok).toBe(false);

      // 1. Instance #1: Mail #1 discovers compaction during pre-submission (`restore_guidance: false`
      //    on initial dispatch), prepends guidance (`yes`), and `/guidance-ack` fails 503!
      const inst1 = makeCtx();
      dispose1 = await setupCallyardOpenCodePlugin(inst1.ctx);
      await inst1.hooks.get("context")!({ sessionID: "ses_r7_m2", messages: [] });
      await new Promise((r) => setTimeout(r, 40));

      streamsBySid.get("ses_r7_m2")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r7-1",
          attempt_id: "att-r7-1",
          short_id: "m1a",
          text: "callyard @op #m1a type 1: mail 1",
          envelope_sha256: "a".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      expect(syntheticCalls.length).toBe(1);
      expect(syntheticCalls[0].text).toContain("OC_R7_GUIDANCE");
      // Initial `/guidance-ack` failed with 503 -> broker deliveredEpoch is STILL 0!
      expect(deliveredEpoch).toBe(0);

      // 2. Mail #2 arrives -> plugin retries deferred `/guidance-ack` -> broker advances to 1 ->
      //    Mail #2 gets NO guidance (`no`)!
      streamsBySid.get("ses_r7_m2")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r7-2",
          attempt_id: "att-r7-2",
          short_id: "m2b",
          text: "callyard @op #m2b type 1: mail 2",
          envelope_sha256: "b".repeat(64),
          restore_guidance: true,
          compaction_epoch: 1,
          membership_epoch: 1,
          guidance_text: "OC_R7_GUIDANCE",
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      expect(syntheticCalls.length).toBe(2);
      expect(syntheticCalls[1].text).not.toContain("OC_R7_GUIDANCE");
      expect(deliveredEpoch).toBe(1);
      expect(ackCalls.length).toBeGreaterThanOrEqual(2);

      // 3. Cold plugin restart BEFORE Mail #3 (even wiping process-wide state to simulate cold OS restart!)
      //    -> broker ALREADY has deliveredEpoch === 1 -> Mail #3 gets NO guidance (`yes, no, no`)!
      dispose1();
      dispose1 = undefined;
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.opencode.processGuidanceState.v1")
      ];
      const inst2 = makeCtx();
      dispose2 = await setupCallyardOpenCodePlugin(inst2.ctx);
      await inst2.hooks.get("context")!({ sessionID: "ses_r7_m2", messages: [] });
      await new Promise((r) => setTimeout(r, 40));

      streamsBySid.get("ses_r7_m2")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r7-3",
          attempt_id: "att-r7-3",
          short_id: "m3c",
          text: "callyard @op #m3c type 1: mail 3 after restart",
          envelope_sha256: "c".repeat(64),
          restore_guidance: compactionEpoch > deliveredEpoch,
          compaction_epoch: compactionEpoch,
          membership_epoch: 1,
          guidance_text: "OC_R7_GUIDANCE",
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 100));
      expect(syntheticCalls.length).toBe(3);
      expect(syntheticCalls[2].text).not.toContain("OC_R7_GUIDANCE");
    } finally {
      dispose1?.();
      dispose2?.();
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

  test("round8 audit fixes: OpenCode cold restart + failed /guidance-check on already-acked compaction produces yes,no,no (Astra R8-H4) and in-process reload preserves lastGuidedMarkerBySid (Opus NIT #7)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r8-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    let failGuidanceCheck = false;
    let failCompaction = false;
    let omitDeliveredEpochOnDup = false;
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const markerEpochMap = new Map<string, number>();
    const streamsBySid = new Map<string, http.ServerResponse>();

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "oc-r8",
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
          const payload: Record<string, unknown> = {
            ok: true,
            compaction_epoch: ep,
            membership_epoch: 1,
            recorded,
          };
          if (!omitDeliveredEpochOnDup || recorded) {
            payload.guidance_delivered_epoch = deliveredEpochBySid.get(sid) ?? 0;
          }
          reply(200, payload);
        } else if (url.startsWith("/guidance-check")) {
          if (failGuidanceCheck) {
            reply(503, { error: "guidance-check-503" });
            return;
          }
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") || "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            guidance_text: "OC_R8_GUIDANCE",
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

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context({ sessionID }) {
            return {
              data: [
                {
                  id: `cmp-${sessionID}-1`,
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: 200 },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const disposers: Array<() => void> = [];
    try {
      // 1. `Astra R8-H4`: Mail #1 guides & acks epoch 1 -> Mail #2 gets NO guidance ->
      //    cold restart (wipe `globalThis`) + `/guidance-check` fails 503 -> Mail #3 gets ZERO
      //    duplicate guidance (`yes, no, no`), BOTH with `guidance_delivered_epoch` returned AND
      //    with legacy duplicate response omitting `guidance_delivered_epoch`!
      const i1 = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
      await i1.hooks.get("context")!({ sessionID: "ses_r8_h4", messages: [] });
      await new Promise((r) => setTimeout(r, 40));

      streamsBySid.get("ses_r8_h4")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r8-1",
          attempt_id: "att-r8-1",
          short_id: "r81",
          text: "callyard @op #r81 type 1: mail 1",
          envelope_sha256: "a".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      streamsBySid.get("ses_r8_h4")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r8-2",
          attempt_id: "att-r8-2",
          short_id: "r82",
          text: "callyard @op #r82 type 1: mail 2",
          envelope_sha256: "b".repeat(64),
          restore_guidance: false,
          compaction_epoch: 1,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      expect(deliveredEpochBySid.get("ses_r8_h4")).toBe(1);

      // Cold restart BEFORE Mail #3 + `/guidance-check` fails 503!
      disposers.pop()?.();
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.opencode.processGuidanceState.v1")
      ];
      failGuidanceCheck = true;
      const i2 = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
      await i2.hooks.get("context")!({ sessionID: "ses_r8_h4", messages: [] });
      await new Promise((r) => setTimeout(r, 40));
      streamsBySid.get("ses_r8_h4")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r8-3",
          attempt_id: "att-r8-3",
          short_id: "r83",
          text: "callyard @op #r83 type 1: mail 3 after restart + 503 check",
          envelope_sha256: "c".repeat(64),
          restore_guidance: false,
          compaction_epoch: 1,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));

      // Also test cold restart against legacy duplicate response omitting `guidance_delivered_epoch`!
      disposers.pop()?.();
      delete (globalThis as Record<symbol, unknown>)[
        Symbol.for("dev.callyard.opencode.processGuidanceState.v1")
      ];
      omitDeliveredEpochOnDup = true;
      const i3 = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(i3.ctx));
      await i3.hooks.get("context")!({ sessionID: "ses_r8_h4", messages: [] });
      await new Promise((r) => setTimeout(r, 40));
      streamsBySid.get("ses_r8_h4")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-r8-4",
          attempt_id: "att-r8-4",
          short_id: "r84",
          text: "callyard @op #r84 type 1: mail 4 legacy dup + 503 check",
          envelope_sha256: "d".repeat(64),
          restore_guidance: false,
          compaction_epoch: 1,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));

      const h4Calls = syntheticCalls.filter((c) => c.sessionID === "ses_r8_h4");
      expect(h4Calls.length).toBe(4);
      expect(h4Calls[0].text).toContain("OC_R8_GUIDANCE");
      expect(h4Calls[1].text).not.toContain("OC_R8_GUIDANCE");
      expect(h4Calls[2].text).not.toContain("OC_R8_GUIDANCE");
      expect(h4Calls[2].text).not.toContain("Callyard standing guidance");
      expect(h4Calls[3].text).not.toContain("OC_R8_GUIDANCE");
      expect(h4Calls[3].text).not.toContain("Callyard standing guidance");

      // 2. `Opus NIT #7`: in-process reload during continuing `/record-compaction` 503 outage
      //    preserves `lastGuidedMarkerBySid` -> zero duplicate guidance!
      failGuidanceCheck = false;
      omitDeliveredEpochOnDup = false;
      failCompaction = true;
      const iRel1 = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(iRel1.ctx));
      await iRel1.hooks.get("context")!({ sessionID: "ses_r8_rel", messages: [] });
      await new Promise((r) => setTimeout(r, 40));
      streamsBySid.get("ses_r8_rel")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-rel-1",
          attempt_id: "att-rel-1",
          short_id: "rl1",
          text: "callyard @op #rl1 type 1: rel mail 1",
          envelope_sha256: "e".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      // Reload plugin in-process while `/record-compaction` is STILL failing 503!
      disposers.pop()?.();
      const iRel2 = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(iRel2.ctx));
      await iRel2.hooks.get("context")!({ sessionID: "ses_r8_rel", messages: [] });
      await new Promise((r) => setTimeout(r, 40));
      streamsBySid.get("ses_r8_rel")?.write(
        `${JSON.stringify({
          delivery_id: "dlv-rel-2",
          attempt_id: "att-rel-2",
          short_id: "rl2",
          text: "callyard @op #rl2 type 1: rel mail 2 after reload",
          envelope_sha256: "f".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      const relCalls = syntheticCalls.filter((c) => c.sessionID === "ses_r8_rel");
      expect(relCalls.length).toBe(2);
      expect(relCalls[0].text).toContain("Callyard standing guidance");
      expect(relCalls[1].text).not.toContain("Callyard standing guidance");
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round9 audit fixes: OpenCode lost /record-compaction reply produces yes,no,no with single epoch-1 ack both without and with plugin reload (Astra R9-H3)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r9-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    const dropFirstReplyForSid = new Set<string>(["ses_r9_noreload", "ses_r9_reload"]);
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();
    const ackCountBySid = new Map<string, number>();
    const streamsBySid = new Map<string, http.ServerResponse>();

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "oc-r9",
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
            latestMarkerBySid.set(sid, mk);
            recorded = true;
          }
          if (dropFirstReplyForSid.delete(sid)) {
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
          const sid = u.searchParams.get("sid") || "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            guidance_text: "OC_R9_GUIDANCE",
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          ackCountBySid.set(sid, (ackCountBySid.get(sid) ?? 0) + 1);
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else if (url === "/ack") {
          const sid = String(body.sid ?? "");
          if (body.guidance_included === true && Number(body.compaction_epoch ?? 0) > 0) {
            ackCountBySid.set(sid, (ackCountBySid.get(sid) ?? 0) + 1);
            const next = Math.max(
              deliveredEpochBySid.get(sid) ?? 0,
              Number(body.compaction_epoch ?? 0),
            );
            deliveredEpochBySid.set(sid, next);
          }
          reply(200, { ok: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context({ sessionID }) {
            return {
              data: [
                {
                  id: `cmp-${sessionID}-1`,
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: 200 },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const disposers: Array<() => void> = [];
    try {
      for (const reloadBetween of [false, true]) {
        const sid = reloadBetween ? "ses_r9_reload" : "ses_r9_noreload";
        const i1 = makeCtx();
        disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
        await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
        await new Promise((r) => setTimeout(r, 40));

        // Mail #1: `/record-compaction` commits epoch 1 on broker then drops reply -> local guidance!
        streamsBySid.get(sid)?.write(
          `${JSON.stringify({
            delivery_id: `dlv-${sid}-1`,
            attempt_id: `att-${sid}-1`,
            short_id: "r91",
            text: "callyard @op #r91 type 1: mail 1",
            envelope_sha256: "a".repeat(64),
            restore_guidance: false,
            compaction_epoch: 0,
            membership_epoch: 1,
          })}\n`,
        );
        await new Promise((r) => setTimeout(r, 110));
        expect(compactionEpochBySid.get(sid)).toBe(1);
        expect(deliveredEpochBySid.get(sid) ?? 0).toBe(0);

        if (reloadBetween) {
          disposers.pop()?.();
          const i2 = makeCtx();
          disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
          await i2.hooks.get("context")!({ sessionID: sid, messages: [] });
          await new Promise((r) => setTimeout(r, 40));
        }

        // Mail #2 arrives with `restore_guidance: true, compaction_epoch: 1` -> MUST NOT repeat
        // guidance AND MUST acknowledge epoch 1 ONLY ONCE!
        streamsBySid.get(sid)?.write(
          `${JSON.stringify({
            delivery_id: `dlv-${sid}-2`,
            attempt_id: `att-${sid}-2`,
            short_id: "r92",
            text: "callyard @op #r92 type 1: mail 2",
            envelope_sha256: "b".repeat(64),
            restore_guidance: true,
            compaction_epoch: 1,
            membership_epoch: 1,
            guidance_text: "OC_R9_GUIDANCE",
          })}\n`,
        );
        await new Promise((r) => setTimeout(r, 110));

        // Mail #3 arrives -> NO guidance!
        streamsBySid.get(sid)?.write(
          `${JSON.stringify({
            delivery_id: `dlv-${sid}-3`,
            attempt_id: `att-${sid}-3`,
            short_id: "r93",
            text: "callyard @op #r93 type 1: mail 3",
            envelope_sha256: "c".repeat(64),
            restore_guidance: false,
            compaction_epoch: 1,
            membership_epoch: 1,
          })}\n`,
        );
        await new Promise((r) => setTimeout(r, 110));

        const calls = syntheticCalls.filter((c) => c.sessionID === sid);
        expect(calls.length).toBe(3);
        expect(calls[0].text).toContain("Callyard standing guidance");
        expect(calls[1].text).not.toContain("Callyard standing guidance");
        expect(calls[1].text).not.toContain("OC_R9_GUIDANCE");
        expect(calls[2].text).not.toContain("Callyard standing guidance");
        expect(calls[2].text).not.toContain("OC_R9_GUIDANCE");
        expect(deliveredEpochBySid.get(sid)).toBe(1);
        expect(ackCountBySid.get(sid)).toBe(1);
      }
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round11 audit fixes: OpenCode lost /record-compaction reply followed by continuing 503 / 500 / second lost reply (with & without reload) produces yes,no,no with single epoch-1 ack while still guiding genuinely newer broker epoch 2 (Astra R11-H3)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r11-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    type RetryMode = "503" | "500" | "drop";
    const retryModeBySid = new Map<string, RetryMode>();
    const compCallsBySid = new Map<string, number>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();
    const ackCountBySid = new Map<string, number>();
    const streamsBySid = new Map<string, http.ServerResponse>();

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "oc-r11",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mk = String(body.compaction_marker ?? "");
          const key = `${sid}:1:${mk}`;
          const callNo = (compCallsBySid.get(sid) ?? 0) + 1;
          compCallsBySid.set(sid, callNo);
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
          if (callNo === 1) {
            // First `/record-compaction` commits on broker then loses reply!
            res.destroy();
            return;
          }
          const mode = retryModeBySid.get(sid);
          if (mode === "503") {
            reply(503, { error: "still-unavailable" });
            return;
          }
          if (mode === "500") {
            reply(500, { error: "internal-error" });
            return;
          }
          if (mode === "drop") {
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
          const sid = u.searchParams.get("sid") || "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            compaction_marker: latestMarkerBySid.get(sid) ?? null,
            guidance_text: "OC_R11_GUIDANCE",
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          ackCountBySid.set(sid, (ackCountBySid.get(sid) ?? 0) + 1);
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else if (url === "/ack") {
          const sid = String(body.sid ?? "");
          if (body.guidance_included === true && Number(body.compaction_epoch ?? 0) > 0) {
            ackCountBySid.set(sid, (ackCountBySid.get(sid) ?? 0) + 1);
            const next = Math.max(
              deliveredEpochBySid.get(sid) ?? 0,
              Number(body.compaction_epoch ?? 0),
            );
            deliveredEpochBySid.set(sid, next);
          }
          reply(200, { ok: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context({ sessionID }) {
            return {
              data: [
                {
                  id: `cmp-${sessionID}-1`,
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: 200 },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const disposers: Array<() => void> = [];
    try {
      // 1. Sweep ALL 6 Astra R11-H3 continuing-outage scenarios: (503, 500, second lost reply)
      //    x (without reload, with reload) -> EVERY case MUST produce `yes, no, no` and ONE ack!
      for (const mode of ["503", "500", "drop"] as const) {
        for (const reloadBetween of [false, true]) {
          const sid = `ses_r11_${mode}_${reloadBetween ? "reload" : "noreload"}`;
          retryModeBySid.set(sid, mode);
          const i1 = makeCtx();
          disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
          await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
          await new Promise((r) => setTimeout(r, 30));

          // Mail #1: `/record-compaction` commits epoch 1 then drops reply -> local guidance!
          streamsBySid.get(sid)?.write(
            `${JSON.stringify({
              delivery_id: `dlv-${sid}-1`,
              attempt_id: `att-${sid}-1`,
              short_id: "c11",
              text: "callyard @op #c11 type 1: mail 1",
              envelope_sha256: "a".repeat(64),
              restore_guidance: false,
              compaction_epoch: 0,
              membership_epoch: 1,
            })}\n`,
          );
          await new Promise((r) => setTimeout(r, 90));
          expect(compactionEpochBySid.get(sid)).toBe(1);
          expect(deliveredEpochBySid.get(sid) ?? 0).toBe(0);

          if (reloadBetween) {
            disposers.pop()?.();
            const i2 = makeCtx();
            disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
            await i2.hooks.get("context")!({ sessionID: sid, messages: [] });
            await new Promise((r) => setTimeout(r, 30));
          }

          // Mail #2 arrives with `restore_guidance: true, compaction_epoch: 1` while retry
          // STILL fails with 503/500/dropped reply -> MUST suppress duplicate guidance AND emit
          // ONLY ONE ack for epoch 1!
          streamsBySid.get(sid)?.write(
            `${JSON.stringify({
              delivery_id: `dlv-${sid}-2`,
              attempt_id: `att-${sid}-2`,
              short_id: "c12",
              text: "callyard @op #c12 type 1: mail 2",
              envelope_sha256: "b".repeat(64),
              restore_guidance: true,
              compaction_epoch: 1,
              membership_epoch: 1,
              guidance_text: "OC_R11_GUIDANCE",
            })}\n`,
          );
          await new Promise((r) => setTimeout(r, 90));

          // Mail #3 arrives -> NO guidance!
          streamsBySid.get(sid)?.write(
            `${JSON.stringify({
              delivery_id: `dlv-${sid}-3`,
              attempt_id: `att-${sid}-3`,
              short_id: "c13",
              text: "callyard @op #c13 type 1: mail 3",
              envelope_sha256: "c".repeat(64),
              restore_guidance: false,
              compaction_epoch: 1,
              membership_epoch: 1,
            })}\n`,
          );
          await new Promise((r) => setTimeout(r, 90));

          const calls = syntheticCalls.filter((c) => c.sessionID === sid);
          expect(calls.length).toBe(3);
          const flags = calls.map(
            (c) =>
              c.text.includes("Callyard standing guidance") || c.text.includes("OC_R11_GUIDANCE"),
          );
          expect(flags).toEqual([true, false, false]);
          expect(deliveredEpochBySid.get(sid)).toBe(1);
          expect(ackCountBySid.get(sid)).toBe(1);
        }
      }

      // 2. Verify a genuinely NEWER broker epoch (`compaction_epoch: 2`) arriving while
      //    `/record-compaction` is still returning 503 for old `cmp-1` IS STILL GUIDED!
      const sidNewer = "ses_r11_newer_epoch2";
      retryModeBySid.set(sidNewer, "503");
      const iNew = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(iNew.ctx));
      await iNew.hooks.get("context")!({ sessionID: sidNewer, messages: [] });
      await new Promise((r) => setTimeout(r, 30));
      streamsBySid.get(sidNewer)?.write(
        `${JSON.stringify({
          delivery_id: "dlv-new-1",
          attempt_id: "att-new-1",
          short_id: "n11",
          text: "callyard @op #n11 type 1: mail 1",
          envelope_sha256: "d".repeat(64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      compactionEpochBySid.set(sidNewer, 2);
      latestMarkerBySid.set(sidNewer, "cmp-newer-2");
      streamsBySid.get(sidNewer)?.write(
        `${JSON.stringify({
          delivery_id: "dlv-new-2",
          attempt_id: "att-new-2",
          short_id: "n12",
          text: "callyard @op #n12 type 1: mail 2 newer epoch 2",
          envelope_sha256: "e".repeat(64),
          restore_guidance: true,
          compaction_epoch: 2,
          compaction_marker: "cmp-newer-2",
          membership_epoch: 1,
          guidance_text: "OC_R11_EPOCH2_GUIDANCE",
        })}\n`,
      );
      await new Promise((r) => setTimeout(r, 90));
      const newerCalls = syntheticCalls.filter((c) => c.sessionID === sidNewer);
      expect(newerCalls.length).toBe(2);
      expect(newerCalls[0].text).toContain("Callyard standing guidance");
      expect(newerCalls[1].text).toContain("OC_R11_EPOCH2_GUIDANCE");
      expect(deliveredEpochBySid.get(sidNewer)).toBe(2);
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round12 audit fixes: OpenCode NEVER infers or acknowledges an undelivered newer epoch 2 when context still sees C1 across all 6 outage combinations (Astra R12-H3)", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r12-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    type RetryMode = "503" | "500" | "drop";
    const retryModeBySid = new Map<string, RetryMode>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const acksBySid = new Map<string, Array<{ url: string; epoch: number; marker: string | null }>>();
    const streamsBySid = new Map<string, http.ServerResponse>();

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "oc-r12",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mode = retryModeBySid.get(sid) ?? "503";
          if (mode === "503") {
            reply(503, { error: "still-unavailable" });
          } else if (mode === "500") {
            reply(500, { error: "internal-error" });
          } else {
            res.destroy();
          }
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") || "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            compaction_marker: latestMarkerBySid.get(sid) ?? null,
            guidance_text: "OC_R12_GUIDANCE",
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const ep = Number(body.epoch ?? 0);
          const mk = typeof body.compaction_marker === "string" ? body.compaction_marker : null;
          const arr = acksBySid.get(sid) ?? [];
          arr.push({ url, epoch: ep, marker: mk });
          acksBySid.set(sid, arr);
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, ep);
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else if (url === "/ack") {
          const sid = String(body.sid ?? "");
          if (body.guidance_included === true && Number(body.compaction_epoch ?? 0) > 0) {
            const ep = Number(body.compaction_epoch ?? 0);
            const arr = acksBySid.get(sid) ?? [];
            arr.push({ url, epoch: ep, marker: null });
            acksBySid.set(sid, arr);
            deliveredEpochBySid.set(sid, Math.max(deliveredEpochBySid.get(sid) ?? 0, ep));
          }
          reply(200, { ok: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context({ sessionID }) {
            // Stale message lookup STILL returns C1 even after C2 committed on broker!
            return {
              data: [
                {
                  id: `cmp-${sessionID}-1`,
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: 200 },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const disposers: Array<() => void> = [];
    try {
      // Exact Astra R12-H3 sequence across all 6 outage combinations AND a legacy-broker variant
      // where `compaction_marker` is omitted completely!
      for (const omitMarker of [false, true]) {
        for (const mode of ["503", "500", "drop"] as const) {
          for (const reloadBetween of [false, true]) {
            const sid = `ses_r12_${omitMarker ? "nomk" : "mk"}_${mode}_${reloadBetween ? "rel" : "norel"}`;
            retryModeBySid.set(sid, mode);
            // Simulate context hook committing C1 (epoch 1) and losing reply!
            compactionEpochBySid.set(sid, 1);
            if (!omitMarker) latestMarkerBySid.set(sid, `cmp-${sid}-1:200`);

            const i1 = makeCtx();
            disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
            await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
            await new Promise((r) => setTimeout(r, 30));

            // Mail #1 arrives ALREADY carrying epoch 1 -> receives guidance (`yes`)!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-1`,
                attempt_id: `att-${sid}-1`,
                short_id: "h31",
                text: "callyard @op #h31 type 1: mail 1",
                envelope_sha256: "a".repeat(64),
                restore_guidance: true,
                compaction_epoch: 1,
                ...(omitMarker ? {} : { compaction_marker: `cmp-${sid}-1:200` }),
                membership_epoch: 1,
                guidance_text: "OC_R12_GUIDANCE",
              })}\n`,
            );
            await new Promise((r) => setTimeout(r, 90));

            // C2 commits on broker (epoch 2) with lost reply, while `context` lookup still sees C1!
            compactionEpochBySid.set(sid, 2);
            if (!omitMarker) latestMarkerBySid.set(sid, `cmp-${sid}-2:300`);

            if (reloadBetween) {
              disposers.pop()?.();
              const i2 = makeCtx();
              disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
              await i2.hooks.get("context")!({ sessionID: sid, messages: [] });
              await new Promise((r) => setTimeout(r, 30));
            }

            // Mail #2 arrives with `restore_guidance: true, compaction_epoch: 2` while
            // `/record-compaction(C1)` fails with 503/500/drop -> MUST DELIVER GUIDANCE FOR EPOCH 2!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-2`,
                attempt_id: `att-${sid}-2`,
                short_id: "h32",
                text: "callyard @op #h32 type 1: mail 2 epoch 2",
                envelope_sha256: "b".repeat(64),
                restore_guidance: true,
                compaction_epoch: 2,
                ...(omitMarker ? {} : { compaction_marker: `cmp-${sid}-2:300` }),
                membership_epoch: 1,
                guidance_text: "OC_R12_EPOCH2_GUIDANCE",
              })}\n`,
            );
            await new Promise((r) => setTimeout(r, 90));

            // Mail #3 arrives -> NO duplicate guidance!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-3`,
                attempt_id: `att-${sid}-3`,
                short_id: "h33",
                text: "callyard @op #h33 type 1: mail 3",
                envelope_sha256: "c".repeat(64),
                restore_guidance: false,
                compaction_epoch: 2,
                ...(omitMarker ? {} : { compaction_marker: `cmp-${sid}-2:300` }),
                membership_epoch: 1,
              })}\n`,
            );
            await new Promise((r) => setTimeout(r, 90));

            const calls = syntheticCalls.filter((c) => c.sessionID === sid);
            expect(calls.length).toBe(3);
            const flags = calls.map(
              (c) =>
                c.text.includes("Callyard standing guidance") ||
                c.text.includes("OC_R12_GUIDANCE") ||
                c.text.includes("OC_R12_EPOCH2_GUIDANCE"),
            );
            expect(flags).toEqual([true, true, false]);
            expect(deliveredEpochBySid.get(sid)).toBe(2);
          }
        }
      }
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  });

  test("round13 audit fixes: OpenCode remembers authoritative broker marker when context catches up to C2 on Mail #3 (H4a) AND delivers epoch 2 immediately on stale markerless dispatch via /guidance-check (H4b) across all 12 outage x reload x marker combinations", async () => {
    const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "cy-oc-r13-"));
    fs.chmodSync(sockDir, 0o700);
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;

    type RetryMode = "503" | "500" | "drop";
    const retryModeBySid = new Map<string, RetryMode>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string | null>();
    const contextMarkerBySid = new Map<string, { id: string; created: number }>();
    const streamsBySid = new Map<string, http.ServerResponse>();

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
          reply(200, {
            ok: true,
            conversation_id: `conv-${sid}`,
            attachment_id: `att-${sid}-${Date.now()}`,
            attachment_gen: 1,
            hook_token: `tok-${sid}`,
            already_joined_as: "oc-r13",
            membership_epoch: 1,
          });
        } else if (url === "/record-compaction") {
          const sid = String(body.sid ?? "");
          const mode = retryModeBySid.get(sid) ?? "503";
          if (mode === "503") {
            reply(503, { error: "rc-503" });
            return;
          }
          if (mode === "500") {
            reply(500, { error: "rc-500" });
            return;
          }
          res.destroy();
          return;
        } else if (url.startsWith("/guidance-check")) {
          const u = new URL(url, "http://localhost");
          const sid = u.searchParams.get("sid") || "";
          const cEp = compactionEpochBySid.get(sid) ?? 0;
          const dEp = deliveredEpochBySid.get(sid) ?? 0;
          reply(200, {
            restore_guidance: cEp > dEp,
            compaction_epoch: cEp,
            guidance_delivered_epoch: dEp,
            membership_epoch: 1,
            joined: true,
            compaction_marker: latestMarkerBySid.get(sid) ?? null,
            guidance_text: "OC_R13_CHECK_GUIDANCE",
          });
        } else if (url === "/guidance-ack") {
          const sid = String(body.sid ?? "");
          const next = Math.max(deliveredEpochBySid.get(sid) ?? 0, Number(body.epoch ?? 0));
          deliveredEpochBySid.set(sid, next);
          reply(200, { ok: true, guidance_delivered_epoch: next });
        } else if (url === "/ack") {
          const sid = String(body.sid ?? "");
          if (body.guidance_included === true && Number(body.compaction_epoch ?? 0) > 0) {
            const next = Math.max(
              deliveredEpochBySid.get(sid) ?? 0,
              Number(body.compaction_epoch ?? 0),
            );
            deliveredEpochBySid.set(sid, next);
          }
          reply(200, { ok: true });
        } else {
          reply(200, { ok: true });
        }
      });
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const makeCtx = () => {
      const hooks = new Map<string, (ev: OpenCodeContextEvent) => Promise<void> | void>();
      const ctx: OpenCodePluginContext = {
        location: { directory: sockDir },
        session: {
          async get({ sessionID }) {
            return {
              data: {
                id: sessionID,
                parentID: null,
                outcome: "succeeded",
                time: { created: 100, updated: 200, busy: 200, idle: 205 },
              },
            };
          },
          async context({ sessionID }) {
            const cm = contextMarkerBySid.get(sessionID) ?? { id: `cmp-${sessionID}-1`, created: 200 };
            return {
              data: [
                {
                  id: cm.id,
                  type: "compaction",
                  status: "completed",
                  summary: "compacted",
                  time: { created: cm.created },
                },
              ],
            };
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
          hook(ev, fn) {
            hooks.set(ev, fn);
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const waitFor = async (pred: () => boolean, maxMs = 1500): Promise<void> => {
      const end = Date.now() + maxMs;
      while (!pred() && Date.now() < end) {
        await new Promise((r) => setTimeout(r, 8));
      }
    };

    const disposers: Array<() => void> = [];
    try {
      // Path A (12 combinations: 3 failure modes x 2 reload modes x 2 broker-marker placements:
      // directly on `ev` vs only on `GET /guidance-check`): Mail #2 delivers C2 while context still
      // reports C1, then Mail #3 context catches up to C2 during continuing outage -> `yes, yes, no`!
      for (const markerOnEvent of [true, false]) {
        for (const mode of ["503", "500", "drop"] as const) {
          for (const reloadBetween of [false, true]) {
            const sid = `ses_r13a_${markerOnEvent ? "ev" : "chk"}_${mode}_${reloadBetween ? "rel" : "norel"}`;
            const c1Mk = `cmp-${sid}-1:200`;
            const c2Mk = `cmp-${sid}-2:300`;
            retryModeBySid.set(sid, mode);
            contextMarkerBySid.set(sid, { id: `cmp-${sid}-1`, created: 200 });
            compactionEpochBySid.set(sid, 1);
            latestMarkerBySid.set(sid, c1Mk);

            const i1 = makeCtx();
            disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
            await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
            await waitFor(() => streamsBySid.has(sid));

            // Mail #1: C1 (`yes`)
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-1`,
                attempt_id: `att-${sid}-1`,
                short_id: "a11",
                text: "callyard @op #a11 type 1: m1",
                envelope_sha256: "a".repeat(64),
                restore_guidance: true,
                compaction_epoch: 1,
                ...(markerOnEvent ? { compaction_marker: c1Mk } : {}),
                membership_epoch: 1,
                guidance_text: "OC_R13_G1",
              })}\n`,
            );
            await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);

            // Broker advances to C2 (epoch 2), while local context STILL reports C1!
            compactionEpochBySid.set(sid, 2);
            latestMarkerBySid.set(sid, c2Mk);

            if (reloadBetween) {
              disposers.pop()?.();
              streamsBySid.delete(sid);
              const i2 = makeCtx();
              disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
              await i2.hooks.get("context")!({ sessionID: sid, messages: [] });
              await waitFor(() => streamsBySid.has(sid));
            }

            // Mail #2: delivers authoritative C2 guidance (`yes`) while local context is still C1!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-2`,
                attempt_id: `att-${sid}-2`,
                short_id: "a12",
                text: "callyard @op #a12 type 1: m2",
                envelope_sha256: "b".repeat(64),
                restore_guidance: true,
                compaction_epoch: 2,
                ...(markerOnEvent ? { compaction_marker: c2Mk } : {}),
                membership_epoch: 1,
                guidance_text: "OC_R13_G2",
              })}\n`,
            );
            await waitFor(
              () =>
                syntheticCalls.filter((c) => c.sessionID === sid).length >= 2 &&
                (deliveredEpochBySid.get(sid) ?? 0) >= 2,
            );

            // Now local context catches up to C2 during the continuing `/record-compaction` outage!
            contextMarkerBySid.set(sid, { id: `cmp-${sid}-2`, created: 300 });
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-3`,
                attempt_id: `att-${sid}-3`,
                short_id: "a13",
                text: "callyard @op #a13 type 1: m3",
                envelope_sha256: "c".repeat(64),
                restore_guidance: false,
                compaction_epoch: 2,
                ...(markerOnEvent ? { compaction_marker: c2Mk } : {}),
                membership_epoch: 1,
              })}\n`,
            );
            await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 3);

            const calls = syntheticCalls.filter((c) => c.sessionID === sid);
            expect(calls.length).toBe(3);
            const flags = calls.map(
              (c) =>
                c.text.includes("Callyard standing guidance") ||
                c.text.includes("OC_R13_G1") ||
                c.text.includes("OC_R13_G2") ||
                c.text.includes("OC_R13_CHECK_GUIDANCE"),
            );
            expect(flags).toEqual([true, true, false]);
            expect(deliveredEpochBySid.get(sid)).toBe(2);
          }
        }
      }

      // Path B (12 combinations: 3 failure modes x 2 reload modes x 2 broker-marker states:
      // `/guidance-check` supplies C2 marker vs `null`): stale markerless dispatch reports
      // `compaction_epoch: 1, restore_guidance: false` while `/guidance-check` reports
      // `restore_guidance: true, compaction_epoch: 2` -> Mail #2 MUST deliver immediately (`yes, yes, no`)!
      for (const checkHasMarker of [true, false]) {
        for (const mode of ["503", "500", "drop"] as const) {
          for (const reloadBetween of [false, true]) {
            const sid = `ses_r13b_${checkHasMarker ? "mk" : "nomk"}_${mode}_${reloadBetween ? "rel" : "norel"}`;
            const c1Mk = `cmp-${sid}-1:200`;
            const c2Mk = `cmp-${sid}-2:300`;
            retryModeBySid.set(sid, mode);
            contextMarkerBySid.set(sid, { id: `cmp-${sid}-1`, created: 200 });
            compactionEpochBySid.set(sid, 1);
            latestMarkerBySid.set(sid, checkHasMarker ? c1Mk : null);

            const i1 = makeCtx();
            disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
            await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
            await waitFor(() => streamsBySid.has(sid));

            // Mail #1: C1 (`yes`)
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-1`,
                attempt_id: `att-${sid}-1`,
                short_id: "b11",
                text: "callyard @op #b11 type 1: m1",
                envelope_sha256: "a".repeat(64),
                restore_guidance: true,
                compaction_epoch: 1,
                membership_epoch: 1,
                guidance_text: "OC_R13_G1",
              })}\n`,
            );
            await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);

            // Broker advances to epoch 2, while Mail #2 carries STALE markerless epoch 1 / `restore_guidance: false`!
            compactionEpochBySid.set(sid, 2);
            latestMarkerBySid.set(sid, checkHasMarker ? c2Mk : null);

            if (reloadBetween) {
              disposers.pop()?.();
              streamsBySid.delete(sid);
              const i2 = makeCtx();
              disposers.push(await setupCallyardOpenCodePlugin(i2.ctx));
              await i2.hooks.get("context")!({ sessionID: sid, messages: [] });
              await waitFor(() => streamsBySid.has(sid));
            }

            // Mail #2: stale markerless dispatch -> `/guidance-check` reports epoch 2 -> MUST guide NOW (`yes`)!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-2`,
                attempt_id: `att-${sid}-2`,
                short_id: "b12",
                text: "callyard @op #b12 type 1: m2 stale",
                envelope_sha256: "b".repeat(64),
                restore_guidance: false,
                compaction_epoch: 1,
                membership_epoch: 1,
              })}\n`,
            );
            await waitFor(
              () =>
                syntheticCalls.filter((c) => c.sessionID === sid).length >= 2 &&
                (deliveredEpochBySid.get(sid) ?? 0) >= 2,
            );

            // Mail #3: epoch 2 already delivered -> NO duplicate (`no`)!
            streamsBySid.get(sid)?.write(
              `${JSON.stringify({
                delivery_id: `dlv-${sid}-3`,
                attempt_id: `att-${sid}-3`,
                short_id: "b13",
                text: "callyard @op #b13 type 1: m3",
                envelope_sha256: "c".repeat(64),
                restore_guidance: false,
                compaction_epoch: 2,
                membership_epoch: 1,
              })}\n`,
            );
            await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 3);

            const calls = syntheticCalls.filter((c) => c.sessionID === sid);
            expect(calls.length).toBe(3);
            const flags = calls.map(
              (c) =>
                c.text.includes("Callyard standing guidance") ||
                c.text.includes("OC_R13_G1") ||
                c.text.includes("OC_R13_CHECK_GUIDANCE"),
            );
            expect(flags).toEqual([true, true, false]);
            expect(deliveredEpochBySid.get(sid)).toBe(2);
          }
        }
      }

      // Path C (Round 16 Astra H3): C1 acked, C2 observed via context with `/record-compaction`
      // 500 leaving C2 pending, then Mail #1 arrives while `/guidance-check` returns C1 with
      // `restore_guidance: false` -> Mail #1 MUST STILL receive guidance (`yes, no`)!
      {
        const sid = "ses_r16_h3_pending_c2";
        const c1Mk = `cmp-${sid}-1:200`;
        retryModeBySid.set(sid, "500");
        contextMarkerBySid.set(sid, { id: `cmp-${sid}-1`, created: 200 });
        compactionEpochBySid.set(sid, 1);
        latestMarkerBySid.set(sid, c1Mk);
        const i1 = makeCtx();
        disposers.push(await setupCallyardOpenCodePlugin(i1.ctx));
        await i1.hooks.get("context")!({ sessionID: sid, messages: [] });
        await waitFor(() => streamsBySid.has(sid));
        // Mail #1: C1 (`yes`)
        streamsBySid.get(sid)?.write(
          `${JSON.stringify({
            delivery_id: `dlv-${sid}-1`,
            attempt_id: `att-${sid}-1`,
            short_id: "h31",
            text: "callyard @op #h31 type 1: m1",
            envelope_sha256: "a".repeat(64),
            restore_guidance: true,
            compaction_epoch: 1,
            membership_epoch: 1,
            compaction_marker: c1Mk,
            guidance_text: "OC_R13_G1",
          })}\n`,
        );
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);
        await waitFor(() => deliveredEpochBySid.get(sid) === 1);
        // C2 occurs, `/record-compaction` returns 500 leaving C2 pending, then context briefly
        // returns C1 while `/guidance-check` returns `restore_guidance: false` for C1.
        contextMarkerBySid.set(sid, { id: `cmp-${sid}-2`, created: 300 });
        await i1.hooks.get("context")!({
          sessionID: sid,
          session: {
            id: sid,
            outcome: "succeeded",
            time: { created: 100, updated: 305, busy: 300, idle: 305 },
          },
          messages: [
            {
              id: `cmp-${sid}-2`,
              type: "compaction",
              status: "completed",
              summary: "compacted",
              time: { created: 300 },
            },
          ],
        });
        contextMarkerBySid.set(sid, { id: `cmp-${sid}-1`, created: 200 });
        streamsBySid.get(sid)?.write(
          `${JSON.stringify({
            delivery_id: `dlv-${sid}-2`,
            attempt_id: `att-${sid}-2`,
            short_id: "h32",
            text: "callyard @op #h32 type 1: m2",
            envelope_sha256: "b".repeat(64),
            restore_guidance: false,
            compaction_epoch: 1,
            membership_epoch: 1,
          })}\n`,
        );
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 2);
        const calls = syntheticCalls.filter((c) => c.sessionID === sid);
        expect(
          calls[1]!.text.includes("Callyard standing guidance") ||
            calls[1]!.text.includes("OC_R13_G1") ||
            calls[1]!.text.includes("OC_R13_CHECK_GUIDANCE"),
        ).toBe(true);
      }
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }, 15_000);

  test("round25 audit fixes: bare {id} session metadata yields [true,false,false] (Astra R25 M-2), {data:undefined} preserves once-per-epoch suppression across fallback and recovery without blocking newer C2 (Astra R25 M-3), and sync throws still guide (Opus R25 L-2)", async () => {
    const sockDir = fs.mkdtempSync("/tmp/cyrd-oc-r25-");
    const sockPath = path.join(sockDir, "plugin.sock");
    const prevRt = process.env.CALLYARD_RUNTIME_DIR;
    process.env.CALLYARD_RUNTIME_DIR = sockDir;

    const streamsBySid = new Map<string, http.ServerResponse>();
    const compactionEpochBySid = new Map<string, number>();
    const deliveredEpochBySid = new Map<string, number>();
    const latestMarkerBySid = new Map<string, string>();
    const markerEpochMap = new Map<string, number>();

    const srv = http.createServer((req, res) => {
      const urlObj = new URL(req.url || "/", "http://localhost");
      const urlPath = urlObj.pathname;
      if (urlPath === "/events") {
        const sid = urlObj.searchParams.get("sid") || "";
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        streamsBySid.set(sid, res);
        return;
      }
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const b = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const sid = String(b.sid ?? urlObj.searchParams.get("sid") ?? "");
        if (urlPath === "/hello") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              conversation_id: `conv-${sid}`,
              attachment_id: `att-${sid}`,
              attachment_gen: 1,
              hook_token: `tok-${sid}`,
              already_joined_as: "@oc",
              membership_epoch: 1,
            }),
          );
          return;
        }
        if (urlPath === "/record-compaction") {
          const mk = String(b.compaction_marker ?? "");
          const mKey = `${sid}:1:${mk}`;
          let ep = markerEpochMap.get(mKey) ?? 0;
          const del = deliveredEpochBySid.get(sid) ?? 0;
          let recorded = false;
          if (ep === 0) {
            ep = (compactionEpochBySid.get(sid) ?? 0) + 1;
            compactionEpochBySid.set(sid, ep);
            markerEpochMap.set(mKey, ep);
            latestMarkerBySid.set(sid, mk);
            recorded = true;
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
              guidance_text: restore ? "OC_R25_GUIDANCE" : null,
            }),
          );
          return;
        }
        if (urlPath === "/guidance-ack") {
          const ep = Number(b.epoch ?? 0);
          if (ep > 0) {
            deliveredEpochBySid.set(sid, Math.max(deliveredEpochBySid.get(sid) ?? 0, ep));
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              guidance_delivered_epoch: deliveredEpochBySid.get(sid) ?? 0,
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((r) => srv.listen(sockPath, r));

    const waitFor = async (cond: () => boolean, ms = 4000) => {
      const dl = Date.now() + ms;
      while (!cond()) {
        if (Date.now() >= dl) throw new Error("waitFor timed out");
        await new Promise((r) => setTimeout(r, 15));
      }
    };
    const isGuided = (text: string) =>
      text.includes("OC_R25_GUIDANCE") || text.includes("Callyard standing guidance");

    const syntheticCalls: Array<{ sessionID: string; text: string }> = [];
    const sessionGetBehavior = new Map<string, () => unknown>();
    const contextBehavior = new Map<string, () => unknown>();
    const disposers: Array<() => void> = [];

    const makeCtx = () => {
      const hooks = new Map<string, (ev: Record<string, unknown>) => Promise<unknown> | unknown>();
      const ctx: OpenCodePluginContext = {
        session: {
          hook: (ev, fn) => hooks.set(ev, fn),
          get: ({ sessionID }) => {
            const fn = sessionGetBehavior.get(sessionID);
            const val = (fn ? fn() : { data: { id: sessionID, parentID: null } }) as
              | OpenCodeSessionRecord
              | { data?: OpenCodeSessionRecord }
              | null;
            return Promise.resolve(val);
          },
          context: ({ sessionID }) => {
            const fn = contextBehavior.get(sessionID);
            const val = (fn ? fn() : { data: [] }) as
              | OpenCodeMessageRecord[]
              | { data?: OpenCodeMessageRecord[] }
              | null;
            return Promise.resolve(val);
          },
          async synthetic(args) {
            syntheticCalls.push({ sessionID: args.sessionID, text: args.text });
            return { id: args.id };
          },
        },
        command: { transform: async () => {} },
        tool: { hook: () => {} },
      };
      return { ctx, hooks };
    };

    const pushMail = (sid: string, idx: number) => {
      streamsBySid.get(sid)?.write(
        `${JSON.stringify({
          delivery_id: `dlv-${sid}-${idx}`,
          attempt_id: `att-${sid}-${idx}`,
          short_id: `m${idx}a`,
          text: `callyard @pi #m${idx}a type 1: mail ${idx}`,
          envelope_sha256: String(idx).repeat(64).slice(0, 64),
          restore_guidance: false,
          compaction_epoch: 0,
          membership_epoch: 1,
        })}\n`,
      );
    };

    try {
      const inst = makeCtx();
      disposers.push(await setupCallyardOpenCodePlugin(inst.ctx));

      // Case 1 (`Astra R25 M-2`): bare `{ id, parentID }` session metadata on Mail #1, then
      // restored idle metadata on Mail #2 and Mail #3 -> MUST be `[true, false, false]`!
      {
        const sid = "ses_r25_m2";
        const c1Msgs = [
          {
            id: "cmp-m2-1",
            type: "compaction",
            status: "completed",
            summary: "Compacted summary M2",
            time: { created: 200 },
          },
        ];
        contextBehavior.set(sid, () => ({ data: [] }));
        sessionGetBehavior.set(sid, () => ({ data: { id: sid, parentID: null } }));
        await inst.hooks.get("context")!({ sessionID: sid, messages: [] });
        await waitFor(() => streamsBySid.has(sid));

        contextBehavior.set(sid, () => ({ data: c1Msgs }));
        pushMail(sid, 1);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);
        // Broker must NOT have falsely registered C1 without idle proof yet.
        expect(compactionEpochBySid.get(sid) ?? 0).toBe(0);

        // Restore idle completion metadata before Mail #2 and Mail #3.
        sessionGetBehavior.set(sid, () => ({
          data: {
            id: sid,
            parentID: null,
            outcome: "succeeded",
            time: { created: 100, updated: 205, busy: 200, idle: 205 },
          },
        }));
        pushMail(sid, 2);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 2);
        pushMail(sid, 3);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 3);

        const flags = syntheticCalls.filter((c) => c.sessionID === sid).map((c) => isGuided(c.text));
        expect(flags).toEqual([true, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(1);
        expect(deliveredEpochBySid.get(sid)).toBe(1);
      }

      // Case 2 (`Astra R25 M-3` Repro 1): Mail #1 normally acks C1, then `{ data: undefined }` on
      // Mail #2 and Mail #3 -> `[true, false, false]`, AND a genuinely newer C2 under
      // `{ data: undefined }` STILL guides once (`[true, false]`)!
      {
        const sid = "ses_r25_m3_already_acked";
        const c1Msgs = [
          {
            id: "cmp-m3a-1",
            type: "compaction",
            status: "completed",
            summary: "C1 summary",
            time: { created: 200 },
          },
        ];
        contextBehavior.set(sid, () => ({ data: [] }));
        sessionGetBehavior.set(sid, () => ({
          data: {
            id: sid,
            parentID: null,
            outcome: "succeeded",
            time: { created: 100, updated: 205, busy: 200, idle: 205 },
          },
        }));
        await inst.hooks.get("context")!({ sessionID: sid, messages: [] });
        await waitFor(() => streamsBySid.has(sid));

        contextBehavior.set(sid, () => ({ data: c1Msgs }));
        pushMail(sid, 1);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);
        await waitFor(() => deliveredEpochBySid.get(sid) === 1);

        // Now return `{ data: undefined }` on Mail #2 and Mail #3 for identical C1.
        sessionGetBehavior.set(sid, () => ({ data: undefined }));
        pushMail(sid, 2);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 2);
        pushMail(sid, 3);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 3);

        // Now append genuinely newer C2 while `{ data: undefined }` continues -> guides ONCE!
        contextBehavior.set(sid, () => ({
          data: [
            ...c1Msgs,
            {
              id: "cmp-m3a-2",
              type: "compaction",
              status: "completed",
              summary: "C2 summary",
              time: { created: 300 },
            },
          ],
        }));
        pushMail(sid, 4);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 4);
        pushMail(sid, 5);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 5);

        const flags = syntheticCalls.filter((c) => c.sessionID === sid).map((c) => isGuided(c.text));
        expect(flags).toEqual([true, false, false, true, false]);
      }

      // Case 3 (`Astra R25 M-3` Repro 2): Transient `{ data: undefined }` on Mail #1 followed by
      // recovery on Mail #2 and Mail #3 -> `[true, false, false]` AND broker settles `(1, 1)`!
      {
        const sid = "ses_r25_m3_recovery";
        const c1Msgs = [
          {
            id: "cmp-m3b-1",
            type: "compaction",
            status: "completed",
            summary: "C1 recovery",
            time: { created: 200 },
          },
        ];
        contextBehavior.set(sid, () => ({ data: [] }));
        sessionGetBehavior.set(sid, () => ({ data: { id: sid, parentID: null } }));
        await inst.hooks.get("context")!({ sessionID: sid, messages: [] });
        await waitFor(() => streamsBySid.has(sid));

        contextBehavior.set(sid, () => ({ data: c1Msgs }));
        sessionGetBehavior.set(sid, () => ({ data: undefined }));
        pushMail(sid, 1);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);

        sessionGetBehavior.set(sid, () => ({
          data: {
            id: sid,
            parentID: null,
            outcome: "succeeded",
            time: { created: 100, updated: 205, busy: 200, idle: 205 },
          },
        }));
        pushMail(sid, 2);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 2);
        pushMail(sid, 3);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 3);

        const flags = syntheticCalls.filter((c) => c.sessionID === sid).map((c) => isGuided(c.text));
        expect(flags).toEqual([true, false, false]);
        expect(compactionEpochBySid.get(sid)).toBe(1);
        expect(deliveredEpochBySid.get(sid)).toBe(1);
      }

      // Case 4 (`Opus R25 L-2`): Synchronous throw from `ctx.session.context` -> Mail #1 still guides!
      {
        const sid = "ses_r25_sync_throw";
        contextBehavior.set(sid, () => ({ data: [] }));
        sessionGetBehavior.set(sid, () => ({ data: { id: sid, parentID: null } }));
        await inst.hooks.get("context")!({ sessionID: sid, messages: [] });
        await waitFor(() => streamsBySid.has(sid));

        contextBehavior.set(sid, () => {
          throw new Error("boom sync context");
        });
        pushMail(sid, 1);
        await waitFor(() => syntheticCalls.filter((c) => c.sessionID === sid).length >= 1);
        const calls = syntheticCalls.filter((c) => c.sessionID === sid);
        expect(isGuided(calls[0]!.text)).toBe(true);
      }
    } finally {
      for (const d of disposers) d();
      if (prevRt === undefined) delete process.env.CALLYARD_RUNTIME_DIR;
      else process.env.CALLYARD_RUNTIME_DIR = prevRt;
      for (const s of streamsBySid.values()) {
        try { s.end(); } catch { /* ignore */ }
      }
      await new Promise<void>((r) => srv.close(() => r()));
      fs.rmSync(sockDir, { recursive: true, force: true });
    }
  }, 15_000);
});
