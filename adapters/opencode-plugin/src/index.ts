import http from "node:http";
import crypto from "node:crypto";
import {
  Plugin,
  type OpenCodeBusEvent,
  type OpenCodeContextEvent,
  type OpenCodeMessageRecord,
  type OpenCodePluginContext,
  type OpenCodeSessionRecord,
} from "@opencode/plugin";
import {
  HOOK_BUDGET_MS,
  STANDING_GUIDANCE,
  buildTicketedCommand,
  classifyOpenCodeSessionWith,
  classifyOpenCodeToolBefore,
  detectHarnessVersion,
  deterministicSyntheticId,
  extractCommandInvocation,
  extractLatestCompactionCandidate,
  extractLatestCompletedCompaction,
  extractSyntheticIncomingEnvelope,
  parseSlashArgs,
  resolvePluginSocketPath,
  verifySocketHygiene,
  type OpenCodeSessionClassification,
  type PluginOutboundEvent,
} from "./core.ts";

interface HttpJsonReply {
  status: number;
  body: Record<string, unknown>;
}

interface SessionBridge {
  sid: string;
  cwd: string;
  isFork: boolean;
  nonce: string;
  attId: string;
  hookToken: string;
  observerId: string;
  observerToken: string;
  streamStarted: boolean;
  stopped: boolean;
  activeStreamReq: http.ClientRequest | null;
  deliveredSyntheticIds: Set<string>;
  observedShortIds: Set<string>;
  authorizedCalls: Set<string>;
  lastRecordedCompactionMarker: string;
  lastRecordedCompactionEpoch: number;
  lastGuidedCompactionMarker: string;
  pendingGuidanceMarker: string;
  lastMembershipEpoch: number;
  ackedGuidanceKeys: Set<string>;
  compactionSyncInFlight: Promise<{ recorded: boolean; epoch: number }> | null;
  outboundChain: Promise<void>;
}

/**
 * Local UDS HTTP/1.1 JSON request bounded by an absolute monotonic `performance.now()` deadline
 * (`O-H8`, `A-H5`, `Astra H6`).
 */
function udsJsonRequest(
  sockPath: string,
  method: "GET" | "POST",
  reqPath: string,
  headers: Record<string, string>,
  payload?: unknown,
  deadlineMs = performance.now() + 5000,
): Promise<HttpJsonReply | null> {
  const remaining = Math.floor(deadlineMs - performance.now());
  if (remaining <= 0) {
    return Promise.resolve(null);
  }
  const hygiene = verifySocketHygiene(sockPath);
  if (!hygiene.ok) {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    let settled = false;
    let req: http.ClientRequest | null = null;
    const finish = (val: HttpJsonReply | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };
    const timer = setTimeout(() => {
      try {
        req?.destroy();
      } catch {
        // ignore
      }
      finish(null);
    }, remaining);

    const rawBody =
      payload !== undefined ? Buffer.from(JSON.stringify(payload), "utf8") : null;
    const reqHeaders: Record<string, string | number> = {
      ...headers,
      Connection: "close",
    };
    if (rawBody !== null) {
      reqHeaders["Content-Type"] = "application/json";
      reqHeaders["Content-Length"] = rawBody.length;
    }
    req = http.request(
      {
        socketPath: sockPath,
        path: reqPath,
        method,
        headers: reqHeaders,
      },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          data += chunk;
        });
        res.on("end", () => {
          let parsed: Record<string, unknown> = {};
          try {
            const val = JSON.parse(data) as unknown;
            if (val && typeof val === "object") {
              parsed = val as Record<string, unknown>;
            }
          } catch {
            parsed = {};
          }
          finish({ status: res.statusCode ?? 0, body: parsed });
        });
        res.on("error", () => finish(null));
        res.on("aborted", () => finish(null));
      },
    );
    req.on("error", () => finish(null));
    if (rawBody !== null) {
      req.write(rawBody);
    }
    req.end();
  });
}

function withDeadline<T>(promise: Promise<T>, deadlineMs: number, fallback: T): Promise<T> {
  const remaining = Math.floor(deadlineMs - performance.now());
  if (remaining <= 0) {
    return Promise.resolve(fallback);
  }
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(fallback);
      }
    }, remaining);
    promise.then(
      (val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      },
      () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(fallback);
        }
      },
    );
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function collectHostEndpointMeta(): Record<string, unknown> {
  const hintKeys = [
    "CMUX_TUI_TERMINAL_ID",
    "CMUX_SURFACE_ID",
    "CMUX_TUI_SESSION_ID",
    "CMUX_WORKSPACE_ID",
    "CMUX_SOCKET_PATH",
    "CMUX_BUNDLE_ID",
    "REX_BLOCK",
    "REX_SERVER",
    "TMUX",
    "TMUX_PANE",
    "TERM_PROGRAM",
  ];
  const hints: Record<string, string> = {};
  for (const k of hintKeys) {
    const v = process.env[k]?.trim();
    if (v) hints[k] = v;
  }
  const meta: Record<string, unknown> = {};
  if (Object.keys(hints).length > 0) {
    meta.host_env_hints = hints;
  }
  const cmuxSurf = hints.CMUX_TUI_TERMINAL_ID || hints.CMUX_SURFACE_ID;
  if (cmuxSurf) {
    meta.host_kind = "cmux2";
    meta.host_instance = hints.CMUX_TUI_SESSION_ID || hints.CMUX_SOCKET_PATH || "cmux2-default";
    meta.host_surface = cmuxSurf;
  } else if (hints.REX_BLOCK) {
    meta.host_kind = "rex";
    meta.host_instance = "rex-default";
    meta.host_surface = hints.REX_BLOCK;
  } else if (hints.TMUX && hints.TMUX_PANE) {
    meta.host_kind = "tmux";
    meta.host_instance = hints.TMUX;
    meta.host_surface = hints.TMUX_PANE;
  }
  return meta;
}

function extractMessageText(
  msg: NonNullable<OpenCodeContextEvent["messages"]>[number],
): string {
  if (typeof msg.text === "string") return msg.text;
  if (typeof msg.content === "string") return msg.content;
  if (Array.isArray(msg.content)) {
    return msg.content.map((b) => (b && typeof b.text === "string" ? b.text : "")).join("");
  }
  if (Array.isArray(msg.parts)) {
    return msg.parts.map((b) => (b && typeof b.text === "string" ? b.text : "")).join("");
  }
  return "";
}

function normalizeMessagesList(raw: unknown): OpenCodeMessageRecord[] {
  if (Array.isArray(raw)) return raw as OpenCodeMessageRecord[];
  if (raw && typeof raw === "object") {
    const obj = raw as { data?: unknown };
    if (Array.isArray(obj.data)) return obj.data as OpenCodeMessageRecord[];
  }
  return [];
}

function sessionStatusIndicatesIdle(
  ev: OpenCodeContextEvent,
  msgs: OpenCodeMessageRecord[],
): boolean {
  const st = ev.session?.status;
  if (typeof st === "string" && st.toLowerCase() === "idle") {
    return true;
  }
  if (st && typeof st === "object" && typeof st.type === "string" && st.type.toLowerCase() === "idle") {
    return true;
  }
  const idleTs = ev.session?.time?.idle ?? 0;
  const busyTs = ev.session?.time?.busy ?? 0;
  if (typeof idleTs === "number" && idleTs > 0 && idleTs >= (typeof busyTs === "number" ? busyTs : 0)) {
    return true;
  }
  if (msgs.length > 0) {
    const last = msgs[msgs.length - 1];
    if (last && last.type === "idle") {
      return true;
    }
  }
  return false;
}

interface OpenCodeProcessGuidanceState {
  pendingAcksBySid: Map<
    string,
    Map<string, { epoch: number; membershipEpoch: number; compactionMarker?: string }>
  >;
  locallyDeliveredBySid: Map<string, Set<string>>;
  ackedGuidanceBySid: Map<string, Set<string>>;
  lastGuidedMarkerBySid: Map<string, string>;
  guidedMarkersBySid: Map<string, Set<string>>;
  lastMembershipEpochBySid: Map<string, number>;
}

const OPENCODE_PROCESS_STATE_KEY = Symbol.for("dev.callyard.opencode.processGuidanceState.v1");

function getOpenCodeProcessState(sockPath: string): OpenCodeProcessGuidanceState {
  const g = globalThis as Record<symbol, Map<string, OpenCodeProcessGuidanceState> | undefined>;
  let bySock = g[OPENCODE_PROCESS_STATE_KEY];
  if (!bySock) {
    bySock = new Map();
    g[OPENCODE_PROCESS_STATE_KEY] = bySock;
  }
  let st = bySock.get(sockPath);
  if (!st) {
    st = {
      pendingAcksBySid: new Map(),
      locallyDeliveredBySid: new Map(),
      ackedGuidanceBySid: new Map(),
      lastGuidedMarkerBySid: new Map(),
      guidedMarkersBySid: new Map(),
      lastMembershipEpochBySid: new Map(),
    };
    bySock.set(sockPath, st);
  }
  return st;
}

export async function setupCallyardOpenCodePlugin(
  ctx: OpenCodePluginContext,
): Promise<() => void> {
  const sockPath = resolvePluginSocketPath();
  const procState = getOpenCodeProcessState(sockPath);
  const callyardBin = process.env.CALLYARD_BIN?.trim() || "callyard";
  const detectedVersion = detectHarnessVersion("OPENCODE_VERSION");
  const sandboxMode = process.env.CALLYARD_SANDBOX_MODE?.trim() || "default";
  const defaultCwd = ctx.location?.directory || process.cwd();
  const bridges = new Map<string, SessionBridge>();
  const childSids = new Set<string>();

  async function classifySession(
    sid: string,
    deadlineMs: number,
  ): Promise<OpenCodeSessionClassification> {
    const fetcher = ctx.session?.get
      ? (arg: { sessionID: string }) => ctx.session!.get!(arg)
      : null;
    const cls = await withDeadline(
      classifyOpenCodeSessionWith(fetcher, sid),
      deadlineMs,
      { knownRoot: false, parentID: null, isFork: false, lookupFailed: true },
    );
    if (cls.parentID) {
      childSids.add(sid);
    }
    return cls;
  }

  function authHeaders(bridge: SessionBridge): Record<string, string> {
    return bridge.hookToken ? { "X-Callyard-Hook-Token": bridge.hookToken } : {};
  }

  async function stopBridge(
    sid: string,
    reason = "shutdown",
    deadlineMs = performance.now() + HOOK_BUDGET_MS,
  ): Promise<void> {
    const bridge = bridges.get(sid);
    if (!bridge) return;
    bridges.delete(sid);
    bridge.stopped = true;
    if (bridge.activeStreamReq) {
      try {
        bridge.activeStreamReq.destroy();
      } catch {
        // ignore
      }
      bridge.activeStreamReq = null;
    }
    if (bridge.observerId && bridge.observerToken) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/observer-end",
        { "X-Callyard-Hook-Token": bridge.observerToken },
        { observer_id: bridge.observerId },
        deadlineMs,
      );
    }
    if (bridge.attId && bridge.hookToken) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/session-end",
        authHeaders(bridge),
        { sid: bridge.sid, att: bridge.attId, reason },
        deadlineMs,
      );
    }
  }

  // NOTE (`Opus H4`, `Astra H7`): Intentionally NO idle-timeout eviction sweeper!
  // Idle joined sessions MUST stay connected so peer mail can wake them at any time.
  // Bridges retire strictly on observed `session.deleted`, `session.end`, or process shutdown.
  function shutdownAllBridges(): void {
    for (const sid of Array.from(bridges.keys())) {
      void stopBridge(sid, "shutdown", performance.now() + HOOK_BUDGET_MS);
    }
  }
  process.once("beforeExit", shutdownAllBridges);

  function getPendingAcksMap(
    sid: string,
  ): Map<string, { epoch: number; membershipEpoch: number; compactionMarker?: string }> {
    let m = procState.pendingAcksBySid.get(sid);
    if (!m) {
      m = new Map();
      procState.pendingAcksBySid.set(sid, m);
    }
    return m;
  }

  function getLocallyDeliveredSet(sid: string): Set<string> {
    let s = procState.locallyDeliveredBySid.get(sid);
    if (!s) {
      s = new Set();
      procState.locallyDeliveredBySid.set(sid, s);
    }
    return s;
  }

  function getAckedGuidanceSet(sid: string): Set<string> {
    let s = procState.ackedGuidanceBySid.get(sid);
    if (!s) {
      s = new Set();
      procState.ackedGuidanceBySid.set(sid, s);
    }
    return s;
  }

  function getGuidedMarkersSet(sid: string): Set<string> {
    let s = procState.guidedMarkersBySid.get(sid);
    if (!s) {
      s = new Set();
      procState.guidedMarkersBySid.set(sid, s);
    }
    return s;
  }

  function hasGuidedMarker(bridge: SessionBridge, marker: string): boolean {
    const clean = marker.trim();
    if (!clean) return false;
    return (
      bridge.lastGuidedCompactionMarker === clean ||
      procState.lastGuidedMarkerBySid.get(bridge.sid) === clean ||
      procState.guidedMarkersBySid.get(bridge.sid)?.has(clean) === true
    );
  }

  function recordGuidedMarker(bridge: SessionBridge, marker: string): void {
    const clean = marker.trim();
    if (!clean) return;
    bridge.lastGuidedCompactionMarker = clean;
    procState.lastGuidedMarkerBySid.set(bridge.sid, clean);
    const set = getGuidedMarkersSet(bridge.sid);
    set.add(clean);
    if (set.size > 32) {
      const oldest = set.values().next().value;
      if (oldest !== undefined) set.delete(oldest);
    }
  }

  function syncMembershipEpoch(bridge: SessionBridge, authMemEpoch: number): void {
    if (authMemEpoch <= 0) return;
    const prevMem = Math.max(
      bridge.lastMembershipEpoch,
      procState.lastMembershipEpochBySid.get(bridge.sid) ?? 0,
    );
    if (prevMem > 0 && authMemEpoch > prevMem) {
      // Session left and rejoined -> reset ALL prior-membership compaction & guidance state
      // uniformly across same-bridge, reconnect, and plugin-reload (`Opus M1`, `Opus R14-M1`)!
      bridge.lastRecordedCompactionMarker = "";
      bridge.lastRecordedCompactionEpoch = 0;
      bridge.lastGuidedCompactionMarker = "";
      bridge.pendingGuidanceMarker = "";
      bridge.ackedGuidanceKeys.clear();
      procState.pendingAcksBySid.delete(bridge.sid);
      procState.locallyDeliveredBySid.delete(bridge.sid);
      procState.ackedGuidanceBySid.delete(bridge.sid);
      procState.lastGuidedMarkerBySid.delete(bridge.sid);
      procState.guidedMarkersBySid.delete(bridge.sid);
    }
    bridge.lastMembershipEpoch = Math.max(bridge.lastMembershipEpoch, authMemEpoch);
    procState.lastMembershipEpochBySid.set(bridge.sid, bridge.lastMembershipEpoch);
  }

  async function submitGuidanceAckOrDefer(
    bridge: SessionBridge,
    epoch: number,
    membershipEpoch: number,
    deadlineMs: number,
    compactionMarker?: string,
  ): Promise<boolean> {
    if (epoch <= 0 || membershipEpoch <= 0 || !bridge.attId || !bridge.hookToken || bridge.stopped) {
      if (epoch > 0 && membershipEpoch > 0) {
        getPendingAcksMap(bridge.sid).set(`${membershipEpoch}:${epoch}`, {
          epoch,
          membershipEpoch,
          compactionMarker,
        });
      }
      return false;
    }
    const key = `${membershipEpoch}:${epoch}`;
    const r = await udsJsonRequest(
      sockPath,
      "POST",
      "/guidance-ack",
      authHeaders(bridge),
      {
        sid: bridge.sid,
        att: bridge.attId,
        epoch,
        membership_epoch: membershipEpoch,
        ...(compactionMarker ? { compaction_marker: compactionMarker } : {}),
      },
      deadlineMs,
    );
    if (r && r.status === 200) {
      const hasReturnedDel = typeof r.body.guidance_delivered_epoch === "number";
      const returnedDel = hasReturnedDel ? Number(r.body.guidance_delivered_epoch) : epoch;
      // Verify broker actually acknowledged up to `epoch` (`Astra R15-M2`)!
      if (returnedDel >= epoch) {
        getPendingAcksMap(bridge.sid).delete(key);
        bridge.ackedGuidanceKeys.add(key);
        getAckedGuidanceSet(bridge.sid).add(key);
        return true;
      }
    }
    // Retain failed or under-acknowledged ack durably for retry (`Astra R7-M2`, `Astra R15-M2`)!
    getPendingAcksMap(bridge.sid).set(key, { epoch, membershipEpoch, compactionMarker });
    return false;
  }

  async function flushPendingGuidanceAcks(
    bridge: SessionBridge,
    deadlineMs: number,
  ): Promise<void> {
    if (!bridge.attId || !bridge.hookToken || bridge.stopped) return;
    const pending = procState.pendingAcksBySid.get(bridge.sid);
    if (!pending || pending.size === 0) return;
    for (const [key, item] of Array.from(pending.entries())) {
      if (bridge.stopped || performance.now() >= deadlineMs) break;
      if (bridge.lastMembershipEpoch > 0 && item.membershipEpoch < bridge.lastMembershipEpoch) {
        pending.delete(key);
        continue;
      }
      const r = await udsJsonRequest(
        sockPath,
        "POST",
        "/guidance-ack",
        authHeaders(bridge),
        {
          sid: bridge.sid,
          att: bridge.attId,
          epoch: item.epoch,
          membership_epoch: item.membershipEpoch,
          ...(item.compactionMarker ? { compaction_marker: item.compactionMarker } : {}),
        },
        deadlineMs,
      );
      if (r && r.status === 200) {
        const hasReturnedDel = typeof r.body.guidance_delivered_epoch === "number";
        const returnedDel = hasReturnedDel ? Number(r.body.guidance_delivered_epoch) : item.epoch;
        if (returnedDel >= item.epoch) {
          pending.delete(key);
          bridge.ackedGuidanceKeys.add(key);
          getAckedGuidanceSet(bridge.sid).add(key);
        } else {
          break;
        }
      } else {
        break;
      }
    }
  }

  async function registerBridge(
    bridge: SessionBridge,
    deadlineMs = performance.now() + 2000,
  ): Promise<boolean> {
    if (bridge.stopped) return false;
    const resp = await udsJsonRequest(
      sockPath,
      "POST",
      "/hello",
      {},
      {
        harness: "opencode",
        sid: bridge.sid,
        att: bridge.nonce,
        cwd: bridge.cwd,
        harness_version: detectedVersion,
        start_source: bridge.isFork ? "fork" : "startup",
        endpoint_meta: collectHostEndpointMeta(),
        sandbox_mode: sandboxMode,
        permission_mode: "default",
      },
      deadlineMs,
    );
    if (bridge.stopped) {
      // Detach any late observer OR late 200 attachment using the ORIGINAL `deadlineMs` (`Opus L5`, `Astra R5-H2`)!
      if (
        resp &&
        resp.status === 403 &&
        typeof resp.body.observer_id === "string" &&
        resp.body.observer_id.trim().length > 0 &&
        typeof resp.body.observer_token === "string" &&
        resp.body.observer_token.trim().length > 0
      ) {
        await udsJsonRequest(
          sockPath,
          "POST",
          "/observer-end",
          { "X-Callyard-Hook-Token": resp.body.observer_token.trim() },
          { observer_id: resp.body.observer_id.trim() },
          deadlineMs,
        );
      } else if (
        resp &&
        resp.status === 200 &&
        resp.body.ok === true &&
        typeof resp.body.attachment_id === "string" &&
        typeof resp.body.hook_token === "string"
      ) {
        await udsJsonRequest(
          sockPath,
          "POST",
          "/session-end",
          { "X-Callyard-Hook-Token": resp.body.hook_token },
          { sid: bridge.sid, att: resp.body.attachment_id, reason: "stopped" },
          deadlineMs,
        );
      }
      return false;
    }
    if (
      resp &&
      resp.status === 200 &&
      resp.body.ok === true &&
      typeof resp.body.attachment_id === "string" &&
      typeof resp.body.hook_token === "string"
    ) {
      bridge.attId = resp.body.attachment_id;
      bridge.hookToken = resp.body.hook_token;
      bridge.observerId = "";
      bridge.observerToken = "";
      const helloMemEpoch = Number(resp.body.membership_epoch ?? 0);
      if (helloMemEpoch > 0) {
        syncMembershipEpoch(bridge, helloMemEpoch);
      }
      // Retry any deferred guidance acks from before disconnect or plugin reload (`Astra R7-M2`).
      await flushPendingGuidanceAcks(bridge, deadlineMs);
      return true;
    }
    if (
      resp &&
      resp.status === 403 &&
      typeof resp.body.observer_id === "string" &&
      resp.body.observer_id.trim().length > 0 &&
      typeof resp.body.observer_token === "string" &&
      resp.body.observer_token.trim().length > 0
    ) {
      bridge.observerId = resp.body.observer_id.trim();
      bridge.observerToken = resp.body.observer_token.trim();
    }
    return false;
  }

  async function syncCompactionFromMessages(
    bridge: SessionBridge,
    msgs: OpenCodeMessageRecord[],
    deadlineMs: number,
    sessionRecord?: OpenCodeSessionRecord | null,
  ): Promise<{
    detectedMarker: string | null;
    synced: boolean;
    recorded: boolean;
    epoch: number;
    alreadyDelivered: boolean;
  }> {
    if (!bridge.attId || !bridge.hookToken || bridge.stopped) {
      return {
        detectedMarker: null,
        synced: false,
        recorded: false,
        epoch: 0,
        alreadyDelivered: false,
      };
    }
    while (bridge.compactionSyncInFlight) {
      const prev = bridge.compactionSyncInFlight;
      await withDeadline(prev, deadlineMs, { recorded: false, epoch: 0 });
      if (bridge.stopped || performance.now() >= deadlineMs) {
        return {
          detectedMarker: null,
          synced: false,
          recorded: false,
          epoch: 0,
          alreadyDelivered: false,
        };
      }
      if (bridge.compactionSyncInFlight === prev) {
        return {
          detectedMarker: null,
          synced: false,
          recorded: false,
          epoch: 0,
          alreadyDelivered: false,
        };
      }
    }
    const detected = extractLatestCompletedCompaction(msgs, sessionRecord);
    if (!detected) {
      return {
        detectedMarker: null,
        synced: true,
        recorded: false,
        epoch: 0,
        alreadyDelivered: false,
      };
    }
    if (detected.marker === bridge.lastRecordedCompactionMarker) {
      return {
        detectedMarker: detected.marker,
        synced: true,
        recorded: false,
        epoch: bridge.lastRecordedCompactionEpoch ?? 0,
        alreadyDelivered: false,
      };
    }
    let alreadyDelivered = false;
    const task = (async (): Promise<{ recorded: boolean; epoch: number }> => {
      const r = await udsJsonRequest(
        sockPath,
        "POST",
        "/record-compaction",
        authHeaders(bridge),
        {
          sid: bridge.sid,
          att: bridge.attId,
          compaction_marker: detected.marker,
        },
        deadlineMs,
      );
      if (r && r.status === 200) {
        const ep = Number(r.body.compaction_epoch ?? 0);
        const recMem = Number(r.body.membership_epoch ?? 0);
        const hasDelEp = typeof r.body.guidance_delivered_epoch === "number";
        const delEp = hasDelEp ? Number(r.body.guidance_delivered_epoch) : -1;
        const wasRecorded = r.body.recorded === true;
        // Unjoined session (`membership_epoch == 0` & `compaction_epoch == 0`, `Astra R15-H3`):
        // NEVER cache `detected.marker` as recorded while unjoined so an external rejoin later
        // records and restores post-compaction guidance!
        if (recMem <= 0 && ep <= 0 && !wasRecorded) {
          return { recorded: false, epoch: 0 };
        }
        if (ep >= bridge.lastRecordedCompactionEpoch || !bridge.lastRecordedCompactionMarker) {
          bridge.lastRecordedCompactionMarker = detected.marker;
          bridge.lastRecordedCompactionEpoch = ep > 0 ? ep : 0;
        }
        if (recMem > 0) {
          syncMembershipEpoch(bridge, recMem);
        }
        const effMem = recMem || bridge.lastMembershipEpoch;

        // Reconcile duplicate markers against authoritative `guidance_delivered_epoch` BEFORE
        // arming fallback guidance so a failed `/guidance-check` after restart NEVER repeats
        // already-acknowledged guidance (`Astra R8-H4`), while NEVER clearing a newer compaction's
        // `pendingGuidanceMarker` (`Astra R15-H2`)!
        if (ep > 0 && hasDelEp && delEp >= ep) {
          alreadyDelivered = true;
          const ackKey = `${effMem}:${ep}`;
          bridge.ackedGuidanceKeys.add(ackKey);
          getAckedGuidanceSet(bridge.sid).add(ackKey);
          getLocallyDeliveredSet(bridge.sid).add(ackKey);
          recordGuidedMarker(bridge, detected.marker);
          if (bridge.pendingGuidanceMarker === detected.marker) {
            bridge.pendingGuidanceMarker = "";
          }
          return { recorded: false, epoch: ep };
        }
        if (hasGuidedMarker(bridge, detected.marker) && ep > 0) {
          alreadyDelivered = true;
          const ackKey = `${effMem}:${ep}`;
          getLocallyDeliveredSet(bridge.sid).add(ackKey);
          if (bridge.pendingGuidanceMarker === detected.marker) {
            bridge.pendingGuidanceMarker = "";
          }
          if (
            effMem > 0 &&
            !bridge.ackedGuidanceKeys.has(ackKey) &&
            !getAckedGuidanceSet(bridge.sid).has(ackKey)
          ) {
            await submitGuidanceAckOrDefer(bridge, ep, effMem, deadlineMs, detected.marker);
          }
          return { recorded: false, epoch: ep };
        }
        const pendingTs = (() => {
          if (!bridge.pendingGuidanceMarker) return 0;
          const idx = bridge.pendingGuidanceMarker.lastIndexOf(":");
          const n = idx >= 0 ? Number(bridge.pendingGuidanceMarker.slice(idx + 1)) : 0;
          return Number.isFinite(n) ? n : 0;
        })();
        if (wasRecorded || (hasDelEp && ep > delEp)) {
          // Replace an older pending marker when a newer compaction arrives (`Opus R17-M1`),
          // while never letting a stale older compaction overwrite a newer pending one (`Astra R16-H3`).
          if (
            !bridge.pendingGuidanceMarker ||
            bridge.pendingGuidanceMarker === detected.marker ||
            pendingTs <= detected.compactionTs
          ) {
            bridge.pendingGuidanceMarker = detected.marker;
          }
        } else if (bridge.pendingGuidanceMarker === detected.marker) {
          // Duplicate marker (`recorded: false`) without proof of undelivered guidance: clear ONLY
          // if it matches `detected.marker` so a stale C1 NEVER wipes a newer pending C2 (`Astra R16-H3`)!
          bridge.pendingGuidanceMarker = "";
        }
        return { recorded: wasRecorded, epoch: ep };
      }
      if (!hasGuidedMarker(bridge, detected.marker)) {
        const curPendingTs = (() => {
          if (!bridge.pendingGuidanceMarker) return 0;
          const idx = bridge.pendingGuidanceMarker.lastIndexOf(":");
          const n = idx >= 0 ? Number(bridge.pendingGuidanceMarker.slice(idx + 1)) : 0;
          return Number.isFinite(n) ? n : 0;
        })();
        if (
          !bridge.pendingGuidanceMarker ||
          bridge.pendingGuidanceMarker === detected.marker ||
          curPendingTs <= detected.compactionTs
        ) {
          bridge.pendingGuidanceMarker = detected.marker;
        }
      }
      return { recorded: false, epoch: -1 };
    })();
    bridge.compactionSyncInFlight = task;
    try {
      const res = await task;
      return {
        detectedMarker: detected.marker,
        synced: res.epoch >= 0,
        recorded: res.recorded,
        epoch: Math.max(0, res.epoch),
        alreadyDelivered,
      };
    } finally {
      if (bridge.compactionSyncInFlight === task) {
        bridge.compactionSyncInFlight = null;
      }
    }
  }

  async function postAck(
    bridge: SessionBridge,
    body: Record<string, unknown>,
  ): Promise<boolean> {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const r = await udsJsonRequest(
        sockPath,
        "POST",
        "/ack",
        authHeaders(bridge),
        body,
        performance.now() + 5000,
      );
      if (r && r.status >= 200 && r.status < 300) {
        return true;
      }
      await sleep(200);
    }
    return false;
  }

  async function handleOutboundEvent(
    bridge: SessionBridge,
    ev: PluginOutboundEvent,
  ): Promise<void> {
    if (bridge.stopped) return;

    // Critical pre-Mail-#1 compaction sync (`O-H5`, `A-H3`, `O-M9`, `Astra H4`, `Astra H5`, `Opus M1`):
    // 1. Scope local guidance acknowledgement strictly by `${membershipEpoch}:${compactionEpoch}`
    //    so leave+rejoin resets cleanly (`Opus M1`, `Astra M2`).
    // 2. Check live session context/messages + session status BEFORE submitting Mail #1.
    // 3. Fail-safe prepend `STANDING_GUIDANCE` on Mail #1 across BOTH failed `/record-compaction`
    //    AND succeeded `/record-compaction` + failed `/guidance-check` (`Astra H5`)!
    // Retry any previously failed `/guidance-ack` BEFORE inspecting `restore_guidance` so
    // broker state catches up cleanly after transient failures (`Astra R7-M2`).
    await flushPendingGuidanceAcks(bridge, performance.now() + 1000);
    if (bridge.stopped) return;

    let membershipEpoch = Number(ev.membership_epoch ?? bridge.lastMembershipEpoch ?? 0);
    if (membershipEpoch > 0) {
      syncMembershipEpoch(bridge, membershipEpoch);
    }
    const localDelivered = getLocallyDeliveredSet(bridge.sid);
    const isEpochDelivered = (mEp: number, cEp: number): boolean =>
      cEp > 0 && (bridge.ackedGuidanceKeys.has(`${mEp}:${cEp}`) || localDelivered.has(`${mEp}:${cEp}`));

    let compactionEpoch = Number(ev.compaction_epoch || 0);
    let guidanceIncluded =
      Boolean(ev.restore_guidance) && !isEpochDelivered(membershipEpoch, compactionEpoch);
    let guidanceText = ev.guidance_text || STANDING_GUIDANCE;
    let authoritativeBrokerMarker =
      typeof ev.compaction_marker === "string" ? ev.compaction_marker.trim() : "";
    let localUnsyncedMarker: string | null = null;
    let guidedMarkerToClear: string | null = null;
    let unresolvedCompactionCheck = false;

    const msgFetcher =
      ctx.session && typeof ctx.session.context === "function"
        ? (arg: { sessionID: string }) => ctx.session!.context!(arg)
        : ctx.session && typeof ctx.session.messages === "function"
          ? (arg: { sessionID: string }) => ctx.session!.messages!(arg)
          : null;
    if (msgFetcher) {
      try {
        const preSyncDeadline = performance.now() + 1500;
        const [rawMsgs, rawSess] = await Promise.all([
          withDeadline(msgFetcher({ sessionID: bridge.sid }), preSyncDeadline, null),
          ctx.session && typeof ctx.session.get === "function"
            ? withDeadline(ctx.session.get({ sessionID: bridge.sid }), preSyncDeadline, null)
            : Promise.resolve(null),
        ]);
        if (bridge.stopped) return;
        const msgs = normalizeMessagesList(rawMsgs);
        const sessObj =
          rawSess && typeof rawSess === "object"
            ? (((rawSess as { data?: unknown }).data ?? rawSess) as OpenCodeSessionRecord)
            : null;
        let syncRes: {
          detectedMarker: string | null;
          synced: boolean;
          recorded: boolean;
          epoch: number;
          alreadyDelivered: boolean;
        } = {
          detectedMarker: null,
          synced: true,
          recorded: false,
          epoch: 0,
          alreadyDelivered: false,
        };
        const rawMsgsUsable =
          rawMsgs !== null &&
          (Array.isArray(rawMsgs) ||
            (typeof rawMsgs === "object" && Array.isArray((rawMsgs as { data?: unknown }).data)));
        // Require actual idle/busy/outcome/status completion metadata (`Astra R25 M-2`,
        // `Opus R25 L-4`): bare `{ id, parentID }` records carry NO evidence of idle completion!
        const sessObjHasCompletionMeta =
          sessObj !== null &&
          typeof sessObj === "object" &&
          ((typeof sessObj.outcome === "string" && sessObj.outcome.trim().length > 0) ||
            (sessObj.time !== null &&
              typeof sessObj.time === "object" &&
              (typeof sessObj.time.idle === "number" || typeof sessObj.time.busy === "number")) ||
            (sessObj.status !== null &&
              typeof sessObj.status === "object" &&
              typeof sessObj.status.type === "string" &&
              sessObj.status.type.trim().length > 0));
        if (!rawMsgsUsable) {
          // Context fetch rejected, timed out, or returned an unusable wrapper (`Opus R21-M1`,
          // `Astra R21-H5`, `Opus R23-M1`, `Astra R24 M-4`): treat compaction state as unknown!
          syncRes.synced = false;
          unresolvedCompactionCheck = true;
          guidanceIncluded = true;
        } else if (msgs.length > 0) {
          const latestCandidate = extractLatestCompactionCandidate(msgs);
          syncRes = await syncCompactionFromMessages(bridge, msgs, preSyncDeadline, sessObj);
          // Concurrent `compactionSyncInFlight` timed out before examining `msgs` (`Astra R24 M-3`,
          // `Opus R24 L-2`) OR `session.get` failed/returned incomplete metadata while `msgs` has
          // an unguided completed compaction candidate (`Astra R22-H3`, `Opus R23-M1`, `Astra R24 M-4`,
          // `Astra R25 M-2`, `Astra R25 M-3`): arm fallback ONLY for unguided markers and remember
          // the candidate marker on delivery so recovery NEVER duplicates guidance!
          if (!syncRes.synced && !syncRes.detectedMarker) {
            const candidateAlreadyGuided =
              latestCandidate !== null &&
              latestCandidate.completedWithSummary &&
              hasGuidedMarker(bridge, latestCandidate.marker) &&
              (!bridge.pendingGuidanceMarker ||
                bridge.pendingGuidanceMarker === latestCandidate.marker);
            if (!candidateAlreadyGuided) {
              unresolvedCompactionCheck = true;
              guidanceIncluded = true;
              if (
                latestCandidate &&
                latestCandidate.completedWithSummary &&
                !hasGuidedMarker(bridge, latestCandidate.marker)
              ) {
                localUnsyncedMarker = latestCandidate.marker;
                guidedMarkerToClear = latestCandidate.marker;
              }
            }
          } else if (
            !sessObjHasCompletionMeta &&
            !syncRes.detectedMarker &&
            latestCandidate !== null &&
            latestCandidate.completedWithSummary &&
            !latestCandidate.hasInlineIdleAfterCompaction
          ) {
            if (!hasGuidedMarker(bridge, latestCandidate.marker)) {
              syncRes.synced = false;
              unresolvedCompactionCheck = true;
              guidanceIncluded = true;
              localUnsyncedMarker = latestCandidate.marker;
              guidedMarkerToClear = latestCandidate.marker;
            }
          }
          if (bridge.lastMembershipEpoch > membershipEpoch) {
            membershipEpoch = bridge.lastMembershipEpoch;
          }
          if (syncRes.epoch > 0 && compactionEpoch === 0) {
            compactionEpoch = syncRes.epoch;
          }
          // Recompute guidance eligibility AFTER sync using reconciled `(membershipEpoch, compactionEpoch)`
          // so a duplicate marker reconciled against `lastGuidedMarkerBySid` NEVER repeats guidance
          // or double-acks on Mail #2 (`Astra R9-H3`)!
          if (isEpochDelivered(membershipEpoch, compactionEpoch)) {
            guidanceIncluded = false;
          }
        }
        if (bridge.stopped) return;

        // Fail-safe local guidance if `/record-compaction` transiently failed for an unguided compaction (`Astra H4`)!
        // Never let a stale duplicate C1 response suppress a newer C2 in `pendingGuidanceMarker`
        // or `authoritativeBrokerMarker` (`Astra R15-H2`)!
        if (
          syncRes.alreadyDelivered &&
          (compactionEpoch === 0 || syncRes.epoch >= compactionEpoch) &&
          (!bridge.pendingGuidanceMarker || bridge.pendingGuidanceMarker === syncRes.detectedMarker) &&
          (!authoritativeBrokerMarker || authoritativeBrokerMarker === syncRes.detectedMarker)
        ) {
          guidanceIncluded = false;
          if (bridge.pendingGuidanceMarker === syncRes.detectedMarker) {
            bridge.pendingGuidanceMarker = "";
          }
        } else if (
          syncRes.detectedMarker &&
          !syncRes.synced &&
          hasGuidedMarker(bridge, syncRes.detectedMarker)
        ) {
          // Continuing `/record-compaction` outage (503 / 500 / repeated lost reply) for a
          // compaction marker we ALREADY delivered local guidance for (`Astra R11-H3`,
          // `Astra R12-H3`, `Astra R13-H4`): recompute eligibility from the COMPLETE authoritative
          // broker guidance tuple (including stale markerless dispatches with `restore_guidance: false`!)
          // and remember the exact broker marker delivered by `synthetic()`!
          let effRestore = Boolean(ev.restore_guidance);
          let brokerMarker = authoritativeBrokerMarker;
          if (!brokerMarker || !effRestore || compactionEpoch === 0) {
            const check = await udsJsonRequest(
              sockPath,
              "GET",
              `/guidance-check?sid=${encodeURIComponent(bridge.sid)}&att=${encodeURIComponent(bridge.attId)}`,
              authHeaders(bridge),
              undefined,
              preSyncDeadline,
            );
            if (bridge.stopped) return;
            if (check && check.status === 200) {
              const chkMemEpoch = Number(check.body.membership_epoch ?? 0);
              if (chkMemEpoch > 0) {
                syncMembershipEpoch(bridge, chkMemEpoch);
                membershipEpoch = chkMemEpoch;
              }
              const chkEpoch = Number(check.body.compaction_epoch ?? compactionEpoch);
              const chkMarker =
                typeof check.body.compaction_marker === "string"
                  ? check.body.compaction_marker.trim()
                  : "";
              if (chkEpoch >= compactionEpoch) {
                compactionEpoch = chkEpoch;
                brokerMarker = chkMarker;
                effRestore = check.body.restore_guidance === true;
              }
              if (
                typeof check.body.guidance_text === "string" &&
                check.body.guidance_text.trim().length > 0
              ) {
                guidanceText = check.body.guidance_text;
              }
            }
          }
          authoritativeBrokerMarker = brokerMarker;
          const effMem = membershipEpoch || bridge.lastMembershipEpoch;
          if (compactionEpoch <= 0) {
            if (
              bridge.pendingGuidanceMarker &&
              bridge.pendingGuidanceMarker !== syncRes.detectedMarker &&
              bridge.pendingGuidanceMarker !== brokerMarker &&
              !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
            ) {
              guidanceIncluded = true;
              guidedMarkerToClear = bridge.pendingGuidanceMarker;
            } else {
              guidanceIncluded = false;
              bridge.pendingGuidanceMarker = "";
            }
          } else if (brokerMarker !== "" && hasGuidedMarker(bridge, brokerMarker)) {
            if (
              bridge.pendingGuidanceMarker &&
              bridge.pendingGuidanceMarker !== syncRes.detectedMarker &&
              bridge.pendingGuidanceMarker !== brokerMarker &&
              !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
            ) {
              guidanceIncluded = true;
              guidedMarkerToClear = bridge.pendingGuidanceMarker;
            } else {
              guidanceIncluded = false;
              bridge.pendingGuidanceMarker = "";
            }
            const ackKey = `${effMem}:${compactionEpoch}`;
            getLocallyDeliveredSet(bridge.sid).add(ackKey);
            if (
              effMem > 0 &&
              !bridge.ackedGuidanceKeys.has(ackKey) &&
              !getAckedGuidanceSet(bridge.sid).has(ackKey)
            ) {
              await submitGuidanceAckOrDefer(
                bridge,
                compactionEpoch,
                effMem,
                preSyncDeadline,
                brokerMarker,
              );
            }
          } else if (effRestore && !isEpochDelivered(effMem, compactionEpoch)) {
            guidanceIncluded = true;
            if (brokerMarker) {
              guidedMarkerToClear = brokerMarker;
            }
          } else if (
            bridge.pendingGuidanceMarker &&
            bridge.pendingGuidanceMarker !== syncRes.detectedMarker &&
            bridge.pendingGuidanceMarker !== brokerMarker &&
            !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
          ) {
            guidanceIncluded = true;
            guidedMarkerToClear = bridge.pendingGuidanceMarker;
          } else {
            guidanceIncluded = false;
            bridge.pendingGuidanceMarker = "";
          }
        } else if (
          syncRes.detectedMarker &&
          !syncRes.synced &&
          !hasGuidedMarker(bridge, syncRes.detectedMarker)
        ) {
          guidanceIncluded = true;
          localUnsyncedMarker = syncRes.detectedMarker;
          guidedMarkerToClear = syncRes.detectedMarker;
        } else if (
          syncRes.recorded ||
          bridge.pendingGuidanceMarker ||
          !guidanceIncluded ||
          (guidanceIncluded && compactionEpoch > 0 && !authoritativeBrokerMarker)
        ) {
          const check = await udsJsonRequest(
            sockPath,
            "GET",
            `/guidance-check?sid=${encodeURIComponent(bridge.sid)}&att=${encodeURIComponent(bridge.attId)}`,
            authHeaders(bridge),
            undefined,
            preSyncDeadline,
          );
          if (bridge.stopped) return;
          if (check && check.status === 200) {
            const chkMemEpoch = Number(check.body.membership_epoch ?? 0);
            if (chkMemEpoch > 0) {
              syncMembershipEpoch(bridge, chkMemEpoch);
            }
            const effMem = chkMemEpoch || bridge.lastMembershipEpoch || membershipEpoch;
            membershipEpoch = effMem;
            const chkEpoch = Number(check.body.compaction_epoch ?? compactionEpoch);
            const chkMarker =
              typeof check.body.compaction_marker === "string"
                ? check.body.compaction_marker.trim()
                : "";
            if (chkEpoch >= compactionEpoch && chkMarker) {
              authoritativeBrokerMarker = chkMarker;
            }
            if (
              check.body.restore_guidance === true &&
              !isEpochDelivered(effMem, chkEpoch)
            ) {
              guidanceIncluded = true;
              compactionEpoch = chkEpoch;
              // If a newer compaction C2 was concurrently recorded while `/guidance-check` was
              // returning C1 (`Opus R21-M2`, `Astra R21`), adopt C2's epoch and marker too!
              if (
                bridge.lastRecordedCompactionEpoch > compactionEpoch &&
                bridge.lastRecordedCompactionMarker
              ) {
                compactionEpoch = bridge.lastRecordedCompactionEpoch;
                authoritativeBrokerMarker = bridge.lastRecordedCompactionMarker;
              }
              // If a newer unguided pending marker (e.g. C2 after `/record-compaction` 500) is
              // also pending while `/guidance-check` reports C1, remember C2 as guided on this
              // delivery without prematurely acking C2 (`Astra R18-M1`)!
              guidedMarkerToClear =
                (bridge.pendingGuidanceMarker &&
                bridge.pendingGuidanceMarker !== chkMarker &&
                !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
                  ? bridge.pendingGuidanceMarker
                  : null) ||
                chkMarker ||
                syncRes.detectedMarker ||
                bridge.pendingGuidanceMarker ||
                null;
              if (
                typeof check.body.guidance_text === "string" &&
                check.body.guidance_text.trim().length > 0
              ) {
                guidanceText = check.body.guidance_text;
              }
            } else if (
              check.body.restore_guidance === true &&
              bridge.pendingGuidanceMarker &&
              bridge.pendingGuidanceMarker !== chkMarker &&
              !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
            ) {
              // Older epoch `chkEpoch` was already locally delivered, but a distinct newer
              // compaction `bridge.pendingGuidanceMarker` (e.g. C2 after `/record-compaction` 500)
              // is still unguided (`Astra R19-H4`) — guide it independently, and adopt C2's epoch
              // if C2 was concurrently recorded (`Astra R22-M4`)!
              guidanceIncluded = true;
              guidedMarkerToClear = bridge.pendingGuidanceMarker;
              if (
                bridge.pendingGuidanceMarker === bridge.lastRecordedCompactionMarker &&
                bridge.lastRecordedCompactionEpoch > compactionEpoch
              ) {
                compactionEpoch = bridge.lastRecordedCompactionEpoch;
                authoritativeBrokerMarker = bridge.pendingGuidanceMarker;
              }
              if (
                typeof check.body.guidance_text === "string" &&
                check.body.guidance_text.trim().length > 0
              ) {
                guidanceText = check.body.guidance_text;
              }
            } else if (check.body.restore_guidance === false && chkEpoch >= compactionEpoch) {
              if (!bridge.pendingGuidanceMarker || bridge.pendingGuidanceMarker === chkMarker) {
                guidanceIncluded = false;
                bridge.pendingGuidanceMarker = "";
              } else if (!hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)) {
                // Broker only confirmed an older compaction `chkMarker`; a newer unrecorded
                // `pendingGuidanceMarker` (e.g. C2 after `/record-compaction` 500) is NOT covered
                // (`Astra R16-H3`), and if C2 was concurrently recorded during `/guidance-check`
                // (`Astra R20-M2`), adopt its authoritative epoch + marker before submitting!
                guidanceIncluded = true;
                guidedMarkerToClear = bridge.pendingGuidanceMarker;
                if (
                  bridge.pendingGuidanceMarker === bridge.lastRecordedCompactionMarker &&
                  bridge.lastRecordedCompactionEpoch > compactionEpoch
                ) {
                  compactionEpoch = bridge.lastRecordedCompactionEpoch;
                  authoritativeBrokerMarker = bridge.pendingGuidanceMarker;
                }
              }
            }
          } else if (
            syncRes.recorded ||
            (bridge.pendingGuidanceMarker && !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker))
          ) {
            // Succeeded `/record-compaction` + failed `/guidance-check` (`Astra H5`):
            // NEVER let Mail #1 go out without standing guidance (while duplicate already-acked
            // compactions leave `pendingGuidanceMarker` empty per `Astra R8-H4`), and NEVER let
            // a stale C1 syncRes overwrite a newer C2 epoch/marker (`Opus R16 #2`, `Astra R16-M1`)!
            guidanceIncluded = true;
            const hasDistinctUnguidedPending =
              Boolean(bridge.pendingGuidanceMarker) &&
              bridge.pendingGuidanceMarker !== syncRes.detectedMarker &&
              !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker);
            if (hasDistinctUnguidedPending) {
              // Preserve newer unguided pending marker (e.g. C2 after `/record-compaction` 500)
              // even when `syncRes.epoch === compactionEpoch` (`Opus R17-M3`), and adopt its
              // recorded epoch if it was concurrently recorded (`Astra R18-M2`)!
              guidedMarkerToClear = bridge.pendingGuidanceMarker;
              if (
                compactionEpoch < bridge.lastRecordedCompactionEpoch &&
                bridge.pendingGuidanceMarker === bridge.lastRecordedCompactionMarker &&
                bridge.lastRecordedCompactionEpoch > 0
              ) {
                compactionEpoch = bridge.lastRecordedCompactionEpoch;
                authoritativeBrokerMarker = bridge.pendingGuidanceMarker;
              }
            } else if (syncRes.epoch >= compactionEpoch && syncRes.epoch > 0) {
              compactionEpoch = syncRes.epoch;
              const nextMarker = syncRes.detectedMarker || bridge.pendingGuidanceMarker || "";
              guidedMarkerToClear = nextMarker || null;
              authoritativeBrokerMarker = nextMarker;
            } else {
              const nextMarker =
                authoritativeBrokerMarker || bridge.pendingGuidanceMarker || syncRes.detectedMarker || "";
              guidedMarkerToClear = nextMarker || null;
              if (nextMarker && !authoritativeBrokerMarker) {
                authoritativeBrokerMarker = nextMarker;
              }
            }
          }
        }
      } catch {
        // Synchronous throw from context/session API (`Astra R24 M-4`, `Opus R24 L-3`):
        // treat compaction state as unresolved so Mail #1 never goes out unguided!
        unresolvedCompactionCheck = true;
        guidanceIncluded = true;
        if (
          bridge.pendingGuidanceMarker &&
          !hasGuidedMarker(bridge, bridge.pendingGuidanceMarker)
        ) {
          guidedMarkerToClear = bridge.pendingGuidanceMarker;
        }
      }
    }

    // Revalidate bridge liveness immediately BEFORE native submission (`Astra H7`)!
    if (bridge.stopped) return;

    if (unresolvedCompactionCheck) {
      guidanceIncluded = true;
    }

    const syntheticId = deterministicSyntheticId(ev.delivery_id);
    const fullText = guidanceIncluded ? `${guidanceText}\n\n${ev.text}` : ev.text;

    // Separate try/catch for submit vs /ack (H2): never emit ok:false after synthetic() succeeds!
    let submitOk = false;
    let submitErr = "";
    let returnedId = syntheticId;
    try {
      if (!ctx.session?.synthetic) {
        throw new Error("ctx.session.synthetic unavailable");
      }
      const res = await ctx.session.synthetic({
        sessionID: bridge.sid,
        id: syntheticId,
        text: fullText,
        description: `callyard mail #${ev.short_id}`,
        delivery: "queue",
        resume: true,
      });
      returnedId = res?.id || res?.data?.id || syntheticId;
      bridge.deliveredSyntheticIds.add(returnedId);
      bridge.deliveredSyntheticIds.add(syntheticId);
      submitOk = true;
    } catch (err) {
      submitErr = String(err);
    }

    if (submitOk) {
      if (guidanceIncluded) {
        if (localUnsyncedMarker) {
          recordGuidedMarker(bridge, localUnsyncedMarker);
        }
        if (guidedMarkerToClear) {
          recordGuidedMarker(bridge, guidedMarkerToClear);
        }
        if (authoritativeBrokerMarker) {
          recordGuidedMarker(bridge, authoritativeBrokerMarker);
        }
        if (guidedMarkerToClear && bridge.pendingGuidanceMarker === guidedMarkerToClear) {
          bridge.pendingGuidanceMarker = "";
        }
        if (compactionEpoch > 0) {
          const effMem = membershipEpoch || bridge.lastMembershipEpoch;
          getLocallyDeliveredSet(bridge.sid).add(`${effMem}:${compactionEpoch}`);
        }
      }
      const ackOk = await postAck(bridge, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: bridge.sid,
        att: bridge.attId,
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: returnedId,
        guidance_included: guidanceIncluded,
        compaction_epoch: compactionEpoch,
      });
      if (ackOk && guidanceIncluded && compactionEpoch > 0 && localUnsyncedMarker) {
        const effMem = membershipEpoch || bridge.lastMembershipEpoch;
        if (effMem > 0) {
          const ackKey = `${effMem}:${compactionEpoch}`;
          bridge.ackedGuidanceKeys.add(ackKey);
          getAckedGuidanceSet(bridge.sid).add(ackKey);
        }
      }
      if (guidanceIncluded && compactionEpoch > 0 && !localUnsyncedMarker) {
        const ackMem = membershipEpoch || bridge.lastMembershipEpoch;
        if (ackMem > 0) {
          await submitGuidanceAckOrDefer(
            bridge,
            compactionEpoch,
            ackMem,
            performance.now() + 2000,
            authoritativeBrokerMarker || undefined,
          );
        }
      }
    } else {
      await postAck(bridge, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: bridge.sid,
        att: bridge.attId,
        ok: false,
        submit_rejected_before_enqueue: false,
        error: submitErr,
      });
    }
  }

  function consumeEventStream(bridge: SessionBridge): Promise<number> {
    const hygiene = verifySocketHygiene(sockPath);
    if (!hygiene.ok || !bridge.attId || !bridge.hookToken || bridge.stopped) {
      return Promise.resolve(0);
    }
    return new Promise((resolve) => {
      const qs = `sid=${encodeURIComponent(bridge.sid)}&att=${encodeURIComponent(bridge.attId)}`;
      const req = http.request(
        {
          socketPath: sockPath,
          path: `/events?${qs}`,
          method: "GET",
          headers: {
            ...authHeaders(bridge),
            Connection: "close",
          },
        },
        (res) => {
          const status = res.statusCode ?? 0;
          if (status !== 200) {
            res.resume();
            res.on("end", () => resolve(status));
            return;
          }
          let buf = "";
          res.setEncoding("utf8");
          res.on("data", (chunk: string) => {
            if (bridge.stopped) {
              req.destroy();
              return;
            }
            buf += chunk;
            let nl: number;
            while ((nl = buf.indexOf("\n")) !== -1) {
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (!line) continue;
              try {
                const ev = JSON.parse(line) as PluginOutboundEvent;
                if (ev && ev.delivery_id && ev.attempt_id) {
                  bridge.outboundChain = bridge.outboundChain
                    .then(() => handleOutboundEvent(bridge, ev))
                    .catch(() => {});
                }
              } catch {
                // ignore keepalives
              }
            }
          });
          res.on("end", () => resolve(status));
          res.on("error", () => resolve(0));
        },
      );
      bridge.activeStreamReq = req;
      req.on("error", () => resolve(0));
      req.end();
    });
  }

  function startBridgeStream(bridge: SessionBridge): void {
    if (bridge.streamStarted || bridge.stopped) return;
    bridge.streamStarted = true;
    const target = bridge;
    void (async () => {
      let backoffMs = 500;
      while (!target.stopped) {
        if (!target.attId || !target.hookToken) {
          const ok = await registerBridge(target, performance.now() + 2000);
          if (target.stopped) break;
          if (!ok) {
            await sleep(backoffMs);
            backoffMs = Math.min(backoffMs * 2, 5000);
            continue;
          }
          backoffMs = 500;
        }
        const status = await consumeEventStream(target);
        if (target.stopped) break;
        // Re-register cleanly on ANY stream termination (including clean HTTP 200 daemon shutdown EOF)
        // so service-only daemon restarts reconnect immediately via `/hello` without spinning (`Opus M4`).
        target.attId = "";
        target.hookToken = "";
        await sleep(backoffMs);
        backoffMs = Math.min(backoffMs * 2, 5000);
      }
    })();
  }

  async function ensureBridge(
    sid: string,
    cls: OpenCodeSessionClassification,
    deadlineMs: number,
    cwd?: string,
    opts?: { deferStreamStart?: boolean },
  ): Promise<SessionBridge | null> {
    if (!cls.knownRoot || cls.lookupFailed || cls.parentID !== null || childSids.has(sid)) {
      return null;
    }
    let bridge = bridges.get(sid);
    if (!bridge) {
      bridge = {
        sid,
        cwd: cwd || defaultCwd,
        isFork: cls.isFork,
        nonce: `oc-${crypto.randomBytes(6).toString("hex")}`,
        attId: "",
        hookToken: "",
        observerId: "",
        observerToken: "",
        streamStarted: false,
        stopped: false,
        activeStreamReq: null,
        deliveredSyntheticIds: new Set(),
        observedShortIds: new Set(),
        authorizedCalls: new Set(),
        lastRecordedCompactionMarker: "",
        lastRecordedCompactionEpoch: 0,
        lastGuidedCompactionMarker: "",
        pendingGuidanceMarker: "",
        lastMembershipEpoch: 0,
        ackedGuidanceKeys: new Set(),
        compactionSyncInFlight: null,
        outboundChain: Promise.resolve(),
      };
      bridges.set(sid, bridge);
    }
    if (!bridge.attId || !bridge.hookToken) {
      await registerBridge(bridge, deadlineMs);
    }
    if (!opts?.deferStreamStart) {
      startBridgeStream(bridge);
    }
    return bridge;
  }

  async function emitCommandOutput(sessionID: string, text: string): Promise<void> {
    // OpenCode 2.6 `POST /api/session/{id}/command` returns `204 No Content` and discards
    // `execute()`'s return value. Emit a non-waking (`resume: false`) synthetic notice without
    // a `msg_01cy` peer-mail ID so users see BOTH success and error outcomes (`Astra M5`) without
    // triggering an immediate LLM turn (note: unlike `pi`/`omp`, OpenCode 2.6 lacks a context-strip
    // hook, so queued notices remain visible to a later turn — `Opus M2`).
    if (ctx.session && typeof ctx.session.synthetic === "function") {
      try {
        await withDeadline(
          ctx.session.synthetic({
            sessionID,
            text,
            description: "callyard /callyard command output",
            delivery: "queue",
            resume: false,
          }),
          performance.now() + 2000,
          null,
        );
      } catch {
        // Best-effort UI display; still return `text`.
      }
    }
  }

  // Minimal static `/callyard` slash command (zero system prompt / MCP tool delta, ADR-0009).
  // Strictly bound to invoking session ID (supports OpenCode 2.6 single-object `execute(payload)`
  // and 2-arg `(rawArgs, execCtx)`) — ZERO mutable global `activeRootSid` (`O-H6`, `A-M3`)!
  if (ctx.command && typeof ctx.command.transform === "function") {
    await ctx.command.transform((editor) => {
      editor.add({
        name: "callyard",
        description: "Callyard local peer messaging (/callyard list|inbox|show|joinas|leave)",
        async execute(argOrPayload?: unknown, execCtx?: unknown) {
          const cmdDeadlineMs = performance.now() + 5000;
          const { sid, rawArgs } = extractCommandInvocation(argOrPayload, execCtx);
          if (!sid) {
            return "callyard: cannot determine invoking session ID (fail-closed per ADR-0008)";
          }
          const cls = await classifySession(sid, cmdDeadlineMs);
          if (!cls.knownRoot || cls.lookupFailed || cls.parentID !== null) {
            return "callyard: denied — only verified top-level root sessions may invoke /callyard";
          }
          const parsed = parseSlashArgs(rawArgs);
          if (!parsed.ok) {
            await emitCommandOutput(sid, parsed.error);
            return parsed.error;
          }
          const bridge = await ensureBridge(sid, cls, cmdDeadlineMs);
          if (!bridge || !bridge.attId || !bridge.hookToken) {
            const msg = "callyard: broker daemon is not connected for this session";
            await emitCommandOutput(sid, msg);
            return msg;
          }
          const opId = parsed.mutating ? `op-${crypto.randomUUID()}` : undefined;
          const r = await udsJsonRequest(
            sockPath,
            "POST",
            "/cmd",
            authHeaders(bridge),
            {
              sid: bridge.sid,
              att: bridge.attId,
              origin_kind: "opencode_command",
              args: parsed.args,
              ...(opId ? { op_id: opId } : {}),
            },
            cmdDeadlineMs,
          );
          const out = !r
            ? opId
              ? `callyard: broker response lost/unreachable (op_id=${opId}; check outcome with '/callyard op ${opId}' or 'callyard op ${opId}')`
              : "callyard: broker daemon unreachable"
            : typeof r.body.output === "string"
              ? r.body.output
              : "callyard: empty response";
          await emitCommandOutput(bridge.sid, out);
          return out;
        },
      });
    });
  }

  // Real-time bus subscription for compaction, turn completion (`succeeded`/`failed`/`aborted`,
  // `Opus LOW`), and `session.deleted` on active bridges (`O-H5`, `O-H7`, `A-H3`, `A-M9`).
  let pluginDisposed = false;
  if (ctx.event && typeof ctx.event.subscribe === "function") {
    void (async () => {
      try {
        const sub = await ctx.event!.subscribe!({
          types: [
            "session.compaction.ended",
            "session.execution.succeeded",
            "session.execution.failed",
            "session.execution.aborted",
            "session.deleted",
          ],
        });
        if (!sub || typeof (sub as AsyncIterable<OpenCodeBusEvent>)[Symbol.asyncIterator] !== "function") {
          return;
        }
        for await (const ev of sub as AsyncIterable<OpenCodeBusEvent>) {
          if (pluginDisposed) break;
          const sid = typeof ev?.data?.sessionID === "string" ? ev.data.sessionID.trim() : "";
          if (!sid) continue;
          const bridge = bridges.get(sid);
          if (!bridge || bridge.stopped) continue;
          const isTurnDone =
            ev.type === "session.execution.succeeded" ||
            ev.type === "session.execution.failed" ||
            ev.type === "session.execution.aborted";
          if (ev.type === "session.deleted") {
            await stopBridge(sid, "deleted", performance.now() + HOOK_BUDGET_MS);
          } else if ((ev.type === "session.compaction.ended" || isTurnDone) && bridge.attId && bridge.hookToken) {
            // Sync using the exact same canonical `${msgId}:${compactionTs}` marker via
            // `ctx.session.context` + `ctx.session.get` so bus + context + pre-Mail-#1 sync
            // never double-count the same compaction (`O-H5`, `O-M9`, `A-H3`).
            const syncDeadline = performance.now() + 1000;
            const fetcher =
              ctx.session && typeof ctx.session.context === "function"
                ? (arg: { sessionID: string }) => ctx.session!.context!(arg)
                : ctx.session && typeof ctx.session.messages === "function"
                  ? (arg: { sessionID: string }) => ctx.session!.messages!(arg)
                  : null;
            if (fetcher) {
              const [rawMsgs, rawSess] = await Promise.all([
                withDeadline(fetcher({ sessionID: sid }), syncDeadline, null),
                ctx.session && typeof ctx.session.get === "function"
                  ? withDeadline(ctx.session.get({ sessionID: sid }), syncDeadline, null)
                  : Promise.resolve(null),
              ]);
              const msgs = normalizeMessagesList(rawMsgs);
              const sessObj =
                rawSess && typeof rawSess === "object"
                  ? (((rawSess as { data?: unknown }).data ?? rawSess) as OpenCodeSessionRecord)
                  : null;
              if (msgs.length > 0 && !bridge.stopped) {
                await syncCompactionFromMessages(bridge, msgs, syncDeadline, sessObj);
              }
            }
            // Transition broker state from `"working"` back to `"idle"` at turn completion (`Opus M4`, `Opus LOW`).
            if (isTurnDone && !bridge.stopped) {
              await udsJsonRequest(
                sockPath,
                "POST",
                "/report-state",
                authHeaders(bridge),
                {
                  sid: bridge.sid,
                  att: bridge.attId,
                  state: "idle",
                },
                performance.now() + HOOK_BUDGET_MS,
              );
            }
          }
        }
      } catch {
        // Non-fatal: pre-Mail-#1 `ctx.session.context` sync also catches compactions cleanly.
      }
    })();
  }

  // NOTE (`O-H7`, `A-M9`): Intentionally NO startup `ctx.session.list()` auto-attach loop!
  // Bridges attach ONLY when this OpenCode process actively observes a root session via
  // `session.context`, `tool.execute.before`, or `/callyard` command, preventing closed or
  // foreign-process sessions from being hijacked or woken unexpectedly.

  // Session context hook: correlate synthetic incoming mail, record completed compaction with
  // durable `compaction_marker`, and report `idle` strictly on real idle state (`O-H8`, `O-M9`).
  if (ctx.session && typeof ctx.session.hook === "function") {
    ctx.session.hook("context", async (ev) => {
      const deadlineMs = performance.now() + HOOK_BUDGET_MS;
      const sid = ev?.sessionID || ev?.session?.id || "";
      if (!sid) return;
      const cls = await classifySession(sid, deadlineMs);
      const bridge = await ensureBridge(
        sid,
        cls,
        deadlineMs,
        ev?.session?.directory || defaultCwd,
        { deferStreamStart: true },
      );
      if (!bridge) return;
      if (!bridge.attId || !bridge.hookToken) {
        startBridgeStream(bridge);
        return;
      }

      const msgs = Array.isArray(ev?.messages) ? ev.messages : [];
      for (const msg of msgs) {
        if (!msg || typeof msg !== "object") continue;
        if (performance.now() >= deadlineMs) break;
        const txt = extractMessageText(msg);
        const knownSynthetic =
          typeof msg.id === "string" && bridge.deliveredSyntheticIds.has(msg.id);
        const matched = extractSyntheticIncomingEnvelope(msg.type, txt, knownSynthetic);
        if (matched && !bridge.observedShortIds.has(matched.shortId)) {
          // Only mark observed AFTER broker confirms `200 { matched: true }` (`Astra M1`, `Opus LOW`)!
          const obsResp = await udsJsonRequest(
            sockPath,
            "POST",
            "/observe-prompt",
            authHeaders(bridge),
            {
              sid: bridge.sid,
              att: bridge.attId,
              short_id: matched.shortId,
              envelope_sha256: matched.envelopeSha256,
              native_corr_id: msg.id || `oc-ctx-${Date.now()}`,
            },
            deadlineMs,
          );
          if (obsResp && obsResp.status === 200 && obsResp.body.matched === true) {
            bridge.observedShortIds.add(matched.shortId);
          }
        }
      }

      if (performance.now() < deadlineMs) {
        await flushPendingGuidanceAcks(bridge, deadlineMs);
      }
      if (performance.now() < deadlineMs) {
        await syncCompactionFromMessages(bridge, msgs, deadlineMs, ev?.session ?? null);
      }

      // Start the outbound `/events` stream strictly AFTER syncing any pre-existing completed
      // compaction from `ev.messages` so Mail #1 (including post-restart `brb` welcome-back)
      // NEVER races ahead of `/record-compaction` (`O-H5`, `A-H3`).
      startBridgeStream(bridge);

      if (performance.now() < deadlineMs && sessionStatusIndicatesIdle(ev, msgs)) {
        await udsJsonRequest(
          sockPath,
          "POST",
          "/report-state",
          authHeaders(bridge),
          {
            sid: bridge.sid,
            att: bridge.attId,
            state: "idle",
          },
          deadlineMs,
        );
      }
    });

    ctx.session.hook("deleted", async (ev) => {
      const sid = ev?.sessionID || ev?.session?.id || "";
      if (sid) {
        await stopBridge(sid, "deleted", performance.now() + HOOK_BUDGET_MS);
      }
    });

    ctx.session.hook("end", async (ev) => {
      const sid = ev?.sessionID || ev?.session?.id || "";
      if (sid) {
        await stopBridge(sid, "shutdown", performance.now() + HOOK_BUDGET_MS);
      }
    });
  }

  // Tool hooks: fail-closed subagent denial, single-use call-ticket authorization, and outgoing
  // completion correlation (`ADR-0009`, `O-H8`, `O-M9`, `A-M7`).
  if (ctx.tool && typeof ctx.tool.hook === "function") {
    ctx.tool.hook("execute.before", async (ev) => {
      const deadlineMs = performance.now() + HOOK_BUDGET_MS;
      const sid = ev?.sessionID || "";
      const cls = await classifySession(sid, deadlineMs);
      const toolName = typeof ev?.tool === "string" ? ev.tool : "";
      const cmdContainer =
        ev?.args && typeof ev.args.command === "string"
          ? ev.args
          : ev?.input && typeof ev.input.command === "string"
            ? ev.input
            : null;
      const command = cmdContainer?.command ?? "";

      const decision = classifyOpenCodeToolBefore(
        sid,
        cls,
        toolName,
        command,
        typeof ev?.id === "string" ? ev.id : "",
        typeof ev?.messageID === "string" ? ev.messageID : "",
        callyardBin,
      );
      if (decision.kind === "ignore") {
        return;
      }
      if (decision.kind === "deny") {
        throw new Error(decision.reason);
      }

      const bridge = await ensureBridge(sid, cls, deadlineMs);
      if (!bridge || !bridge.attId || !bridge.hookToken) {
        throw new Error("callyard: root session is not connected to the local broker daemon");
      }
      const resp = await udsJsonRequest(
        sockPath,
        "POST",
        "/authorize-call",
        authHeaders(bridge),
        {
          sid: bridge.sid,
          att: bridge.attId,
          tool_use_id: decision.correlationKey,
          argv: decision.argv,
        },
        deadlineMs,
      );
      if (
        resp &&
        resp.status === 200 &&
        typeof resp.body.ticket === "string" &&
        cmdContainer
      ) {
        bridge.authorizedCalls.add(decision.correlationKey);
        cmdContainer.command = buildTicketedCommand(
          callyardBin,
          resp.body.ticket,
          decision.argv,
        );
        return;
      }
      throw new Error(
        `callyard: broker denied call authorization (${String(resp?.body.error ?? "unavailable")})`,
      );
    });

    ctx.tool.hook("execute.after", async (ev) => {
      const deadlineMs = performance.now() + HOOK_BUDGET_MS;
      const sid = ev?.sessionID || "";
      const bridge = bridges.get(sid);
      if (!bridge || !bridge.attId || !bridge.hookToken) return;
      const callId = typeof ev?.id === "string" ? ev.id.trim() : "";
      const msgId = typeof ev?.messageID === "string" ? ev.messageID.trim() : "";
      const corrKey = callId && msgId ? `${callId}:${sid}:${msgId}` : "";
      const isTrackedCallyardCall = corrKey.length > 0 && bridge.authorizedCalls.delete(corrKey);
      // NEVER report `"idle"` mid-turn in `execute.after` (`O-M9`): a completed tool call
      // returns control to the model (state remains `"working"`).
      await udsJsonRequest(
        sockPath,
        "POST",
        "/report-state",
        authHeaders(bridge),
        {
          sid: bridge.sid,
          att: bridge.attId,
          state: "working",
          ...(isTrackedCallyardCall
            ? {
                tool_use_id: corrKey,
                tool_outcome: ev?.status === "error" ? "error" : "ok",
              }
            : {}),
        },
        deadlineMs,
      );
    });
  }

  return () => {
    pluginDisposed = true;
    shutdownAllBridges();
  };
}

export default Plugin.define({
  id: "dev.callyard.opencode",
  setup: setupCallyardOpenCodePlugin,
});
