import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  HOOK_BUDGET_MS,
  STANDING_GUIDANCE,
  buildTicketedCommand,
  checkpointUnscannedFrontier,
  classifyPiToolCall,
  detectHarnessVersion,
  extractIncomingEnvelope,
  extractPiClearPredecessorSid,
  findFirstCallyardMailIndex,
  formatReclaimOffer,
  getTranscriptGen,
  isPiInteractiveRoot,
  parseReclaimCandidate,
  parseSlashArgs,
  readSessionHeader,
  resolvePluginSocketPath,
  scanLatestCompactionFromTail,
  verifySocketHygiene,
  wrapLinesToWidth,
  type PiSessionContextInfo,
  type PluginOutboundEvent,
  type TailScanCheckpoint,
} from "./core.ts";

export interface PiUiApi {
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
}

export interface PiRuntimeContext {
  hasUI?: boolean;
  mode?: string;
  cwd?: string;
  version?: string;
  ui?: PiUiApi;
  isIdle?: () => boolean;
  sessionManager?: {
    getSessionId?: () => string | null;
    getSessionFile?: () => string | null;
  };
}

export interface PiExtensionApi {
  on: (event: string, handler: (...args: unknown[]) => unknown) => void;
  registerCommand?: (
    name: string,
    opts: {
      description: string;
      handler: (args?: string, ctx?: PiRuntimeContext) => Promise<unknown> | unknown;
    },
  ) => void;
  registerMessageRenderer?: (
    customType: string,
    renderer: (
      message: { content: unknown; details?: Record<string, unknown> },
      opts: unknown,
      theme: unknown,
    ) => { render: (width: number) => string[]; invalidate: () => void },
  ) => void;
  sendMessage: (
    msg: {
      customType: string;
      content: string;
      display: boolean;
      details?: Record<string, unknown>;
    },
    opts?: { triggerTurn?: boolean; deliverAs?: "steer" | "followUp" | "nextTurn" },
  ) => void;
}

interface HttpJsonReply {
  status: number;
  body: Record<string, unknown>;
}

/**
 * Local UDS HTTP/1.1 JSON request bounded by an absolute monotonic `performance.now()` deadline
 * (`O-H8`, `A-H5`, `Astra H6`) — immune to wall-clock jumps and Node idle-only socket timeouts.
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
        // ignore destroy errors
      }
      finish(null);
    }, remaining);

    const rawBody = payload !== undefined ? Buffer.from(JSON.stringify(payload), "utf8") : null;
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

function extractSenderFromEnvelope(text: string): string {
  const m = text.match(/^callyard\s+(?:event\s+join\s+)?(@[A-Za-z0-9_.-]+|operator)\s+#/m);
  return m ? m[1] : "@peer";
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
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

interface GuidedWatermark {
  membershipEpoch: number;
  transcriptGen: string;
  offset: number;
}

interface LocalGuidanceLedgerEntry {
  membershipEpoch: number;
  transcriptGen: string;
  guidedThroughOffset: number;
  guidedMarkers?: string[];
  pendingBrokerShrink?: {
    transcriptGen: string;
    maxObservedSize: number;
  };
  updatedAt: number;
}

function getTranscriptSnapshot(
  sessionFile: string | null,
): { transcriptGen: string; transcriptSize: number } | null {
  if (!sessionFile) return null;
  try {
    const st = fs.statSync(sessionFile);
    if (!st.isFile() || st.size < 0) return null;
    const dev = Number.isFinite(Number(st.dev)) ? Number(st.dev) : 0;
    return {
      transcriptGen: `${dev}:${Number(st.ino)}`,
      transcriptSize: st.size,
    };
  } catch {
    return null;
  }
}

function effectiveBrokerTranscriptSize(
  sockPath: string,
  sid: string,
  snap: { transcriptGen: string; transcriptSize: number },
): number {
  if (!sid) return snap.transcriptSize;
  const ledger = readLocalGuidanceLedger(sockPath);
  const sh = ledger[sid]?.pendingBrokerShrink;
  if (
    sh &&
    sh.transcriptGen === snap.transcriptGen &&
    typeof sh.maxObservedSize === "number" &&
    sh.maxObservedSize >= 0
  ) {
    return Math.min(snap.transcriptSize, sh.maxObservedSize);
  }
  return snap.transcriptSize;
}

function clearPendingBrokerShrink(
  sockPath: string,
  sid: string,
  transcriptGen: string,
  ackedSize: number,
): void {
  if (!sid) return;
  const ledger = readLocalGuidanceLedger(sockPath);
  const entry = ledger[sid];
  if (!entry?.pendingBrokerShrink) return;
  const sh = entry.pendingBrokerShrink;
  if (sh.transcriptGen !== transcriptGen || ackedSize <= sh.maxObservedSize) {
    delete entry.pendingBrokerShrink;
    const hasMarkers = Array.isArray(entry.guidedMarkers) && entry.guidedMarkers.length > 0;
    if (entry.guidedThroughOffset <= 0 && !hasMarkers) {
      delete ledger[sid];
    } else {
      entry.updatedAt = Date.now();
    }
    writeLocalGuidanceLedger(sockPath, ledger);
  }
}

function localGuidanceLedgerPath(sockPath: string): string {
  return path.join(path.dirname(sockPath), "pi-local-guidance-v1.json");
}

function readLocalGuidanceLedger(sockPath: string): Record<string, LocalGuidanceLedgerEntry> {
  if (!verifySocketHygiene(sockPath).ok) return {};
  const fp = localGuidanceLedgerPath(sockPath);
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(fp, flags);
    try {
      const raw = fs.readFileSync(fd, "utf8");
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, LocalGuidanceLedgerEntry>;
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // Missing or unreadable ledger -> fail closed to empty.
  }
  return {};
}

function writeLocalGuidanceLedger(
  sockPath: string,
  data: Record<string, LocalGuidanceLedgerEntry>,
): void {
  if (!verifySocketHygiene(sockPath).ok) return;
  const fp = localGuidanceLedgerPath(sockPath);
  const entries = Object.entries(data);
  let trimmed = data;
  if (entries.length > 64) {
    entries.sort((a, b) => (b[1]?.updatedAt ?? 0) - (a[1]?.updatedAt ?? 0));
    trimmed = Object.fromEntries(entries.slice(0, 64));
  }
  const tmp = `${fp}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(trimmed), { mode: 0o600 });
    fs.renameSync(tmp, fp);
  } catch {
    try {
      fs.unlinkSync(tmp);
    } catch {
      // ignore cleanup error
    }
  }
}

function recordLocalGuidanceCoverage(
  sockPath: string,
  sid: string,
  sessionFile: string | null,
  membershipEpoch: number,
  guidedThroughOffset: number,
  guidedMarkers: string[] = [],
  expectedTranscriptGen?: string | null,
): void {
  const cleanMarkers = guidedMarkers
    .map((m) => (typeof m === "string" ? m.trim() : ""))
    .filter((m) => m.length > 0);
  if (!sid || !sessionFile || (guidedThroughOffset <= 0 && cleanMarkers.length === 0)) return;
  try {
    const st = fs.statSync(sessionFile);
    if (!st.isFile()) return;
    const dev = Number.isFinite(Number(st.dev)) ? Number(st.dev) : 0;
    const tGen = `${dev}:${Number(st.ino)}`;
    // Reject mismatched generation or out-of-range offset if transcript was replaced
    // between caller calculation and ledger write (`Astra R18-H2`).
    if (expectedTranscriptGen && tGen !== expectedTranscriptGen) return;
    if (guidedThroughOffset > 0 && guidedThroughOffset > st.size) return;
    const ledger = readLocalGuidanceLedger(sockPath);
    const prev = ledger[sid];
    const sameContext =
      prev &&
      prev.transcriptGen === tGen &&
      (prev.guidedThroughOffset || 0) <= st.size &&
      (prev.membershipEpoch === membershipEpoch ||
        prev.membershipEpoch === 0 ||
        membershipEpoch === 0);
    const nextMem = sameContext
      ? membershipEpoch > 0
        ? membershipEpoch
        : prev.membershipEpoch
      : membershipEpoch;
    const nextOff = sameContext
      ? Math.max(prev.guidedThroughOffset || 0, guidedThroughOffset)
      : Math.max(0, guidedThroughOffset);
    const mergedMarkers: string[] = [];
    if (sameContext && Array.isArray(prev.guidedMarkers)) {
      for (const mk of prev.guidedMarkers) {
        if (typeof mk === "string" && mk.trim() && !mergedMarkers.includes(mk.trim())) {
          mergedMarkers.push(mk.trim());
        }
      }
    }
    for (const mk of cleanMarkers) {
      if (!mergedMarkers.includes(mk)) {
        mergedMarkers.push(mk);
      }
    }
    const cappedMarkers = mergedMarkers.length > 16 ? mergedMarkers.slice(-16) : mergedMarkers;
    const preservedShrink =
      prev?.pendingBrokerShrink && prev.pendingBrokerShrink.transcriptGen === tGen
        ? prev.pendingBrokerShrink
        : undefined;
    ledger[sid] = {
      membershipEpoch: nextMem,
      transcriptGen: tGen,
      guidedThroughOffset: nextOff,
      ...(cappedMarkers.length > 0 ? { guidedMarkers: cappedMarkers } : {}),
      ...(preservedShrink ? { pendingBrokerShrink: preservedShrink } : {}),
      updatedAt: Date.now(),
    };
    writeLocalGuidanceLedger(sockPath, ledger);
  } catch {
    // Best-effort durable local watermark.
  }
}

function getLocalGuidanceEntry(
  sockPath: string,
  sid: string,
  sessionFile: string | null,
): LocalGuidanceLedgerEntry | null {
  if (!sid || !sessionFile) return null;
  try {
    const st = fs.statSync(sessionFile);
    if (!st.isFile()) return null;
    const dev = Number.isFinite(Number(st.dev)) ? Number(st.dev) : 0;
    const tGen = `${dev}:${Number(st.ino)}`;
    const ledger = readLocalGuidanceLedger(sockPath);
    const entry = ledger[sid];
    if (
      !entry ||
      typeof entry.transcriptGen !== "string" ||
      entry.transcriptGen !== tGen ||
      typeof entry.guidedThroughOffset !== "number" ||
      entry.guidedThroughOffset < 0 ||
      entry.guidedThroughOffset > st.size
    ) {
      // Actively invalidate stale/shrunk ledger entries on disk AND record a durable
      // `pendingBrokerShrink` tombstone so the next broker `/hello` or `/guidance-check`
      // prunes SQLite's `local_guidance_watermark` even if no compaction is pending yet
      // or the file regrows while disconnected (`Astra R24 M-1`, `Astra R25 M-1`)!
      if (entry && entry.transcriptGen === tGen && entry.guidedThroughOffset > st.size) {
        const prevMax =
          entry.pendingBrokerShrink && entry.pendingBrokerShrink.transcriptGen === tGen
            ? entry.pendingBrokerShrink.maxObservedSize
            : st.size;
        ledger[sid] = {
          membershipEpoch: 0,
          transcriptGen: tGen,
          guidedThroughOffset: 0,
          pendingBrokerShrink: {
            transcriptGen: tGen,
            maxObservedSize: Math.min(prevMax, st.size),
          },
          updatedAt: Date.now(),
        };
        writeLocalGuidanceLedger(sockPath, ledger);
      }
      return null;
    }
    const hasMarkers = Array.isArray(entry.guidedMarkers) && entry.guidedMarkers.length > 0;
    if (entry.guidedThroughOffset <= 0 && !hasMarkers) {
      return null;
    }
    return entry;
  } catch {
    return null;
  }
}

function clearLocalGuidanceOffset(sockPath: string, sid: string): void {
  if (!sid) return;
  const ledger = readLocalGuidanceLedger(sockPath);
  if (!(sid in ledger)) return;
  delete ledger[sid];
  writeLocalGuidanceLedger(sockPath, ledger);
}

interface PiProcessCompactionState {
  pendingCompactionsBySid: Map<string, string[]>;
  locallyGuidedBySid: Map<string, Set<string>>;
  pendingLocalAckBySid: Map<
    string,
    { epoch: number; membershipEpoch: number; compactionMarker?: string }
  >;
  recordedTailMarkers: Set<string>;
  deliveredGuidanceBySid: Map<string, Set<string>>;
  ackedGuidanceBySid: Map<string, Set<string>>;
  markerEndOffsetsBySid: Map<string, Map<string, { offset: number; transcriptGen: string }>>;
  pendingResumeScanBySid: Map<
    string,
    { file: string; checkpoint: TailScanCheckpoint; guidedWatermark: GuidedWatermark | null }
  >;
  lastMembershipEpochBySid: Map<string, number>;
  unackedRecordedBySid: Map<string, Set<string>>;
}

const PI_PROCESS_STATE_KEY = Symbol.for("dev.callyard.pi.processCompactionState.v1");

function getPiProcessState(sockPath: string): PiProcessCompactionState {
  const g = globalThis as Record<symbol, Map<string, PiProcessCompactionState> | undefined>;
  let bySock = g[PI_PROCESS_STATE_KEY];
  if (!bySock) {
    bySock = new Map();
    g[PI_PROCESS_STATE_KEY] = bySock;
  }
  let st = bySock.get(sockPath);
  if (!st) {
    st = {
      pendingCompactionsBySid: new Map(),
      locallyGuidedBySid: new Map(),
      pendingLocalAckBySid: new Map(),
      recordedTailMarkers: new Set(),
      deliveredGuidanceBySid: new Map(),
      ackedGuidanceBySid: new Map(),
      markerEndOffsetsBySid: new Map(),
      pendingResumeScanBySid: new Map(),
      lastMembershipEpochBySid: new Map(),
      unackedRecordedBySid: new Map(),
    };
    bySock.set(sockPath, st);
  }
  return st;
}

export default function registerCallyardPiExtension(pi: PiExtensionApi): void {
  const sockPath = resolvePluginSocketPath();
  const procState = getPiProcessState(sockPath);
  const callyardBin = process.env.CALLYARD_BIN?.trim() || "callyard";
  const detectedVersion = detectHarnessVersion("PI_VERSION");
  const sandboxMode = process.env.CALLYARD_SANDBOX_MODE?.trim() || "default";
  const nonce = `pi-${crypto.randomBytes(6).toString("hex")}`;

  let stopped = false;
  let sessionGen = 0;
  let streamLoopGen = 0;
  let compactSeq = 0;
  let currentCwd = process.cwd();
  let lastUiNotify: PiUiApi["notify"] | null = null;
  let latestSessionManager: PiRuntimeContext["sessionManager"] | null = null;
  let currentCtx: PiSessionContextInfo = {
    sessionId: "",
    sessionFile: null,
    previousSessionFile: null,
    headerParentSession: null,
    mode: null,
    hasUI: false,
    reason: null,
  };
  let attId = "";
  let hookToken = "";
  let observerId = "";
  let observerToken = "";
  let isJoinedKnown = false;
  let currentMembershipEpoch = 0;
  let pendingGuidance: {
    gen: number;
    epoch: number;
    membershipEpoch: number;
    text: string;
    marker?: string;
  } | null = null;
  let pendingCompactionMarkers: string[] = [];
  let pendingLocalGuidance = false;
  let wasExplicitlyUnjoined = false;
  let lastSyncedCompactionEpoch = 0;
  const locallyGuidedMarkers = new Set<string>();
  const unackedRecordedMarkers = new Set<string>();
  const recordedTailMarkers = procState.recordedTailMarkers;
  const activeSessionTailMarkers = new Set<string>();
  // Process-wide maps (keyed by `sockPath` on `globalThis`) are the SINGLE source of truth for
  // unrecorded compaction markers, deferred acks, and locally delivered guidance epochs across
  // real Pi 1.11.0+ extension-instance replacement, rapid A->B->A switches, and same-session
  // reloads (`Astra R7-H1`, `Opus F2`, `Astra R7-H3`, `Astra R8-H3`, `Opus R8 LOW #2/#3`).
  const pendingCompactionsBySid = procState.pendingCompactionsBySid;
  const locallyGuidedBySid = procState.locallyGuidedBySid;
  const pendingLocalAckBySid = procState.pendingLocalAckBySid;
  const deliveredGuidanceBySid = procState.deliveredGuidanceBySid;
  const ackedGuidanceBySid = procState.ackedGuidanceBySid;
  const markerEndOffsetsBySid = procState.markerEndOffsetsBySid;
  const pendingResumeScanBySid = procState.pendingResumeScanBySid;
  const lastMembershipEpochBySid = procState.lastMembershipEpochBySid;
  const unackedRecordedBySid = procState.unackedRecordedBySid;
  let flushInFlight: Promise<void> | null = null;
  let activeStreamReq: http.ClientRequest | null = null;
  let activeLocalLedger: LocalGuidanceLedgerEntry | null = null;
  let deferredGuidedWatermark: GuidedWatermark | null = null;
  const markerEndOffsetByMarker = new Map<string, { offset: number; transcriptGen: string }>();
  let pendingResumeScan: {
    gen: number;
    sid: string;
    file: string;
    checkpoint: TailScanCheckpoint;
    guidedWatermark: GuidedWatermark | null;
  } | null = null;
  let pendingRescanNeeded: { gen: number; sid: string; file: string } | null = null;

  function markGuidanceAcked(sid: string, memEpoch: number, compEpoch: number): void {
    if (!sid || memEpoch <= 0 || compEpoch <= 0) return;
    let s = ackedGuidanceBySid.get(sid);
    if (!s) {
      s = new Set();
      ackedGuidanceBySid.set(sid, s);
    }
    s.add(`${memEpoch}:${compEpoch}`);
  }

  function isGuidanceAcked(sid: string, memEpoch: number, compEpoch: number): boolean {
    if (!sid || memEpoch <= 0 || compEpoch <= 0) return false;
    return ackedGuidanceBySid.get(sid)?.has(`${memEpoch}:${compEpoch}`) === true;
  }

  function syncMembershipEpoch(
    myGen: number,
    sid: string,
    authMemEpoch: number,
  ): void {
    if (!sid || myGen !== sessionGen || authMemEpoch <= 0) return;
    const prevMem = lastMembershipEpochBySid.get(sid) ?? 0;
    const advanced = prevMem > 0 && authMemEpoch > prevMem;
    const joinedFromUnjoined =
      wasExplicitlyUnjoined ||
      (prevMem === 0 && !isJoinedKnown && pendingCompactionMarkers.length > 0);
    wasExplicitlyUnjoined = false;
    if (advanced) {
      // External leave+rejoin detected (`Astra R13-H1`, `Opus R14-M1`, `Opus R15 #1`):
      // wipe ALL prior-membership local state including `lastSyncedCompactionEpoch`!
      locallyGuidedMarkers.clear();
      unackedRecordedMarkers.clear();
      locallyGuidedBySid.delete(sid);
      unackedRecordedBySid.delete(sid);
      pendingLocalAckBySid.delete(sid);
      deliveredGuidanceBySid.delete(sid);
      ackedGuidanceBySid.delete(sid);
      activeLocalLedger = null;
      deferredGuidedWatermark = null;
      lastSyncedCompactionEpoch = 0;
      clearLocalGuidanceOffset(sockPath, sid);
      if (pendingResumeScan && pendingResumeScan.sid === sid) {
        pendingResumeScan.guidedWatermark = null;
      }
      const prefix = `${sid}:`;
      for (const k of Array.from(recordedTailMarkers)) {
        if (k.startsWith(prefix)) recordedTailMarkers.delete(k);
      }
      for (const k of Array.from(activeSessionTailMarkers)) {
        if (k.startsWith(prefix)) activeSessionTailMarkers.delete(k);
      }
    }
    lastMembershipEpochBySid.set(sid, authMemEpoch);
    currentMembershipEpoch = authMemEpoch;
    isJoinedKnown = true;
    if (!advanced) {
      const hadPending = pendingCompactionMarkers.length > 0;
      pendingCompactionMarkers = pendingCompactionMarkers.filter(
        (mk) => !recordedTailMarkers.has(`${sid}:${authMemEpoch}:${mk}`),
      );
      if (hadPending && pendingCompactionMarkers.length === 0 && unackedRecordedMarkers.size === 0) {
        pendingLocalGuidance = false;
      }
      if (joinedFromUnjoined && pendingCompactionMarkers.length === 0 && currentCtx.sessionFile) {
        const rescan = scanLatestCompactionFromTail(
          currentCtx.sessionFile,
          performance.now() + 25,
        );
        applyResumeTailScanResult(myGen, sid, currentCtx.sessionFile, rescan);
      }
    } else if (pendingCompactionMarkers.length === 0 && currentCtx.sessionFile) {
      const rescan = scanLatestCompactionFromTail(
        currentCtx.sessionFile,
        performance.now() + 25,
      );
      applyResumeTailScanResult(myGen, sid, currentCtx.sessionFile, rescan);
    }
    if (
      (advanced || joinedFromUnjoined) &&
      pendingCompactionMarkers.some((mk) => !locallyGuidedMarkers.has(mk))
    ) {
      pendingLocalGuidance = true;
    }
    reconcileLocalGuidanceLedger(myGen, sid, authMemEpoch);
  }

  function reconcileLocalGuidanceLedger(myGen: number, sid: string, authMemEpoch: number): void {
    if (!sid || myGen !== sessionGen || authMemEpoch <= 0) return;
    const sfile = currentCtx.sessionFile;
    let curGen: string | null = null;
    let curSize = 0;
    if (sfile) {
      try {
        const st = fs.statSync(sfile);
        if (st.isFile()) {
          const dev = Number.isFinite(Number(st.dev)) ? Number(st.dev) : 0;
          curGen = `${dev}:${Number(st.ino)}`;
          curSize = st.size;
        }
      } catch {
        curGen = null;
      }
    }

    // Re-check in-memory `activeLocalLedger` against live file identity (`Opus R13-L2`) and
    // authoritative membership epoch (`Astra R13-H1`)!
    if (activeLocalLedger) {
      if (
        (activeLocalLedger.membershipEpoch > 0 &&
          authMemEpoch > activeLocalLedger.membershipEpoch) ||
        !curGen ||
        activeLocalLedger.transcriptGen !== curGen ||
        activeLocalLedger.guidedThroughOffset > curSize
      ) {
        activeLocalLedger = null;
        clearLocalGuidanceOffset(sockPath, sid);
      } else {
        if (activeLocalLedger.membershipEpoch === 0 && sfile) {
          activeLocalLedger = { ...activeLocalLedger, membershipEpoch: authMemEpoch };
          recordLocalGuidanceCoverage(
            sockPath,
            sid,
            sfile,
            authMemEpoch,
            activeLocalLedger.guidedThroughOffset,
            activeLocalLedger.guidedMarkers ?? [],
            curGen,
          );
        }
        const limit = activeLocalLedger.guidedThroughOffset;
        if (Array.isArray(activeLocalLedger.guidedMarkers)) {
          for (const mk of activeLocalLedger.guidedMarkers) {
            if (
              typeof mk === "string" &&
              mk.trim() &&
              !recordedTailMarkers.has(`${sid}:${authMemEpoch}:${mk.trim()}`)
            ) {
              locallyGuidedMarkers.add(mk.trim());
            }
          }
        }
        if (limit > 0) {
          for (const mk of pendingCompactionMarkers) {
            const entry = markerEndOffsetByMarker.get(mk);
            if (entry && entry.transcriptGen === curGen && entry.offset > 0 && entry.offset <= limit) {
              locallyGuidedMarkers.add(mk);
            }
          }
          if (pendingResumeScan && pendingResumeScan.gen === myGen && pendingResumeScan.sid === sid) {
            const curWm = pendingResumeScan.guidedWatermark;
            if (
              !curWm ||
              curWm.transcriptGen !== curGen ||
              (curWm.membershipEpoch > 0 && curWm.membershipEpoch !== authMemEpoch) ||
              curWm.offset < limit
            ) {
              pendingResumeScan.guidedWatermark = {
                membershipEpoch: authMemEpoch,
                transcriptGen: curGen,
                offset: limit,
              };
            }
          }
        }
      }
    }

    // Reconcile any watermark carried across a pre-`/hello` reload scan (`Astra R13-H1`, `Opus L1`)
    // strictly after authoritative `authMemEpoch` and live `curGen` are verified!
    if (deferredGuidedWatermark) {
      if (
        !curGen ||
        deferredGuidedWatermark.transcriptGen !== curGen ||
        deferredGuidedWatermark.offset > curSize ||
        (deferredGuidedWatermark.membershipEpoch > 0 &&
          deferredGuidedWatermark.membershipEpoch !== authMemEpoch)
      ) {
        deferredGuidedWatermark = null;
      } else {
        for (const mk of pendingCompactionMarkers) {
          const entry = markerEndOffsetByMarker.get(mk);
          if (
            entry &&
            entry.transcriptGen === curGen &&
            entry.offset > 0 &&
            entry.offset <= deferredGuidedWatermark.offset
          ) {
            locallyGuidedMarkers.add(mk);
          }
        }
      }
    }

    if (pendingResumeScan && pendingResumeScan.gen === myGen && pendingResumeScan.sid === sid) {
      const wm = pendingResumeScan.guidedWatermark;
      if (
        wm &&
        (!curGen ||
          wm.transcriptGen !== curGen ||
          wm.offset > curSize ||
          (wm.membershipEpoch > 0 && wm.membershipEpoch !== authMemEpoch))
      ) {
        pendingResumeScan.guidedWatermark = null;
      }
    }

    if (
      pendingCompactionMarkers.length > 0 &&
      pendingCompactionMarkers.every((mk) => locallyGuidedMarkers.has(mk))
    ) {
      pendingLocalGuidance = false;
    }
  }

  function applyResumeTailScanResult(
    myGen: number,
    sid: string,
    sfile: string | null,
    scan: ReturnType<typeof scanLatestCompactionFromTail>,
    priorWatermark: GuidedWatermark | null = null,
  ): void {
    const carriedWm =
      priorWatermark ??
      (pendingResumeScan !== null &&
      pendingResumeScan.gen === myGen &&
      pendingResumeScan.sid === sid
        ? pendingResumeScan.guidedWatermark
        : null);
    const curGen = getTranscriptGen(sfile);
    const scanGen = scan.transcriptGen ?? scan.checkpoint?.transcriptGen ?? curGen;
    if (scanGen && curGen && scanGen !== curGen) {
      // Transcript file was replaced while the scan was in flight (`Astra R16-H2`, `Astra R18-H1`,
      // `Astra R20-M1`): never bind the old scan's offsets (or deadline checkpoint) to the
      // replacement file, AND rescan the replacement immediately!
      pendingResumeScan = null;
      if (sid) pendingResumeScanBySid.delete(sid);
      const retry = scanLatestCompactionFromTail(sfile, performance.now() + 20);
      const retryGen = retry.transcriptGen ?? retry.checkpoint?.transcriptGen ?? null;
      if (retryGen && retryGen === getTranscriptGen(sfile)) {
        applyResumeTailScanResult(myGen, sid, sfile, retry, null);
      } else {
        if (sfile) pendingRescanNeeded = { gen: myGen, sid, file: sfile };
        pendingLocalGuidance = true;
      }
      return;
    }
    let curSizeForWm: number | null = null;
    if (sfile) {
      try {
        const st = fs.statSync(sfile);
        if (st.isFile()) curSizeForWm = st.size;
      } catch {
        curSizeForWm = null;
      }
    }
    const validCarriedWm =
      carriedWm &&
      scanGen &&
      carriedWm.offset > 0 &&
      (curSizeForWm === null || carriedWm.offset <= curSizeForWm) &&
      carriedWm.transcriptGen === scanGen &&
      (currentMembershipEpoch <= 0 ||
        carriedWm.membershipEpoch === 0 ||
        carriedWm.membershipEpoch === currentMembershipEpoch)
        ? carriedWm
        : null;

    if (!scan.incomplete) {
      pendingResumeScan = null;
      pendingRescanNeeded = null;
      if (sid) pendingResumeScanBySid.delete(sid);
      if (validCarriedWm) {
        deferredGuidedWatermark = validCarriedWm;
      }
      if (scan.marker) {
        const tailKey =
          currentMembershipEpoch > 0
            ? `${sid}:${currentMembershipEpoch}:${scan.marker}`
            : "";
        if (typeof scan.candidateEndOffset === "number" && scan.candidateEndOffset > 0 && scanGen) {
          markerEndOffsetByMarker.set(scan.marker, {
            offset: scan.candidateEndOffset,
            transcriptGen: scanGen,
          });
        }
        // NEVER blindly mark a newly discovered marker locally guided (`Astra R13-H1`, `Opus L1`):
        // require confirmed membership, matching transcript generation, AND `candidateEndOffset <= wm.offset`!
        if (
          validCarriedWm &&
          currentMembershipEpoch > 0 &&
          typeof scan.candidateEndOffset === "number" &&
          scan.candidateEndOffset > 0 &&
          scan.candidateEndOffset <= validCarriedWm.offset
        ) {
          locallyGuidedMarkers.add(scan.marker);
        }
        if (
          (!tailKey || !recordedTailMarkers.has(tailKey)) &&
          !pendingCompactionMarkers.includes(scan.marker)
        ) {
          if (tailKey) activeSessionTailMarkers.add(tailKey);
          pendingCompactionMarkers.push(scan.marker);
        }
      } else if (validCarriedWm && currentMembershipEpoch > 0 && pendingCompactionMarkers.length === 0) {
        pendingLocalGuidance = false;
      }
    } else if (scan.incompleteKind === "corrupt" && scan.sawCandidate) {
      pendingResumeScan = null;
      pendingRescanNeeded = null;
      if (sid) pendingResumeScanBySid.delete(sid);
      if (validCarriedWm) {
        deferredGuidedWatermark = validCarriedWm;
      }
      const incMarker = `pi-tail-incomplete:${scan.candidateOffset ?? 0}:${scan.candidateEndOffset ?? scan.candidateLen ?? 0}`;
      const incKey =
        currentMembershipEpoch > 0
          ? `${sid}:${currentMembershipEpoch}:${incMarker}`
          : "";
      const curIncGen = getTranscriptGen(sfile);
      const incScanGen = scan.transcriptGen ?? curIncGen;
      if (
        typeof scan.candidateEndOffset === "number" &&
        scan.candidateEndOffset > 0 &&
        incScanGen &&
        (!curIncGen || incScanGen === curIncGen)
      ) {
        markerEndOffsetByMarker.set(incMarker, {
          offset: scan.candidateEndOffset,
          transcriptGen: incScanGen,
        });
      }
      if (
        validCarriedWm &&
        currentMembershipEpoch > 0 &&
        typeof scan.candidateEndOffset === "number" &&
        scan.candidateEndOffset > 0 &&
        scan.candidateEndOffset <= validCarriedWm.offset
      ) {
        locallyGuidedMarkers.add(incMarker);
      }
      if (
        (!incKey || !recordedTailMarkers.has(incKey)) &&
        !pendingCompactionMarkers.includes(incMarker)
      ) {
        if (incKey) activeSessionTailMarkers.add(incKey);
        pendingCompactionMarkers.push(incMarker);
      }
    } else if (scan.incompleteKind === "deadline" && sfile && scan.checkpoint) {
      pendingRescanNeeded = null;
      pendingResumeScan = {
        gen: myGen,
        sid,
        file: sfile,
        checkpoint: scan.checkpoint,
        guidedWatermark: validCarriedWm,
      };
    } else {
      // Transient I/O failure (`scan.incomplete === true` without checkpoint, `Astra R20-H1`,
      // `Opus R21-H1`, `Astra R21-H1`): preserve any existing resumable `pendingResumeScan`,
      // record `pendingRescanNeeded` when no cursor exists, and keep local guidance armed!
      if (!scan.incomplete) {
        pendingResumeScan = null;
        pendingRescanNeeded = null;
        if (sid) pendingResumeScanBySid.delete(sid);
      } else {
        if (!pendingResumeScan && sfile) {
          pendingRescanNeeded = { gen: myGen, sid, file: sfile };
        }
        pendingLocalGuidance = true;
      }
    }
    if (currentMembershipEpoch > 0) {
      reconcileLocalGuidanceLedger(myGen, sid, currentMembershipEpoch);
    }
    if (pendingCompactionMarkers.some((mk) => !locallyGuidedMarkers.has(mk))) {
      pendingLocalGuidance = true;
    }
  }

  function recordPendingAck(
    sid: string,
    epoch: number,
    membershipEpoch: number,
    compactionMarker?: string,
  ): void {
    if (!sid || epoch <= 0) return;
    const prev = pendingLocalAckBySid.get(sid);
    if (!prev) {
      pendingLocalAckBySid.set(sid, { epoch, membershipEpoch, compactionMarker });
      return;
    }
    // Membership changed (`Opus R8 LOW #2`): never mix an old membership's epoch with a new one.
    if (membershipEpoch > 0 && prev.membershipEpoch > 0 && membershipEpoch !== prev.membershipEpoch) {
      if (membershipEpoch > prev.membershipEpoch) {
        pendingLocalAckBySid.set(sid, { epoch, membershipEpoch, compactionMarker });
      }
      return;
    }
    const nextMem = membershipEpoch > 0 ? membershipEpoch : prev.membershipEpoch;
    const nextEpoch = Math.max(prev.epoch, epoch);
    const nextMarker = epoch >= prev.epoch ? compactionMarker ?? prev.compactionMarker : prev.compactionMarker;
    pendingLocalAckBySid.set(sid, {
      epoch: nextEpoch,
      membershipEpoch: nextMem,
      compactionMarker: nextMarker,
    });
  }

  function clearPendingAckIfCovered(sid: string, ackedEpoch: number, ackedMem: number): void {
    if (!sid) return;
    const cur = pendingLocalAckBySid.get(sid);
    if (!cur) return;
    const curMem = cur.membershipEpoch;
    if (
      (curMem === 0 || ackedMem === 0 || curMem === ackedMem) &&
      cur.epoch <= ackedEpoch
    ) {
      pendingLocalAckBySid.delete(sid);
    } else if (ackedMem > curMem && curMem > 0) {
      pendingLocalAckBySid.delete(sid);
    }
  }

  function runtimeSidMatches(expectedSid: string, ctx?: PiRuntimeContext): boolean {
    if (!expectedSid) return false;
    const mgr = ctx?.sessionManager ?? latestSessionManager;
    const liveSid = typeof mgr?.getSessionId === "function" ? mgr.getSessionId() : null;
    if (typeof liveSid === "string" && liveSid.trim().length > 0 && liveSid.trim() !== expectedSid) {
      return false;
    }
    return true;
  }

  function markGuidanceLocallyDelivered(sid: string, memEpoch: number, compEpoch: number): void {
    if (!sid || compEpoch <= 0) return;
    let set = deliveredGuidanceBySid.get(sid);
    if (!set) {
      set = new Set();
      deliveredGuidanceBySid.set(sid, set);
    }
    if (memEpoch > 0) {
      set.add(`${memEpoch}:${compEpoch}`);
    }
    set.add(`*:${compEpoch}`);
  }

  function isGuidanceLocallyDelivered(sid: string, memEpoch: number, compEpoch: number): boolean {
    if (!sid || compEpoch <= 0) return false;
    const set = deliveredGuidanceBySid.get(sid);
    if (!set) return false;
    if (memEpoch > 0 && set.has(`${memEpoch}:${compEpoch}`)) return true;
    return memEpoch <= 0 && set.has(`*:${compEpoch}`);
  }

  function saveActiveSessionCompactionState(sid: string): void {
    if (!sid) return;
    if (pendingCompactionMarkers.length > 0) {
      pendingCompactionsBySid.set(sid, [...pendingCompactionMarkers]);
    } else {
      pendingCompactionsBySid.delete(sid);
    }
    if (locallyGuidedMarkers.size > 0) {
      locallyGuidedBySid.set(sid, new Set(locallyGuidedMarkers));
    } else {
      locallyGuidedBySid.delete(sid);
    }
    if (unackedRecordedMarkers.size > 0) {
      unackedRecordedBySid.set(sid, new Set(unackedRecordedMarkers));
    } else {
      unackedRecordedBySid.delete(sid);
    }
    if (pendingResumeScan && pendingResumeScan.sid === sid) {
      pendingResumeScanBySid.set(sid, {
        file: pendingResumeScan.file,
        checkpoint: pendingResumeScan.checkpoint,
        guidedWatermark: pendingResumeScan.guidedWatermark,
      });
    } else {
      pendingResumeScanBySid.delete(sid);
    }
    if (markerEndOffsetByMarker.size > 0) {
      markerEndOffsetsBySid.set(sid, new Map(markerEndOffsetByMarker));
    } else {
      markerEndOffsetsBySid.delete(sid);
    }
  }
  const shownReclaimKeys = new Set<string>();
  const authorizedCalls = new Map<string, string>();
  const observedShortIds = new Set<string>();
  const pendingEnqueueWaiters = new Map<
    string,
    { gen: number; sha256: string; resolve: (confirmed: boolean) => void }
  >();
  const enqueueConfirmMs = Math.max(
    50,
    Number(process.env.CALLYARD_PI_ENQUEUE_CONFIRM_MS ?? 12000),
  );

  function cancelAllEnqueueWaiters(): void {
    for (const [id, waiter] of pendingEnqueueWaiters.entries()) {
      pendingEnqueueWaiters.delete(id);
      waiter.resolve(false);
    }
  }

  function confirmNativeEnqueue(deliveryId?: string | null, envelopeSha256?: string | null): void {
    if (deliveryId && pendingEnqueueWaiters.has(deliveryId)) {
      const w = pendingEnqueueWaiters.get(deliveryId)!;
      pendingEnqueueWaiters.delete(deliveryId);
      w.resolve(true);
      return;
    }
    if (envelopeSha256) {
      for (const [id, w] of pendingEnqueueWaiters.entries()) {
        if (w.sha256 === envelopeSha256) {
          pendingEnqueueWaiters.delete(id);
          w.resolve(true);
          return;
        }
      }
    }
  }

  const authHeadersFor = (tok: string): Record<string, string> =>
    tok ? { "X-Callyard-Hook-Token": tok } : {};

  function displayNotice(
    customType: "callyard-cmd" | "callyard-notice",
    text: string,
    level: "info" | "warning" | "error",
    ctxUi?: PiUiApi,
    details?: Record<string, unknown>,
  ): void {
    const firstLine = text.split("\n")[0] || text;
    try {
      const notify = ctxUi?.notify ?? lastUiNotify;
      notify?.(firstLine, level);
    } catch {
      // best-effort UI notification
    }
    // Render full output visibly in the TUI without triggering a turn; our `context` hook
    // explicitly strips `callyard-cmd` / `callyard-notice` so they NEVER enter model context (`Astra H9`).
    try {
      pi.sendMessage(
        {
          customType,
          content: text,
          display: true,
          details: details ?? { level },
        },
        { triggerTurn: false },
      );
    } catch {
      // ignore if UI not ready
    }
  }

  async function flushPendingCompactions(
    myGen: number,
    boundSid: string,
    boundAtt: string,
    boundToken: string,
    deadlineMs: number,
  ): Promise<void> {
    // Exclusive flush lock (`Astra R7-M1`, `Opus F6`): re-check in a loop and NEVER start a
    // concurrent flush if the prior owner is still running when our deadline expires!
    while (flushInFlight) {
      const prev = flushInFlight;
      await withDeadline(prev, deadlineMs, undefined);
      if (myGen !== sessionGen || stopped || performance.now() >= deadlineMs) return;
      if (flushInFlight === prev) return;
    }
    if (
      (pendingCompactionMarkers.length === 0 && !pendingLocalAckBySid.has(boundSid)) ||
      myGen !== sessionGen ||
      !boundAtt ||
      !boundToken
    ) {
      return;
    }
    const run = (async () => {
      while (pendingCompactionMarkers.length > 0 && myGen === sessionGen && !stopped) {
        if (performance.now() >= deadlineMs) break;
        const marker = pendingCompactionMarkers[0];
        // Obtain `curGen` and `curFileSize` from a single `statSync` snapshot (`Astra R24 M-2`)
        // so `line_end_offset` is NEVER submitted without a validated `transcript_size`!
        let curGen: string | null = null;
        let curFileSize: number | undefined;
        if (currentCtx.sessionFile) {
          try {
            const st = fs.statSync(currentCtx.sessionFile);
            if (st.isFile() && st.size > 0) {
              const dev = Number.isFinite(Number(st.dev)) ? Number(st.dev) : 0;
              curGen = `${dev}:${Number(st.ino)}`;
              curFileSize = st.size;
            }
          } catch {
            curGen = null;
            curFileSize = undefined;
          }
        }
        const offEntry = markerEndOffsetByMarker.get(marker);
        const lineEndOffset =
          offEntry && curGen && offEntry.transcriptGen === curGen ? offEntry.offset : undefined;
        const r = await udsJsonRequest(
          sockPath,
          "POST",
          "/record-compaction",
          authHeadersFor(boundToken),
          {
            sid: boundSid,
            att: boundAtt,
            compaction_marker: marker,
            ...(typeof lineEndOffset === "number" &&
            lineEndOffset > 0 &&
            curGen &&
            typeof curFileSize === "number" &&
            curFileSize > 0
              ? {
                  line_end_offset: lineEndOffset,
                  transcript_gen: curGen,
                  transcript_size: curFileSize,
                }
              : {}),
          },
          deadlineMs,
        );
        if (myGen !== sessionGen || currentCtx.sessionId !== boundSid) return;
        if (r && r.status === 200) {
          const ep = Number(r.body.compaction_epoch ?? 0);
          const recMemEpoch = Number(r.body.membership_epoch ?? 0);
          const delEp =
            typeof r.body.guidance_delivered_epoch === "number"
              ? Number(r.body.guidance_delivered_epoch)
              : -1;
          if (recMemEpoch <= 0 && ep <= 0 && r.body.recorded !== true) {
            wasExplicitlyUnjoined = true;
            break;
          }
          const idx = pendingCompactionMarkers.indexOf(marker);
          if (idx >= 0) pendingCompactionMarkers.splice(idx, 1);
          if (recMemEpoch > 0) {
            syncMembershipEpoch(myGen, boundSid, recMemEpoch);
          }
          const recMemForKey = recMemEpoch || currentMembershipEpoch;
          if (recMemForKey > 0) {
            recordedTailMarkers.add(`${boundSid}:${recMemForKey}:${marker}`);
          }
          const effAckMem = recMemEpoch || currentMembershipEpoch;
          if (ep > 0) {
            isJoinedKnown = true;
            lastSyncedCompactionEpoch = Math.max(lastSyncedCompactionEpoch, ep);
            if (delEp >= ep) {
              unackedRecordedMarkers.delete(marker);
              markGuidanceLocallyDelivered(boundSid, effAckMem, ep);
              if (effAckMem > 0) markGuidanceAcked(boundSid, effAckMem, ep);
            } else if (!locallyGuidedMarkers.has(marker)) {
              unackedRecordedMarkers.add(marker);
            }
          }
          // If we already locally spliced standing guidance before Mail #1 while this compaction
          // marker was failing to register (`Astra H4`, `Astra H5`, `Astra R5-H3`, `Astra R8-H1`),
          // ack the marker's ORIGINAL assigned epoch ONLY ONCE when positive `membership_epoch` is known!
          if (locallyGuidedMarkers.delete(marker) && ep > 0) {
            const ackMem = effAckMem;
            markGuidanceLocallyDelivered(boundSid, ackMem, ep);
            if (ackMem > 0 && isGuidanceAcked(boundSid, ackMem, ep)) {
              clearPendingAckIfCovered(boundSid, ep, ackMem);
            } else if (ackMem > 0 && performance.now() < deadlineMs) {
              const ackR = await udsJsonRequest(
                sockPath,
                "POST",
                "/guidance-ack",
                authHeadersFor(boundToken),
                {
                  sid: boundSid,
                  att: boundAtt,
                  epoch: ep,
                  membership_epoch: ackMem,
                  compaction_marker: marker,
                },
                deadlineMs,
              );
              if (!ackR || ackR.status !== 200) {
                recordPendingAck(boundSid, ep, ackMem, marker);
              } else {
                markGuidanceAcked(boundSid, ackMem, ep);
                clearPendingAckIfCovered(boundSid, ep, ackMem);
              }
            } else {
              recordPendingAck(boundSid, ep, ackMem, marker);
            }
            if (myGen === sessionGen && pendingCompactionMarkers.length === 0) {
              pendingLocalGuidance = false;
            }
          }
        } else {
          break;
        }
      }
      const pendingAck = pendingLocalAckBySid.get(boundSid);
      if (
        pendingAck &&
        pendingAck.epoch > 0 &&
        myGen === sessionGen &&
        currentCtx.sessionId === boundSid &&
        performance.now() < deadlineMs
      ) {
        const targetEpoch = pendingAck.epoch;
        const ackMem = pendingAck.membershipEpoch || currentMembershipEpoch;
        if (ackMem > 0 && isGuidanceAcked(boundSid, ackMem, targetEpoch)) {
          clearPendingAckIfCovered(boundSid, targetEpoch, ackMem);
        } else if (ackMem > 0) {
          const ackR = await udsJsonRequest(
            sockPath,
            "POST",
            "/guidance-ack",
            authHeadersFor(boundToken),
            {
              sid: boundSid,
              att: boundAtt,
              epoch: targetEpoch,
              membership_epoch: ackMem,
              ...(pendingAck.compactionMarker
                ? { compaction_marker: pendingAck.compactionMarker }
                : {}),
            },
            deadlineMs,
          );
          if (ackR && ackR.status === 200) {
            markGuidanceAcked(boundSid, ackMem, targetEpoch);
            clearPendingAckIfCovered(boundSid, targetEpoch, ackMem);
          }
        }
      }
    })();
    flushInFlight = run;
    try {
      await run;
    } finally {
      if (flushInFlight === run) {
        flushInFlight = null;
      }
    }
  }

  async function registerAttachment(
    myGen: number,
    ctx: PiSessionContextInfo,
    cwd: string,
    deadlineMs: number,
    runtimeVersion?: string,
    ctxUi?: PiUiApi,
  ): Promise<boolean> {
    if (!isPiInteractiveRoot(ctx) || myGen !== sessionGen || stopped) {
      return false;
    }
    const predecessorSid = extractPiClearPredecessorSid(ctx);
    const helloSnap = getTranscriptSnapshot(ctx.sessionFile);
    const helloTranscriptSize = helloSnap
      ? effectiveBrokerTranscriptSize(sockPath, ctx.sessionId, helloSnap)
      : undefined;
    const resp = await udsJsonRequest(
      sockPath,
      "POST",
      "/hello",
      {},
      {
        harness: "pi",
        sid: ctx.sessionId,
        att: `${nonce}-g${myGen}`,
        cwd,
        harness_version: runtimeVersion?.trim() || detectedVersion,
        transcript_path: ctx.sessionFile,
        session_file: ctx.sessionFile,
        previous_session_file: ctx.previousSessionFile,
        start_source: ctx.reason,
        derived_from_session_id: predecessorSid,
        endpoint_meta: collectHostEndpointMeta(),
        sandbox_mode: sandboxMode,
        permission_mode: "default",
        ...(helloSnap && helloTranscriptSize !== undefined
          ? {
              transcript_gen: helloSnap.transcriptGen,
              transcript_size: helloTranscriptSize,
            }
          : {}),
      },
      deadlineMs,
    );
    if (myGen !== sessionGen || stopped) {
      // Detach any late observer OR late 200 attachment using the ORIGINAL hook `deadlineMs`
      // (`Astra R5-H2`, `Opus L5`) so we NEVER breach the 150 ms budget or strand `--reclaim`!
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
          authHeadersFor(resp.body.observer_token.trim()),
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
          authHeadersFor(resp.body.hook_token),
          { sid: ctx.sessionId, att: resp.body.attachment_id, reason: "superseded" },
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
      attId = resp.body.attachment_id;
      hookToken = resp.body.hook_token;
      if (helloSnap && helloTranscriptSize !== undefined) {
        clearPendingBrokerShrink(
          sockPath,
          ctx.sessionId,
          helloSnap.transcriptGen,
          helloTranscriptSize,
        );
      }
      observerId = "";
      observerToken = "";
      const helloMemEpoch = Number(resp.body.membership_epoch ?? 0);
      const joinedFromHello =
        (typeof resp.body.already_joined_as === "string" &&
          resp.body.already_joined_as.trim().length > 0) ||
        helloMemEpoch > 0;
      // Explicitly reset membership state when reconnect reports no membership (`Astra R5-H4`),
      // marking `wasExplicitlyUnjoined = true` so a subsequent `0 -> positive` join rescans/re-arms
      // (`Opus R16 #1`, `Astra R16-H1`)!
      isJoinedKnown = joinedFromHello;
      currentMembershipEpoch = joinedFromHello ? helloMemEpoch : 0;
      if (!joinedFromHello) {
        wasExplicitlyUnjoined = true;
        pendingGuidance = null;
        pendingLocalGuidance = false;
        activeLocalLedger = null;
        deferredGuidedWatermark = null;
        clearLocalGuidanceOffset(sockPath, ctx.sessionId);
        pendingLocalAckBySid.delete(ctx.sessionId);
      } else if (helloMemEpoch > 0) {
        const prevAck = pendingLocalAckBySid.get(ctx.sessionId);
        if (prevAck && prevAck.membershipEpoch > 0 && prevAck.membershipEpoch < helloMemEpoch) {
          pendingLocalAckBySid.delete(ctx.sessionId);
        }
        syncMembershipEpoch(myGen, ctx.sessionId, helloMemEpoch);
      }

      // Surface operator-facing reclaim offer after `/new` with supported external CLI (`A-M1`, `Astra M4`).
      const rc = parseReclaimCandidate(resp.body.reclaim_candidate);
      if (rc) {
        const key = `${ctx.sessionId}:${rc.old_conversation_id}`;
        if (!shownReclaimKeys.has(key)) {
          shownReclaimKeys.add(key);
          displayNotice(
            "callyard-notice",
            formatReclaimOffer(rc, ctx.sessionId),
            "info",
            ctxUi,
            { reclaimCandidate: rc },
          );
        }
      }

      // Replay any compaction recorded while disconnected (`A-H4`).
      await flushPendingCompactions(myGen, ctx.sessionId, attId, hookToken, deadlineMs);
      return true;
    }
    // Capture detachable secondary observer credentials on 403 live-takeover refusal (`Astra H8`).
    if (
      resp &&
      resp.status === 403 &&
      typeof resp.body.observer_id === "string" &&
      resp.body.observer_id.trim().length > 0 &&
      typeof resp.body.observer_token === "string" &&
      resp.body.observer_token.trim().length > 0
    ) {
      observerId = resp.body.observer_id.trim();
      observerToken = resp.body.observer_token.trim();
    }
    return false;
  }

  async function postAck(boundToken: string, body: Record<string, unknown>): Promise<void> {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const r = await udsJsonRequest(
        sockPath,
        "POST",
        "/ack",
        authHeadersFor(boundToken),
        body,
        performance.now() + 5000,
      );
      if (r && r.status >= 200 && r.status < 300) {
        return;
      }
      await sleep(200);
    }
  }

  async function handleOutboundEvent(
    boundGen: number,
    boundSid: string,
    boundAtt: string,
    boundToken: string,
    ev: PluginOutboundEvent,
  ): Promise<void> {
    // Generation fence (`A-H8`) + live runtime session-ID fence (`Opus F1` parity): never inject
    // or ack parent's mail into a newer or diverged session!
    if (boundGen !== sessionGen || stopped) {
      return;
    }
    if (!runtimeSidMatches(boundSid)) {
      await postAck(boundToken, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: boundSid,
        att: boundAtt,
        ok: false,
        submit_rejected_before_enqueue: true,
        error: "runtime_session_id_mismatch",
      });
      return;
    }
    const evMemEpoch = Number((ev as { membership_epoch?: unknown }).membership_epoch ?? 0);
    if (evMemEpoch > 0) {
      syncMembershipEpoch(boundGen, boundSid, evMemEpoch);
    } else {
      isJoinedKnown = true;
    }
    if (ev.restore_guidance) {
      const evCompEpoch = Number(ev.compaction_epoch || 0);
      const effMem = evMemEpoch || currentMembershipEpoch;
      const evMarker = typeof ev.compaction_marker === "string" ? ev.compaction_marker.trim() : "";
      const markerAlreadyGuided =
        evMarker.length > 0 &&
        (locallyGuidedMarkers.has(evMarker) || locallyGuidedBySid.get(boundSid)?.has(evMarker) === true);
      // Reconcile incoming broker `restore_guidance` against locally delivered guidance AND
      // locally guided compaction markers (`Astra R7-H3`, `Astra R12-H4`)!
      if (!isGuidanceLocallyDelivered(boundSid, effMem, evCompEpoch) && !markerAlreadyGuided) {
        pendingGuidance = {
          gen: boundGen,
          epoch: evCompEpoch,
          membershipEpoch: effMem,
          text: ev.guidance_text || STANDING_GUIDANCE,
          ...(evMarker ? { marker: evMarker } : {}),
        };
      }
    }

    // Correlate actual native enqueue via `message_start` or `context` matching `deliveryId` /
    // `envelopeSha256` (`Astra H9`), because `pi.sendMessage` runs `sendCustomMessage` asynchronously
    // and routes rejections outside synchronous `try/catch`!
    let resolveConfirm!: (ok: boolean) => void;
    const confirmPromise = new Promise<boolean>((resolve) => {
      resolveConfirm = resolve;
    });
    pendingEnqueueWaiters.set(ev.delivery_id, {
      gen: boundGen,
      sha256: ev.envelope_sha256,
      resolve: resolveConfirm,
    });

    // Separate try/catch for submit vs /ack (H2): never emit ok:false after native enqueue succeeds!
    let syncDispatched = false;
    let submitErr = "";
    try {
      pi.sendMessage(
        {
          customType: "callyard-mail",
          content: ev.text,
          display: true,
          details: {
            from: extractSenderFromEnvelope(ev.text),
            id: ev.short_id,
            deliveryId: ev.delivery_id,
            envelopeSha256: ev.envelope_sha256,
          },
        },
        { triggerTurn: true, deliverAs: "followUp" },
      );
      syncDispatched = true;
    } catch (err) {
      pendingEnqueueWaiters.delete(ev.delivery_id);
      submitErr = String(err);
    }

    if (!syncDispatched) {
      await postAck(boundToken, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: boundSid,
        att: boundAtt,
        ok: false,
        submit_rejected_before_enqueue: false,
        error: submitErr,
      });
      return;
    }

    const confirmed = await new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        pendingEnqueueWaiters.delete(ev.delivery_id);
        resolve(false);
      }, enqueueConfirmMs);
      confirmPromise.then((ok) => {
        clearTimeout(timer);
        resolve(ok);
      });
    });

    if (boundGen !== sessionGen || stopped) {
      return;
    }

    if (confirmed) {
      await postAck(boundToken, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: boundSid,
        att: boundAtt,
        ok: true,
        submit_rejected_before_enqueue: false,
        native_corr_id: ev.attempt_id,
        guidance_included: false,
        compaction_epoch: Number(ev.compaction_epoch || 0),
      });
    } else {
      // Unconfirmed async `sendMessage` -> remain `Unknown` (never falsely `Accepted`, `Astra H9`);
      // if `pi` delivers it later (e.g. after a long busy turn), `message_start` `/observe-prompt`
      // promotes `Unknown -> Accepted`!
      await postAck(boundToken, {
        delivery_id: ev.delivery_id,
        attempt_id: ev.attempt_id,
        sid: boundSid,
        att: boundAtt,
        ok: false,
        submit_rejected_before_enqueue: false,
        error: "pi native enqueue not confirmed before timeout (may resolve via message_start)",
      });
    }
  }

  function consumeEventStream(
    boundGen: number,
    boundSid: string,
    boundAtt: string,
    boundToken: string,
  ): Promise<number> {
    const hygiene = verifySocketHygiene(sockPath);
    if (!hygiene.ok || !boundAtt || !boundToken || boundGen !== sessionGen || stopped) {
      return Promise.resolve(0);
    }
    return new Promise((resolve) => {
      const qs = `sid=${encodeURIComponent(boundSid)}&att=${encodeURIComponent(boundAtt)}`;
      const req = http.request(
        {
          socketPath: sockPath,
          path: `/events?${qs}`,
          method: "GET",
          headers: {
            ...authHeadersFor(boundToken),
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
            if (boundGen !== sessionGen || stopped) {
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
                  void handleOutboundEvent(boundGen, boundSid, boundAtt, boundToken, ev);
                }
              } catch {
                // ignore keepalives / malformed chunks
              }
            }
          });
          res.on("end", () => resolve(status));
          res.on("error", () => resolve(0));
        },
      );
      if (boundGen !== sessionGen || stopped) {
        req.destroy();
        resolve(0);
        return;
      }
      activeStreamReq = req;
      req.on("error", () => resolve(0));
      req.end();
    });
  }

  function startStreamLoopForGeneration(myGen: number, ctxSnapshot: PiSessionContextInfo, cwd: string): void {
    streamLoopGen = myGen;
    void (async () => {
      let backoffMs = 500;
      while (!stopped && myGen === sessionGen && streamLoopGen === myGen) {
        if (!attId || !hookToken) {
          const ok = await registerAttachment(
            myGen,
            ctxSnapshot,
            cwd,
            performance.now() + 2000,
          );
          if (myGen !== sessionGen || stopped) break;
          if (!ok) {
            await sleep(backoffMs);
            backoffMs = Math.min(backoffMs * 2, 5000);
            continue;
          }
          backoffMs = 500;
        }
        const boundSid = ctxSnapshot.sessionId;
        const boundAtt = attId;
        const boundToken = hookToken;
        const status = await consumeEventStream(myGen, boundSid, boundAtt, boundToken);
        if (stopped || myGen !== sessionGen) break;
        if (status >= 400 || status === 0) {
          if (attId === boundAtt) {
            attId = "";
            hookToken = "";
          }
          await sleep(backoffMs);
          backoffMs = Math.min(backoffMs * 2, 5000);
        }
      }
    })();
  }

  // Minimal static `/callyard` slash command (zero system prompt / MCP tool overhead, ADR-0009).
  // Renders visible output via `ctx.ui.notify` + display-only `callyard-cmd` message (stripped from
  // LLM context in `context` hook, `Astra H9`), revalidates `sessionGen` after await (`Astra H7`),
  // and surfaces `op_id` recovery instructions on lost responses (`Astra M3`).
  if (typeof pi.registerCommand === "function") {
    pi.registerCommand("callyard", {
      description: "Callyard local peer messaging (/callyard list|inbox|show|joinas|leave)",
      async handler(rawArgs?: string, ctx?: PiRuntimeContext) {
        if (ctx?.ui?.notify) {
          lastUiNotify = ctx.ui.notify;
        }
        const cmdGen = sessionGen;
        const cmdSid = currentCtx.sessionId;
        const cmdAtt = attId;
        const cmdToken = hookToken;
        if (!cmdAtt || !cmdToken || !runtimeSidMatches(cmdSid, ctx)) {
          const msg = "callyard: broker daemon is not connected";
          displayNotice("callyard-cmd", msg, "error", ctx?.ui);
          return msg;
        }
        const parsed = parseSlashArgs(rawArgs);
        if (!parsed.ok) {
          displayNotice("callyard-cmd", parsed.error, "error", ctx?.ui);
          return parsed.error;
        }
        const opId = parsed.mutating ? `op-${crypto.randomUUID()}` : undefined;
        const r = await udsJsonRequest(
          sockPath,
          "POST",
          "/cmd",
          authHeadersFor(cmdToken),
          {
            sid: cmdSid,
            att: cmdAtt,
            origin_kind: "pi_command",
            args: parsed.args,
            ...(opId ? { op_id: opId } : {}),
          },
          performance.now() + 5000,
        );
        // Generation fence (`Astra H7`): discard delayed reply if session switched mid-flight!
        if (stopped || cmdGen !== sessionGen) {
          return "";
        }
        if (!r) {
          const msg = opId
            ? `callyard: broker response lost/unreachable (op_id=${opId}; check outcome with '/callyard op ${opId}' or 'callyard op ${opId}')`
            : "callyard: broker daemon unreachable";
          displayNotice("callyard-cmd", msg, "error", ctx?.ui, { opId: opId ?? null });
          return msg;
        }
        const out =
          typeof r.body.output === "string" ? r.body.output : "callyard: empty response";
        const isErr = r.status >= 400 || r.body.ok === false;
        if (!isErr) {
          const verb = (parsed.args[0] || "").toLowerCase();
          if (verb === "leave" || verb === "cya") {
            isJoinedKnown = false;
            wasExplicitlyUnjoined = true;
            currentMembershipEpoch = 0;
            lastSyncedCompactionEpoch = 0;
            pendingGuidance = null;
            pendingLocalGuidance = false;
            pendingResumeScan = null;
            activeLocalLedger = null;
            deferredGuidedWatermark = null;
            pendingCompactionMarkers = [];
            locallyGuidedMarkers.clear();
            unackedRecordedMarkers.clear();
            markerEndOffsetByMarker.clear();
            if (cmdSid) {
              clearLocalGuidanceOffset(sockPath, cmdSid);
              pendingCompactionsBySid.delete(cmdSid);
              locallyGuidedBySid.delete(cmdSid);
              pendingLocalAckBySid.delete(cmdSid);
              deliveredGuidanceBySid.delete(cmdSid);
              ackedGuidanceBySid.delete(cmdSid);
              markerEndOffsetsBySid.delete(cmdSid);
              pendingResumeScanBySid.delete(cmdSid);
              lastMembershipEpochBySid.delete(cmdSid);
            }
          } else if (verb === "join" || verb === "joinas") {
            isJoinedKnown = true;
          }
        }
        displayNotice("callyard-cmd", out, isErr ? "error" : "info", ctx?.ui, {
          ok: !isErr,
          opId: opId ?? null,
        });
        return out;
      },
    });
  }

  // Visible active-viewport attribution with terminal-width wrapping (zero truncation, `A-M6`).
  if (typeof pi.registerMessageRenderer === "function") {
    pi.registerMessageRenderer("callyard-mail", (message, _opts, _theme) => ({
      render(width: number): string[] {
        const d = message.details ?? {};
        const from = typeof d.from === "string" ? d.from : "@peer";
        const id = typeof d.id === "string" ? d.id : "mail";
        const hdr = `[callyard from ${from} #${id}]`;
        const text =
          typeof message.content === "string"
            ? message.content
            : JSON.stringify(message.content);
        return wrapLinesToWidth([hdr, ...text.split("\n")], width);
      },
      invalidate(): void {},
    }));
    const simpleWrapRenderer = (
      message: { content: unknown },
      _opts: unknown,
      _theme: unknown,
    ) => ({
      render(width: number): string[] {
        const text =
          typeof message.content === "string"
            ? message.content
            : JSON.stringify(message.content);
        return wrapLinesToWidth(text.split("\n"), width);
      },
      invalidate(): void {},
    });
    pi.registerMessageRenderer("callyard-cmd", simpleWrapRenderer);
    pi.registerMessageRenderer("callyard-notice", simpleWrapRenderer);
  }

  // Active subagent/worker blocking + root call-ticket authorization (`tool_call`, ADR-0008/0009).
  pi.on("tool_call", async (rawEv: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const ev = (rawEv ?? {}) as {
      toolName?: string;
      toolCallId?: string;
      input?: { command?: string };
    };
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    const effectiveCtx: PiSessionContextInfo = rctx
      ? {
          ...currentCtx,
          sessionId: rctx.sessionManager?.getSessionId?.() ?? currentCtx.sessionId,
          sessionFile: rctx.sessionManager?.getSessionFile?.() ?? currentCtx.sessionFile,
          mode: typeof rctx.mode === "string" ? rctx.mode : currentCtx.mode,
          hasUI: rctx.hasUI !== undefined ? rctx.hasUI === true : currentCtx.hasUI,
        }
      : currentCtx;
    const toolName = typeof ev.toolName === "string" ? ev.toolName : "";
    const command = typeof ev.input?.command === "string" ? ev.input.command : "";
    const decision = classifyPiToolCall(effectiveCtx, toolName, command, callyardBin);
    if (decision.kind === "ignore") {
      return undefined;
    }
    if (decision.kind === "deny") {
      return { block: true, reason: decision.reason };
    }
    const callId = typeof ev.toolCallId === "string" ? ev.toolCallId.trim() : "";
    if (!callId) {
      return {
        block: true,
        reason: "callyard: missing required toolCallId for call authorization",
      };
    }
    if (!attId || !hookToken) {
      return {
        block: true,
        reason: "callyard: root session is not connected to the local broker daemon",
      };
    }
    if (!runtimeSidMatches(currentCtx.sessionId, rctx)) {
      return {
        block: true,
        reason:
          "callyard: runtime session ID diverged from attached session; unjoined fork/branch cannot use parent identity",
      };
    }
    const resp = await udsJsonRequest(
      sockPath,
      "POST",
      "/authorize-call",
      authHeadersFor(hookToken),
      {
        sid: currentCtx.sessionId,
        att: attId,
        tool_use_id: callId,
        argv: decision.argv,
      },
      deadlineMs,
    );
    if (resp && resp.status === 200 && typeof resp.body.ticket === "string" && ev.input) {
      authorizedCalls.set(callId, (decision.argv[0] ?? "").toLowerCase());
      ev.input.command = buildTicketedCommand(callyardBin, resp.body.ticket, decision.argv);
      return undefined;
    }
    return {
      block: true,
      reason: `callyard: broker denied call authorization (${String(resp?.body.error ?? "unavailable")})`,
    };
  });

  // Outgoing Callyard tool-call completion correlation (`A-M7`, `Opus L6`, `Astra R8-M1`).
  pi.on("tool_result", async (rawEv: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (!attId || !hookToken || !runtimeSidMatches(currentCtx.sessionId, rctx)) return;
    const ev = (rawEv ?? {}) as { toolCallId?: string; isError?: boolean };
    const callId = typeof ev.toolCallId === "string" ? ev.toolCallId.trim() : "";
    if (!callId || !authorizedCalls.has(callId)) {
      return;
    }
    const verb = authorizedCalls.get(callId) ?? "";
    authorizedCalls.delete(callId);
    if (!ev.isError && (verb === "leave" || verb === "cya")) {
      isJoinedKnown = false;
      wasExplicitlyUnjoined = true;
      currentMembershipEpoch = 0;
      lastSyncedCompactionEpoch = 0;
      pendingGuidance = null;
      pendingLocalGuidance = false;
      pendingResumeScan = null;
      activeLocalLedger = null;
      deferredGuidedWatermark = null;
      pendingCompactionMarkers = [];
      locallyGuidedMarkers.clear();
      unackedRecordedMarkers.clear();
      markerEndOffsetByMarker.clear();
      if (currentCtx.sessionId) {
        clearLocalGuidanceOffset(sockPath, currentCtx.sessionId);
        pendingCompactionsBySid.delete(currentCtx.sessionId);
        locallyGuidedBySid.delete(currentCtx.sessionId);
        pendingLocalAckBySid.delete(currentCtx.sessionId);
        deliveredGuidanceBySid.delete(currentCtx.sessionId);
        ackedGuidanceBySid.delete(currentCtx.sessionId);
        markerEndOffsetsBySid.delete(currentCtx.sessionId);
        pendingResumeScanBySid.delete(currentCtx.sessionId);
        lastMembershipEpochBySid.delete(currentCtx.sessionId);
      }
    }
    await udsJsonRequest(
      sockPath,
      "POST",
      "/report-state",
      authHeadersFor(hookToken),
      {
        sid: currentCtx.sessionId,
        att: attId,
        state: "working",
        tool_use_id: callId,
        tool_outcome: ev.isError ? "error" : "ok",
      },
      deadlineMs,
    );
  });

  // Correlate native incoming `callyard-mail` custom messages (confirming async `sendMessage`
  // enqueue per `Astra H9` and marking observed strictly on HTTP 200 `matched: true` per `Astra M1`).
  pi.on("message_start", async (rawEv: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (currentCtx.sessionId && !runtimeSidMatches(currentCtx.sessionId, rctx)) return;
    const ev = (rawEv ?? {}) as {
      message?: {
        role?: string;
        customType?: string;
        content?: unknown;
        details?: Record<string, unknown>;
      };
    };
    const role = typeof ev.message?.role === "string" ? ev.message.role : "";
    const customType =
      typeof ev.message?.customType === "string" ? ev.message.customType : null;
    const rawContent = ev.message?.content;
    const content =
      typeof rawContent === "string"
        ? rawContent
        : Array.isArray(rawContent)
          ? rawContent
              .map((b: unknown) =>
                b && typeof b === "object" && typeof (b as { text?: unknown }).text === "string"
                  ? String((b as { text: string }).text)
                  : "",
              )
              .join("")
          : "";
    const matched = extractIncomingEnvelope(role, customType, content);
    const detailsDeliveryId =
      typeof ev.message?.details?.deliveryId === "string" ? ev.message.details.deliveryId : null;
    if (role.toLowerCase() === "custom" && customType === "callyard-mail") {
      confirmNativeEnqueue(detailsDeliveryId, matched?.envelopeSha256 ?? null);
    }
    if (!attId || !hookToken || !matched) return;
    if (observedShortIds.has(matched.shortId)) return;
    const r = await udsJsonRequest(
      sockPath,
      "POST",
      "/observe-prompt",
      authHeadersFor(hookToken),
      {
        sid: currentCtx.sessionId,
        att: attId,
        short_id: matched.shortId,
        envelope_sha256: matched.envelopeSha256,
        native_corr_id: `pi-msg-${Date.now()}`,
      },
      deadlineMs,
    );
    if (r && r.status === 200 && r.body.matched === true) {
      observedShortIds.add(matched.shortId);
    }
  });

  // Post-compaction guidance splicing strictly BEFORE Mail #1 (zero system-prompt edit, `A-H4`,
  // `O-H8`, `Opus H5`, `Astra H4`, `Astra H9`):
  // - Strips display-only `callyard-cmd` / `callyard-notice` entries so they NEVER enter model context.
  // - Confirms any pending native `callyard-mail` enqueue waiters visible in `ev.messages`.
  // - Even if `/record-compaction` transiently fails, still splices `STANDING_GUIDANCE` before Mail #1!
  pi.on("context", async (rawEv: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const myGen = sessionGen;
    const boundSid = currentCtx.sessionId;
    const boundAtt = attId;
    const boundToken = hookToken;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (boundSid && !runtimeSidMatches(boundSid, rctx)) return undefined;
    const ev = (rawEv ?? {}) as { messages?: unknown[] };
    const rawMessages = Array.isArray(ev.messages) ? ev.messages : null;

    if (rawMessages) {
      for (const m of rawMessages) {
        if (!m || typeof m !== "object") continue;
        const rec = m as {
          role?: unknown;
          customType?: unknown;
          details?: Record<string, unknown>;
        };
        if (
          typeof rec.role === "string" &&
          rec.role.toLowerCase() === "custom" &&
          rec.customType === "callyard-mail"
        ) {
          const dlv = typeof rec.details?.deliveryId === "string" ? rec.details.deliveryId : null;
          const sha =
            typeof rec.details?.envelopeSha256 === "string" ? rec.details.envelopeSha256 : null;
          confirmNativeEnqueue(dlv, sha);
        }
      }
    }

    // Exclude display-only `callyard-cmd` and `callyard-notice` entries from model context (`Astra H9`).
    let strippedAny = false;
    const baseMessages = rawMessages
      ? rawMessages.filter((m) => {
          if (m && typeof m === "object") {
            const rec = m as { role?: unknown; customType?: unknown };
            if (
              typeof rec.role === "string" &&
              rec.role.toLowerCase() === "custom" &&
              (rec.customType === "callyard-cmd" || rec.customType === "callyard-notice")
            ) {
              strippedAny = true;
              return false;
            }
          }
          return true;
        })
      : null;

    if (
      pendingResumeScan &&
      pendingResumeScan.gen === myGen &&
      pendingResumeScan.sid === boundSid
    ) {
      const contBudget = Math.min(deadlineMs - 55, performance.now() + 25);
      if (contBudget > performance.now()) {
        const cont = scanLatestCompactionFromTail(
          pendingResumeScan.file,
          contBudget,
          pendingResumeScan.checkpoint,
        );
        applyResumeTailScanResult(myGen, boundSid, pendingResumeScan.file, cont);
      }
    } else if (
      pendingRescanNeeded &&
      pendingRescanNeeded.gen === myGen &&
      pendingRescanNeeded.sid === boundSid
    ) {
      const retryBudget = Math.min(deadlineMs - 55, performance.now() + 25);
      if (retryBudget > performance.now()) {
        const cont = scanLatestCompactionFromTail(pendingRescanNeeded.file, retryBudget);
        applyResumeTailScanResult(myGen, boundSid, pendingRescanNeeded.file, cont);
      }
    }

    if (boundAtt && boundToken) {
      await flushPendingCompactions(myGen, boundSid, boundAtt, boundToken, deadlineMs);
      if (myGen !== sessionGen) {
        return strippedAny && baseMessages ? { messages: baseMessages } : undefined;
      }

      if (pendingGuidance && pendingGuidance.gen !== myGen) {
        pendingGuidance = null;
      }
      // Drop any cached `pendingGuidance` whose `(membershipEpoch, epoch)` was already locally
      // delivered (e.g. Mail #1 spliced guidance while `/guidance-ack` failed and was just retried
      // by `flushPendingCompactions`, `Astra R7-H3`).
      if (
        pendingGuidance &&
        isGuidanceLocallyDelivered(
          boundSid,
          pendingGuidance.membershipEpoch || currentMembershipEpoch,
          pendingGuidance.epoch,
        )
      ) {
        pendingGuidance = null;
        pendingLocalGuidance = false;
      }
      if (!pendingGuidance) {
        const chkSnap = getTranscriptSnapshot(currentCtx.sessionFile);
        const chkEffSize = chkSnap
          ? effectiveBrokerTranscriptSize(sockPath, boundSid, chkSnap)
          : undefined;
        const chkQs =
          `sid=${encodeURIComponent(boundSid)}&att=${encodeURIComponent(boundAtt)}` +
          (chkSnap && chkEffSize !== undefined
            ? `&transcript_gen=${encodeURIComponent(chkSnap.transcriptGen)}&transcript_size=${chkEffSize}`
            : "");
        const check = await udsJsonRequest(
          sockPath,
          "GET",
          `/guidance-check?${chkQs}`,
          authHeadersFor(boundToken),
          undefined,
          deadlineMs,
        );
        if (myGen !== sessionGen) {
          return strippedAny && baseMessages ? { messages: baseMessages } : undefined;
        }
        if (check && check.status === 200) {
          if (chkSnap && chkEffSize !== undefined) {
            clearPendingBrokerShrink(sockPath, boundSid, chkSnap.transcriptGen, chkEffSize);
          }
          if (typeof check.body.joined === "boolean") {
            isJoinedKnown = check.body.joined;
            if (!check.body.joined) {
              wasExplicitlyUnjoined = true;
              currentMembershipEpoch = 0;
              pendingLocalGuidance = false;
            }
          } else if (Number(check.body.compaction_epoch ?? 0) > 0) {
            isJoinedKnown = true;
          }
          const chkMemEpoch = Number(check.body.membership_epoch ?? 0);
          if (chkMemEpoch > 0) {
            syncMembershipEpoch(myGen, boundSid, chkMemEpoch);
          }
          const chkCompEpoch = Number(check.body.compaction_epoch ?? 0);
          const effMem = chkMemEpoch || currentMembershipEpoch;
          if (effMem > 0 && chkMemEpoch <= 0) {
            reconcileLocalGuidanceLedger(myGen, boundSid, effMem);
          }
          // Flush any deferred local ack from process-wide state now that authoritative
          // `membership_epoch` is known (`Astra R5-H3`, `Astra R5-H4`, `Astra R7-H2`, `Astra R8-H3`).
          let alreadyLocallyAcked = isGuidanceLocallyDelivered(boundSid, effMem, chkCompEpoch);
          // Reconcile ambiguous lost `/record-compaction` replies (`Astra R12-H4`): when
          // `/guidance-check` reports the exact `compaction_marker` that Mail #1 ALREADY locally
          // guided, mark it recorded + delivered and emit ONE `/guidance-ack` instead of repeating!
          const chkMarker =
            typeof check.body.compaction_marker === "string"
              ? check.body.compaction_marker.trim()
              : "";
          if (
            chkMarker &&
            chkCompEpoch > 0 &&
            (locallyGuidedMarkers.has(chkMarker) ||
              locallyGuidedBySid.get(boundSid)?.has(chkMarker) === true)
          ) {
            locallyGuidedMarkers.delete(chkMarker);
            locallyGuidedBySid.get(boundSid)?.delete(chkMarker);
            const pIdx = pendingCompactionMarkers.indexOf(chkMarker);
            if (pIdx >= 0) pendingCompactionMarkers.splice(pIdx, 1);
            if (effMem > 0) recordedTailMarkers.add(`${boundSid}:${effMem}:${chkMarker}`);
            markGuidanceLocallyDelivered(boundSid, effMem, chkCompEpoch);
            alreadyLocallyAcked = true;
            if (effMem > 0 && isGuidanceAcked(boundSid, effMem, chkCompEpoch)) {
              clearPendingAckIfCovered(boundSid, chkCompEpoch, effMem);
            } else if (effMem > 0 && performance.now() < deadlineMs) {
              const ackR = await udsJsonRequest(
                sockPath,
                "POST",
                "/guidance-ack",
                authHeadersFor(boundToken),
                {
                  sid: boundSid,
                  att: boundAtt,
                  epoch: chkCompEpoch,
                  membership_epoch: effMem,
                  compaction_marker: chkMarker,
                },
                deadlineMs,
              );
              if (ackR && ackR.status === 200) {
                markGuidanceAcked(boundSid, effMem, chkCompEpoch);
                clearPendingAckIfCovered(boundSid, chkCompEpoch, effMem);
              } else {
                recordPendingAck(boundSid, chkCompEpoch, effMem, chkMarker);
              }
              if (myGen !== sessionGen || currentCtx.sessionId !== boundSid) {
                return strippedAny && baseMessages ? { messages: baseMessages } : undefined;
              }
            } else {
              recordPendingAck(boundSid, chkCompEpoch, effMem, chkMarker);
            }
          }
          const sharedPendingAck = pendingLocalAckBySid.get(boundSid);
          if (sharedPendingAck && sharedPendingAck.epoch > 0) {
            const targetEpoch = sharedPendingAck.epoch;
            const ackMem = sharedPendingAck.membershipEpoch || effMem;
            if (ackMem > 0 && effMem > 0 && ackMem < effMem) {
              pendingLocalAckBySid.delete(boundSid);
            } else if (ackMem > 0 && isGuidanceAcked(boundSid, ackMem, targetEpoch)) {
              clearPendingAckIfCovered(boundSid, targetEpoch, ackMem);
            } else if (ackMem > 0 && performance.now() < deadlineMs) {
              const ackR = await udsJsonRequest(
                sockPath,
                "POST",
                "/guidance-ack",
                authHeadersFor(boundToken),
                {
                  sid: boundSid,
                  att: boundAtt,
                  epoch: targetEpoch,
                  membership_epoch: ackMem,
                  ...(sharedPendingAck.compactionMarker
                    ? { compaction_marker: sharedPendingAck.compactionMarker }
                    : {}),
                },
                deadlineMs,
              );
              if (ackR && ackR.status === 200) {
                markGuidanceAcked(boundSid, ackMem, targetEpoch);
                clearPendingAckIfCovered(boundSid, targetEpoch, ackMem);
              }
              if (myGen !== sessionGen || currentCtx.sessionId !== boundSid) {
                return strippedAny && baseMessages ? { messages: baseMessages } : undefined;
              }
              if (ackR && ackR.status === 200 && targetEpoch >= chkCompEpoch && ackMem === effMem) {
                alreadyLocallyAcked = true;
              }
            }
          }
          if (check.body.restore_guidance === true && !alreadyLocallyAcked) {
            pendingGuidance = {
              gen: myGen,
              epoch: chkCompEpoch,
              membershipEpoch: effMem,
              text:
                typeof check.body.guidance_text === "string"
                  ? check.body.guidance_text
                  : STANDING_GUIDANCE,
              ...(chkMarker ? { marker: chkMarker } : {}),
            };
            pendingLocalGuidance = false;
          } else if (
            pendingCompactionMarkers.length === 0 &&
            !(
              pendingResumeScan &&
              pendingResumeScan.gen === myGen &&
              pendingResumeScan.sid === boundSid
            ) &&
            !(
              pendingRescanNeeded &&
              pendingRescanNeeded.gen === myGen &&
              pendingRescanNeeded.sid === boundSid
            )
          ) {
            // Broker explicitly confirmed no guidance is due (or we just reconciled our local delivery).
            pendingLocalGuidance = false;
          }
        }
      }
    }

    // Fail-safe local guidance restoration (`Astra H2`, `Astra H4`, `Astra H5`, `Astra M1`,
    // `Astra R11-H1`, `Astra R11-H2`, `Astra R13-H1`, `Astra R13-H3`): evaluate the exact
    // unscanned frontier of `pendingResumeScan` against transcript- & membership-bound coverage so
    // an ordinary append scanned cleanly above the watermark NEVER re-arms fallback, while any
    // newly appended compaction or replaced transcript ALWAYS receives guidance!
    const hasActivePendingScan =
      pendingResumeScan !== null &&
      pendingResumeScan.gen === myGen &&
      pendingResumeScan.sid === boundSid;
    const scanCurGen = hasActivePendingScan ? getTranscriptGen(pendingResumeScan!.file) : null;
    const scanFrontier = hasActivePendingScan
      ? checkpointUnscannedFrontier(pendingResumeScan!.checkpoint)
      : 0;
    const scanWm = hasActivePendingScan ? pendingResumeScan!.guidedWatermark : null;
    const scanCoveredByWm =
      hasActivePendingScan &&
      scanCurGen !== null &&
      ((scanWm !== null &&
        scanWm.transcriptGen === scanCurGen &&
        (currentMembershipEpoch <= 0 ||
          scanWm.membershipEpoch === 0 ||
          scanWm.membershipEpoch === currentMembershipEpoch) &&
        scanFrontier <= scanWm.offset) ||
        (activeLocalLedger !== null &&
          currentMembershipEpoch > 0 &&
          (activeLocalLedger.membershipEpoch === 0 ||
            activeLocalLedger.membershipEpoch === currentMembershipEpoch) &&
          activeLocalLedger.transcriptGen === scanCurGen &&
          activeLocalLedger.guidedThroughOffset > 0 &&
          scanFrontier <= activeLocalLedger.guidedThroughOffset));
    const hasPendingRescan =
      pendingRescanNeeded !== null &&
      pendingRescanNeeded.gen === myGen &&
      pendingRescanNeeded.sid === boundSid;
    const needsPendingScanFallback = (hasActivePendingScan && !scanCoveredByWm) || hasPendingRescan;
    let usingLocalFallback = false;
    let toInject = pendingGuidance && pendingGuidance.gen === myGen ? pendingGuidance : null;
    if (!toInject && (pendingLocalGuidance || needsPendingScanFallback) && isJoinedKnown) {
      const localEp =
        pendingCompactionMarkers.length === 0 && !hasActivePendingScan && !hasPendingRescan
          ? lastSyncedCompactionEpoch
          : 0;
      if (localEp === 0 || !isGuidanceLocallyDelivered(boundSid, currentMembershipEpoch, localEp)) {
        toInject = {
          gen: myGen,
          epoch: localEp,
          membershipEpoch: currentMembershipEpoch,
          text: STANDING_GUIDANCE,
        };
        usingLocalFallback = true;
      } else {
        pendingLocalGuidance = false;
      }
    }

    if (!toInject || !baseMessages) {
      return strippedAny && baseMessages ? { messages: baseMessages } : undefined;
    }

    // Reconcile ALL currently-queued pending compaction markers AND any active resumable tail scan
    // on BOTH local fallback AND broker-directed guidance splices (`Astra R9-H2`, `Opus R9 L3`,
    // `Astra R11-H1`, `Astra R13-H3` Path B, `Opus R13-L4`) and persist both watermark offset and
    // known marker coverage durably to the `0600` local ledger!
    const spliceMem = toInject.membershipEpoch || currentMembershipEpoch;
    const spliceSnap = getTranscriptSnapshot(currentCtx.sessionFile);
    const curTranscriptGen = spliceSnap?.transcriptGen ?? null;
    const curTranscriptSize = spliceSnap?.transcriptSize;
    const coveredMarkersSet = new Set<string>(pendingCompactionMarkers);
    for (const mk of unackedRecordedMarkers) {
      coveredMarkersSet.add(mk);
    }
    if (toInject.marker) {
      coveredMarkersSet.add(toInject.marker);
    }
    const coveredMarkers = Array.from(coveredMarkersSet);
    if (usingLocalFallback) {
      pendingLocalGuidance = false;
    } else {
      pendingGuidance = null;
      pendingLocalGuidance = false;
    }
    let guidedThroughOffset = 0;
    for (const mk of coveredMarkers) {
      locallyGuidedMarkers.add(mk);
      unackedRecordedMarkers.delete(mk);
      const entry = markerEndOffsetByMarker.get(mk);
      if (entry && curTranscriptGen && entry.transcriptGen === curTranscriptGen && entry.offset > guidedThroughOffset) {
        guidedThroughOffset = entry.offset;
      }
    }
    if (hasActivePendingScan && pendingResumeScan) {
      const scanGen = pendingResumeScan.checkpoint.transcriptGen;
      if (curTranscriptGen && scanGen && scanGen === curTranscriptGen) {
        const scanOff = pendingResumeScan.checkpoint.fileSize;
        if (scanOff > guidedThroughOffset) guidedThroughOffset = scanOff;
        pendingResumeScan.guidedWatermark = {
          membershipEpoch: spliceMem,
          transcriptGen: curTranscriptGen,
          offset: guidedThroughOffset,
        };
      } else {
        // Transcript replaced while scan was pending (`Astra R16-H2`): never carry old fileSize!
        pendingResumeScan = null;
        if (boundSid) pendingResumeScanBySid.delete(boundSid);
      }
    }
    if (currentCtx.sessionFile && (guidedThroughOffset > 0 || coveredMarkers.length > 0)) {
      recordLocalGuidanceCoverage(
        sockPath,
        boundSid,
        currentCtx.sessionFile,
        spliceMem,
        guidedThroughOffset,
        coveredMarkers,
        curTranscriptGen,
      );
      activeLocalLedger = getLocalGuidanceEntry(sockPath, boundSid, currentCtx.sessionFile);
    }

    const spliced = [...baseMessages];
    const insertAt = findFirstCallyardMailIndex(spliced);
    spliced.splice(insertAt, 0, {
      role: "custom",
      customType: "callyard-guidance",
      content: toInject.text,
      display: false,
      timestamp: Date.now(),
    });
    if (toInject.epoch > 0) {
      markGuidanceLocallyDelivered(boundSid, spliceMem, toInject.epoch);
    }
    const singleCoveredMarker =
      toInject.epoch <= 0 && coveredMarkers.length === 1 ? coveredMarkers[0] : undefined;
    // Post `/guidance-ack` strictly AFTER splice within the SAME monotonic deadline (`O-H8`, `A-H5`),
    // REQUIRING positive `membership_epoch` (`Astra R5-H3`) and persisting transcript-bound
    // `(guided_through_offset, transcript_gen)` to broker SQLite (`Astra R12-H1`, `Astra R13-H2`)!
    if (
      boundAtt &&
      boundToken &&
      (toInject.epoch > 0 || (guidedThroughOffset > 0 && curTranscriptGen !== null) || singleCoveredMarker)
    ) {
      const ackMem = spliceMem;
      if (ackMem > 0) {
        if (toInject.epoch <= 0 || !isGuidanceAcked(boundSid, ackMem, toInject.epoch)) {
          const ackR = await udsJsonRequest(
            sockPath,
            "POST",
            "/guidance-ack",
            authHeadersFor(boundToken),
            {
              sid: boundSid,
              att: boundAtt,
              epoch: toInject.epoch,
              membership_epoch: ackMem,
              ...(singleCoveredMarker ? { compaction_marker: singleCoveredMarker } : {}),
              ...(guidedThroughOffset > 0 && curTranscriptGen
                ? {
                    guided_through_offset: guidedThroughOffset,
                    transcript_gen: curTranscriptGen,
                    ...(curTranscriptSize !== undefined
                      ? { transcript_size: curTranscriptSize }
                      : {}),
                  }
                : curTranscriptGen && curTranscriptSize !== undefined
                  ? {
                      transcript_gen: curTranscriptGen,
                      transcript_size: curTranscriptSize,
                    }
                  : {}),
            },
            deadlineMs,
          );
          if (toInject.epoch > 0) {
            if (!ackR || ackR.status !== 200) {
              recordPendingAck(boundSid, toInject.epoch, ackMem);
            } else {
              markGuidanceAcked(boundSid, ackMem, toInject.epoch);
              clearPendingAckIfCovered(boundSid, toInject.epoch, ackMem);
            }
          } else if (ackR && ackR.status === 200 && singleCoveredMarker) {
            const ackedDel = Number(ackR.body.guidance_delivered_epoch ?? 0);
            if (ackedDel > 0) {
              markGuidanceLocallyDelivered(boundSid, ackMem, ackedDel);
              markGuidanceAcked(boundSid, ackMem, ackedDel);
              clearPendingAckIfCovered(boundSid, ackedDel, ackMem);
            }
          }
        }
      } else if (toInject.epoch > 0) {
        recordPendingAck(boundSid, toInject.epoch, 0);
      }
    }
    return { messages: spliced };
  });

  pi.on("session_compact", async (_rawEv?: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (currentCtx.sessionId && !runtimeSidMatches(currentCtx.sessionId, rctx)) return;
    const myGen = sessionGen;
    const sid = currentCtx.sessionId;
    const sfile = currentCtx.sessionFile;
    pendingResumeScan = null;
    if (sid) pendingResumeScanBySid.delete(sid);
    // Unify compaction identity with restart tail recovery, handling >512 KiB compaction records
    // and resumable deadlines WITHOUT synthesizing a divergent timestamp marker that would create
    // a second broker epoch on cold restart (`Astra R8-H2`, `Astra R11-H2`)!
    const scan = scanLatestCompactionFromTail(
      sfile,
      Math.min(deadlineMs - 70, performance.now() + 30),
    );
    if (scan.incompleteKind === "deadline" && sfile && scan.checkpoint) {
      pendingResumeScan = {
        gen: myGen,
        sid,
        file: sfile,
        checkpoint: scan.checkpoint,
        guidedWatermark: null,
      };
      pendingLocalGuidance = true;
      return;
    }
    const curCompactGen = getTranscriptGen(sfile);
    const compactScanGen = scan.transcriptGen ?? scan.checkpoint?.transcriptGen ?? null;
    if (compactScanGen && curCompactGen && compactScanGen !== curCompactGen) {
      // Transcript replaced mid-`session_compact` scan (`Astra R19-H3`): rescan replacement
      // before deduplicating against stale markers from the old fd!
      applyResumeTailScanResult(myGen, sid, sfile, scan, null);
      if (!attId || !hookToken) return;
      await flushPendingCompactions(myGen, sid, attId, hookToken, deadlineMs);
      return;
    }
    if (scan.incompleteKind === "corrupt" && scan.sawCandidate) {
      const incMarker = `pi-tail-incomplete:${scan.candidateOffset ?? 0}:${scan.candidateEndOffset ?? scan.candidateLen ?? 0}`;
      const incKey =
        currentMembershipEpoch > 0
          ? `${sid}:${currentMembershipEpoch}:${incMarker}`
          : "";
      const curIncGen = getTranscriptGen(sfile);
      const incScanGen = scan.transcriptGen ?? curIncGen;
      if (
        typeof scan.candidateEndOffset === "number" &&
        scan.candidateEndOffset > 0 &&
        incScanGen &&
        (!curIncGen || incScanGen === curIncGen)
      ) {
        markerEndOffsetByMarker.set(incMarker, {
          offset: scan.candidateEndOffset,
          transcriptGen: incScanGen,
        });
      }
      if (
        (!incKey || !recordedTailMarkers.has(incKey)) &&
        !pendingCompactionMarkers.includes(incMarker)
      ) {
        if (incKey) activeSessionTailMarkers.add(incKey);
        pendingCompactionMarkers.push(incMarker);
      }
      pendingLocalGuidance = true;
      if (!attId || !hookToken) return;
      await flushPendingCompactions(myGen, sid, attId, hookToken, deadlineMs);
      return;
    }
    const tailMarker = scan.incomplete ? null : scan.marker;
    const tailKey =
      tailMarker && currentMembershipEpoch > 0
        ? `${sid}:${currentMembershipEpoch}:${tailMarker}`
        : "";
    if (
      !scan.incomplete &&
      tailMarker &&
      tailKey &&
      (recordedTailMarkers.has(tailKey) || activeSessionTailMarkers.has(tailKey))
    ) {
      return;
    }
    const marker =
      tailMarker ?? `pi-compact-${sid || "anon"}-${Date.now()}-${++compactSeq}`;
    if (tailMarker) {
      if (tailKey) activeSessionTailMarkers.add(tailKey);
      const curGen = getTranscriptGen(sfile);
      const scanGen = scan.transcriptGen ?? curGen;
      if (
        typeof scan.candidateEndOffset === "number" &&
        scan.candidateEndOffset > 0 &&
        scanGen &&
        (!curGen || scanGen === curGen)
      ) {
        markerEndOffsetByMarker.set(tailMarker, {
          offset: scan.candidateEndOffset,
          transcriptGen: scanGen,
        });
      }
    }
    pendingCompactionMarkers.push(marker);
    pendingLocalGuidance = true;
    if (!attId || !hookToken) return;
    await flushPendingCompactions(myGen, sid, attId, hookToken, deadlineMs);
  });

  pi.on("agent_start", async (_rawEv?: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (!attId || !hookToken || !runtimeSidMatches(currentCtx.sessionId, rctx)) return;
    await udsJsonRequest(
      sockPath,
      "POST",
      "/report-state",
      authHeadersFor(hookToken),
      {
        sid: currentCtx.sessionId,
        att: attId,
        state: "working",
      },
      deadlineMs,
    );
  });

  pi.on("agent_end", async (_rawEv?: unknown, rawCtx?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const rctx = (rawCtx ?? undefined) as PiRuntimeContext | undefined;
    if (!attId || !hookToken || !runtimeSidMatches(currentCtx.sessionId, rctx)) return;
    await udsJsonRequest(
      sockPath,
      "POST",
      "/report-state",
      authHeadersFor(hookToken),
      {
        sid: currentCtx.sessionId,
        att: attId,
        state: "idle",
      },
      deadlineMs,
    );
  });

  pi.on("session_start", async (rawEv: unknown, rawCtx: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    // Synchronous generation fence BEFORE any await (`A-H8`).
    const myGen = ++sessionGen;
    const oldSid = currentCtx.sessionId;
    const oldAtt = attId;
    const oldToken = hookToken;
    const oldObserverId = observerId;
    const oldObserverToken = observerToken;
    const oldStream = activeStreamReq;

    cancelAllEnqueueWaiters();
    activeStreamReq = null;
    if (oldStream) {
      try {
        oldStream.destroy();
      } catch {
        // ignore
      }
    }
    // Snapshot any unsynced compaction markers / deferred acks for `oldSid` BEFORE switching so
    // switching away and returning to `oldSid` NEVER loses unrecorded compactions (`Astra R7-H1`, `Opus F2`).
    saveActiveSessionCompactionState(oldSid);

    attId = "";
    hookToken = "";
    observerId = "";
    observerToken = "";
    isJoinedKnown = false;
    currentMembershipEpoch = 0;
    pendingGuidance = null;
    pendingCompactionMarkers = [];
    pendingLocalGuidance = false;
    pendingResumeScan = null;
    activeLocalLedger = null;
    deferredGuidedWatermark = null;
    lastSyncedCompactionEpoch = 0;
    locallyGuidedMarkers.clear();
    unackedRecordedMarkers.clear();
    markerEndOffsetByMarker.clear();
    activeSessionTailMarkers.clear();
    authorizedCalls.clear();
    observedShortIds.clear();

    const ev = (rawEv ?? {}) as { reason?: string; previousSessionFile?: string };
    const ctx = (rawCtx ?? {}) as PiRuntimeContext;
    if (ctx.ui?.notify) {
      lastUiNotify = ctx.ui.notify;
    }
    if (ctx.sessionManager) {
      latestSessionManager = ctx.sessionManager;
    }
    const sid = ctx.sessionManager?.getSessionId?.() ?? "";
    const sfile = ctx.sessionManager?.getSessionFile?.() ?? null;
    const hdr = readSessionHeader(sfile);
    currentCtx = {
      sessionId: sid,
      sessionFile: sfile,
      previousSessionFile:
        typeof ev.previousSessionFile === "string" ? ev.previousSessionFile : null,
      headerParentSession: hdr.parentSession,
      mode: typeof ctx.mode === "string" ? ctx.mode : null,
      hasUI: ctx.hasUI === true,
      reason: typeof ev.reason === "string" ? ev.reason : null,
    };
    const nextCtxSnapshot = { ...currentCtx };

    // Restore any preserved unsynced markers / deferred acks for `sid` (when switching back or
    // reloading), AND rebuild any unrecorded persisted tail compaction marker whenever this is NOT
    // a brand-new `"new"` / `"fork"` session (covering `"startup"`, `"resume"`, `"reload"`, and
    // omitted `reason`, `Astra R5-H4`, `Opus R6-L2`).
    const isFreshSession = nextCtxSnapshot.reason === "new" || nextCtxSnapshot.reason === "fork";
    if (sid) {
      const savedMarkers = pendingCompactionsBySid.get(sid);
      if (savedMarkers && savedMarkers.length > 0) {
        for (const mk of savedMarkers) {
          if (!pendingCompactionMarkers.includes(mk)) {
            pendingCompactionMarkers.push(mk);
          }
        }
        pendingCompactionsBySid.delete(sid);
      }
      const savedGuided = locallyGuidedBySid.get(sid);
      if (savedGuided) {
        for (const mk of savedGuided) locallyGuidedMarkers.add(mk);
        locallyGuidedBySid.delete(sid);
      }
      const savedUnacked = unackedRecordedBySid.get(sid);
      if (savedUnacked) {
        for (const mk of savedUnacked) unackedRecordedMarkers.add(mk);
        unackedRecordedBySid.delete(sid);
      }
      const savedOffsets = markerEndOffsetsBySid.get(sid);
      if (savedOffsets) {
        for (const [k, v] of savedOffsets.entries()) markerEndOffsetByMarker.set(k, v);
        markerEndOffsetsBySid.delete(sid);
      }
    }
    if (!isFreshSession) {
      activeLocalLedger = sid && sfile ? getLocalGuidanceEntry(sockPath, sid, sfile) : null;
      const savedResume = sid ? pendingResumeScanBySid.get(sid) : undefined;
      if (savedResume && savedResume.file === sfile) {
        pendingResumeScanBySid.delete(sid);
        const scan = scanLatestCompactionFromTail(
          sfile,
          Math.min(deadlineMs - 70, performance.now() + 30),
          savedResume.checkpoint,
        );
        applyResumeTailScanResult(myGen, sid, sfile, scan, savedResume.guidedWatermark);
      } else {
        if (sid) pendingResumeScanBySid.delete(sid);
        const scan = scanLatestCompactionFromTail(
          sfile,
          Math.min(deadlineMs - 70, performance.now() + 30),
        );
        applyResumeTailScanResult(myGen, sid, sfile, scan);
      }
    } else {
      if (sid) {
        pendingResumeScanBySid.delete(sid);
        clearLocalGuidanceOffset(sockPath, sid);
      }
      if (pendingCompactionMarkers.some((mk) => !locallyGuidedMarkers.has(mk))) {
        pendingLocalGuidance = true;
      }
    }

    // Detach any prior secondary observer cleanly via `X-Callyard-Hook-Token` header (`Opus H1`, `Astra H1`).
    if (oldObserverId && oldObserverToken && oldSid !== sid) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/observer-end",
        authHeadersFor(oldObserverToken),
        { observer_id: oldObserverId },
        deadlineMs,
      );
      if (myGen !== sessionGen || stopped) return;
    }

    // Detach previous attachment cleanly on `/new` so attachment-based reclaim liveness passes (ADR-0010).
    if (oldSid && oldAtt && oldToken && oldSid !== sid) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/session-end",
        authHeadersFor(oldToken),
        { sid: oldSid, att: oldAtt, reason: nextCtxSnapshot.reason || "new" },
        deadlineMs,
      );
      if (myGen !== sessionGen || stopped) return;
    }

    if (!isPiInteractiveRoot(nextCtxSnapshot)) {
      return;
    }
    currentCwd = ctx.cwd || process.cwd();
    await registerAttachment(myGen, nextCtxSnapshot, currentCwd, deadlineMs, ctx.version, ctx.ui);
    if (myGen !== sessionGen || stopped) return;
    startStreamLoopForGeneration(myGen, nextCtxSnapshot, currentCwd);
  });

  pi.on("session_shutdown", async (rawEv?: unknown) => {
    const deadlineMs = performance.now() + HOOK_BUDGET_MS;
    const ev = (rawEv ?? {}) as { reason?: string };
    const endReason =
      typeof ev.reason === "string" && ev.reason.trim().length > 0
        ? ev.reason.trim()
        : "shutdown";
    // Persist unsynced compaction markers & deferred acks to process-wide state BEFORE disposing
    // this extension instance so real Pi 1.11.0 reloads/switches preserve them (`Astra R7-H1`, `Opus F2`).
    saveActiveSessionCompactionState(currentCtx.sessionId);
    stopped = true;
    sessionGen += 1;
    cancelAllEnqueueWaiters();
    if (activeStreamReq) {
      try {
        activeStreamReq.destroy();
      } catch {
        // ignore
      }
      activeStreamReq = null;
    }
    if (observerId && observerToken) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/observer-end",
        authHeadersFor(observerToken),
        { observer_id: observerId },
        deadlineMs,
      );
    }
    if (currentCtx.sessionId && attId && hookToken) {
      await udsJsonRequest(
        sockPath,
        "POST",
        "/session-end",
        authHeadersFor(hookToken),
        {
          sid: currentCtx.sessionId,
          att: attId,
          reason: endReason,
        },
        deadlineMs,
      );
    }
  });
}
