declare module "@opencode/plugin" {
  export interface OpenCodeSessionRecord {
    id?: string;
    parentID?: string | null;
    directory?: string;
    outcome?: string;
    time?: {
      created?: number;
      updated?: number;
      busy?: number;
      idle?: number;
    };
    fork?: {
      sessionID?: string | null;
    } | null;
    status?:
      | {
          type?: string;
          outcome?: string;
          time?: { updated?: number; created?: number };
        }
      | string;
  }

  export interface OpenCodeMessageRecord {
    id?: string;
    type?: string;
    role?: string;
    status?: string;
    summary?: string;
    outcome?: string;
    time?: { created?: number; updated?: number };
    text?: string;
    content?: string | Array<{ text?: string }>;
    parts?: Array<{ text?: string }>;
  }

  export interface OpenCodeCommandExecContext {
    sessionID?: string;
    sessionId?: string;
    arguments?: string;
    prompt?: { text?: string; [k: string]: unknown };
    delivery?: string;
    session?: OpenCodeSessionRecord;
  }

  export interface OpenCodeCommandEditor {
    add(command: {
      name: string;
      description: string;
      execute: (
        argOrPayload?: string | OpenCodeCommandExecContext,
        ctx?: OpenCodeCommandExecContext | unknown,
      ) => Promise<unknown> | unknown;
    }): void;
  }

  export interface OpenCodeToolEvent {
    id?: string;
    tool?: string;
    sessionID?: string;
    messageID?: string;
    args?: { command?: string; [k: string]: unknown };
    input?: { command?: string; [k: string]: unknown };
    status?: string;
  }

  export interface OpenCodeContextEvent {
    sessionID?: string;
    session?: OpenCodeSessionRecord;
    messages?: OpenCodeMessageRecord[];
  }

  export interface OpenCodeBusEvent {
    id?: string;
    type?: string;
    time?: number;
    data?: {
      sessionID?: string;
      text?: string;
      reason?: string;
      inputID?: string;
      [k: string]: unknown;
    };
  }

  export interface OpenCodePluginContext {
    location?: {
      directory?: string;
    };
    event?: {
      subscribe?: (opts?: {
        types?: string[];
      }) =>
        | AsyncIterable<OpenCodeBusEvent>
        | Promise<AsyncIterable<OpenCodeBusEvent>>
        | { unsubscribe?: () => void };
    };
    session?: {
      get?: (arg: { sessionID: string }) => Promise<
        OpenCodeSessionRecord | { data?: OpenCodeSessionRecord } | null
      >;
      list?: () => Promise<
        OpenCodeSessionRecord[] | { data?: OpenCodeSessionRecord[] } | null
      >;
      context?: (arg: { sessionID: string }) => Promise<
        OpenCodeMessageRecord[] | { data?: OpenCodeMessageRecord[] } | null
      >;
      messages?: (arg: { sessionID: string }) => Promise<
        OpenCodeMessageRecord[] | { data?: OpenCodeMessageRecord[] } | null
      >;
      synthetic?: (args: {
        sessionID: string;
        id?: string;
        text: string;
        description: string;
        delivery: "queue" | "immediate";
        resume: boolean;
      }) => Promise<{ id?: string; data?: { id?: string } } | null>;
      hook?: (
        event: "context" | "deleted" | "end" | string,
        handler: (ev: OpenCodeContextEvent) => Promise<void> | void,
      ) => void;
    };
    tool?: {
      hook?: (
        event: "execute.before" | "execute.after" | string,
        handler: (ev: OpenCodeToolEvent) => Promise<void> | void,
      ) => void;
    };
    command?: {
      transform?: (
        fn: (editor: OpenCodeCommandEditor) => void | Promise<void>,
      ) => Promise<void>;
    };
  }

  export interface OpenCodePluginSpec {
    id: string;
    setup: (ctx: OpenCodePluginContext) => Promise<void | (() => void)> | void | (() => void);
  }

  export const Plugin: {
    define: (spec: OpenCodePluginSpec) => OpenCodePluginSpec;
  };
}
