import type { JsonObject } from "./catalog";

export type LiveTool = {
  name: string;
  title?: string;
  description: string;
  inputSchema?: JsonObject;
  outputSchema?: JsonObject;
};

export type LiveCatalog = {
  tools: LiveTool[];
  protocol: string;
  durationMs: number;
  capturedAt: string;
};

export type GatewayHealth = {
  reachable: boolean;
  ready: boolean;
  status: number | null;
  message: string;
  capturedAt: string;
};

export type LiveCapabilities = {
  csrf: string;
  project: string | null;
  actor: string | null;
  benchmark: boolean;
};

export type LiveAuditRow = {
  key: string;
  source: "Gateway" | "Evaluator";
  timestamp: string;
  kind: string;
  tool: string;
  server: string;
  decision: string;
  fingerprint: string;
  eventId: string;
  policyAuditId: string;
  clientVersion: string;
  verdict: string;
  reasonCodes: string[];
  raw: JsonObject;
};

export type AuditSnapshot = {
  project: string;
  capturedAt: string;
  gateway: Source<LiveAuditRow[]>;
  evaluator: Source<LiveAuditRow[]>;
  integrity: { status: "valid" | "invalid" | "unavailable"; message: string };
};

export type Source<T> = { data: T } | { error: string };

export type QuarantineRecord = {
  id: string;
  tool: string;
  server: string;
  fingerprint: string;
  status: "pending" | "active";
  detail: Record<string, string>;
};

export type QuarantineSnapshot = { project: string; capturedAt: string; rows: QuarantineRecord[] };

export type LiveCall = {
  name: string;
  phase: "initialize" | "tools/call";
  status: "success" | "refused" | "tool-error" | "timeout" | "cancelled" | "transport-error";
  timestamp: string;
  durationMs: number;
  httpStatus?: number;
  rpcCode?: number;
  clientVersion?: string;
  message?: string;
  result?: JsonObject;
};

export type CallMode = "normal" | "security";
