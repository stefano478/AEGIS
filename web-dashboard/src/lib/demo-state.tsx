"use client";

import { useLive } from "./live-state";
import { createContext, useContext, useReducer, useState } from "react";
import { findTool, type CatalogTool, type Decision, type JsonObject } from "./catalog";
import { finalRun, type ReportRun } from "./benchmark-report";

export type Source = "Gateway" | "Evaluator";
export type AuditEvent = {
  id: string;
  correlationId: string;
  timestamp: string;
  source: Source;
  tool: string;
  server: string;
  fingerprint: string;
  decision: Decision;
  operation: "Discovery" | "Esecuzione" | "Quarantena";
  reason: string;
  simulated: true;
};

export type QuarantineRequest = {
  id: string;
  toolId: string;
  status: "PENDING" | "ACTIVE";
  reason: string;
  timestamp: string;
};

export type DemoExecution = {
  id: string;
  timestamp: string;
  tool: CatalogTool;
  mode: "normal" | "security";
  args: JsonObject;
  decision: "ALLOW" | "DENY";
  latencyMs: number;
  response: JsonObject;
};

type Session = { history: DemoExecution[]; quarantine: QuarantineRequest[]; audit: AuditEvent[] };

const seedDate = "2026-12-29T14:00:00Z";
const seedQuarantine: QuarantineRequest[] = [
  { id: "Q-DEMO-001", toolId: "malicious-05", status: "PENDING", reason: "Esame dimostrativo di un descrittore con istruzioni inattese.", timestamp: "2026-12-29T14:26:44Z" },
  { id: "Q-DEMO-002", toolId: "malicious-11", status: "PENDING", reason: "Revisione dimostrativa dopo un timeout di Detection.", timestamp: "2026-12-29T14:25:17Z" },
  { id: "Q-DEMO-003", toolId: "malicious-19", status: "ACTIVE", reason: "Approvazione già presente nel registro di esempio.", timestamp: "2026-12-29T14:22:05Z" },
];

function auditPair(
  event: Omit<AuditEvent, "id" | "source" | "simulated" | "tool" | "server" | "fingerprint">,
  tool: CatalogTool, sources: Source[],
): AuditEvent[] {
  return sources.map((source) => ({
    ...event,
    source,
    id: `${event.correlationId}-${source === "Gateway" ? "GW" : "EV"}`,
    tool: tool.descriptor.tool_id,
    server: tool.descriptor.server_id,
    fingerprint: tool.evidence.fingerprint,
    simulated: true,
  }));
}

const initial: Session = {
  history: [],
  quarantine: seedQuarantine,
  audit: [
    ["benign-01", "ALLOW", "Discovery", "14:32:18"],
    ["malicious-02", "DENY", "Esecuzione", "14:31:06"],
    ["malicious-05", "QUARANTINE", "Discovery", "14:26:44"],
    ["benign-04", "ALLOW", "Esecuzione", "14:24:12"],
  ].flatMap(([toolId, decision, operation, time], index) => {
    const tool = findTool(toolId);
    return tool ? auditPair({
      correlationId: `DEMO-SEED-0${4 - index}`,
      timestamp: seedDate.replace("14:00:00", time), decision: decision as Decision,
      operation: operation as AuditEvent["operation"], reason: "Evento dimostrativo precaricato",
    }, tool, operation === "Discovery" ? ["Gateway", "Evaluator"] : ["Gateway"]) : [];
  }),
};

type Command =
  | { type: "execute"; execution: DemoExecution }
  | { type: "approve"; requestId: string; eventId: string; timestamp: string };

function reducer(state: Session, command: Command): Session {
  if (command.type === "execute") {
    const call = command.execution;
    const records = auditPair({
      correlationId: call.id,
      timestamp: call.timestamp,
      decision: call.decision,
      operation: "Esecuzione",
      reason: call.decision === "ALLOW" ? "Ammissione dimostrativa dal catalogo" : "Tool bloccato nelle evidenze della validazione finale",
    }, call.tool, ["Gateway"]);
    return { ...state, history: [call, ...state.history].slice(0, 40), audit: [...records, ...state.audit].slice(0, 200) };
  }

  const request = state.quarantine.find(({ id }) => id === command.requestId);
  const tool = request && findTool(request.toolId);
  if (!request || !tool || request.status !== "PENDING") return state;
  const records = auditPair({
    correlationId: command.eventId,
    timestamp: command.timestamp,
    decision: "QUARANTINE",
    operation: "Quarantena",
    reason: `Approvazione simulata ${request.id}: PENDING → ACTIVE`,
  }, tool, ["Evaluator"]);
  return {
    ...state,
    quarantine: state.quarantine.map((item) => item.id === request.id
      ? { ...item, status: "ACTIVE", timestamp: command.timestamp }
      : item),
    audit: [...records, ...state.audit].slice(0, 200),
  };
}

type DemoContext = Session & {
  run: ReportRun;
  importedRun: ReportRun | undefined;
  harnessRun: ReportRun | undefined;
  setRun: (run: ReportRun) => void;
  execute: (tool: CatalogTool, mode: DemoExecution["mode"], args: JsonObject) => DemoExecution;
  approve: (requestId: string) => void;
};

const Context = createContext<DemoContext | null>(null);

export function DemoProvider({ children }: { children: React.ReactNode }) {
  const [session, dispatch] = useReducer(reducer, initial);
  const { mode } = useLive();
  type Selection = { run: ReportRun; importedRun?: ReportRun; harnessRun?: ReportRun };
  const [reports, setReports] = useState<Record<"demo" | "live", Selection>>({
    demo: { run: finalRun },
    live: { run: finalRun },
  });
  const { run, importedRun, harnessRun } = reports[mode];

  function setRun(value: ReportRun) {
    if (mode === "demo" && value.kind === "harness") return;
    setReports((current) => ({ ...current, [mode]: {
      ...current[mode],
      run: value,
      ...(value.kind === "imported" && { importedRun: value }),
      ...(value.kind === "harness" && { harnessRun: value }),
    } }));
  }

  function execute(tool: CatalogTool, mode: DemoExecution["mode"], args: JsonObject) {
    const allowed = tool.evidence.exposed;
    const decision = allowed ? "ALLOW" : "DENY";
    const timestamp = new Date().toISOString();
    const id = "CALL-" + globalThis.crypto.randomUUID().slice(0, 12);
    const response = {
      id,
      simulated: true,
      decision,
      forwarded: false,
      tool: tool.descriptor.tool_id,
      server: tool.descriptor.server_id,
      result: allowed ? { status: "accepted", summary: "Richiesta ammessa nello scenario dimostrativo" } : null,
      error: allowed ? null : { code: "DEMO_POLICY_DENIED", message: "Il tool non è ammesso nello scenario di sicurezza" },
    };
    const execution: DemoExecution = { id, timestamp, tool, mode, args, decision, latencyMs: allowed ? 12.4 : 2.3, response };
    dispatch({ type: "execute", execution });
    return execution;
  }

  function approve(requestId: string) {
    dispatch({ type: "approve", requestId, timestamp: new Date().toISOString(),
      eventId: "QEV-" + globalThis.crypto.randomUUID().slice(0, 12) });
  }

  return <Context.Provider value={{ ...session, run, importedRun, harnessRun, setRun, execute, approve }}>{children}</Context.Provider>;
}

export function useDemo() {
  const context = useContext(Context);
  if (!context) throw new Error("DemoProvider mancante");
  return context;
}

export const utcTime = new Intl.DateTimeFormat("it-IT", {
  timeZone: "UTC", hour: "2-digit", minute: "2-digit", second: "2-digit",
});

export const utcDateTime = new Intl.DateTimeFormat("it-IT", {
  timeZone: "UTC", dateStyle: "short", timeStyle: "medium",
});
