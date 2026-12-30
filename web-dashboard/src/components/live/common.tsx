"use client";

import { Radio, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { DecisionBadge } from "@/components/workbench/shared";
import { literal } from "@/lib/catalog";
import { liveStamp, useLive } from "@/lib/live-state";
import type { AuditSnapshot, LiveAuditRow } from "@/lib/live-types";

export function LiveMode() {
  const { mode, choose, connecting } = useLive();
  return <div className="live-mode-select segmented" role="group" aria-label="Modalità dati">
    <button aria-pressed={mode === "demo"} disabled={connecting && mode === "demo"} onClick={() => void choose("demo")}>Demo</button>
    <button aria-pressed={mode === "live"} disabled={connecting} onClick={() => void choose("live")}><Radio size={13} aria-hidden />Live</button>
  </div>;
}

export function LiveGate({ children }: { children: React.ReactNode }) {
  const { capabilities, connectionError, connecting, choose } = useLive();
  if (capabilities) return children;
  return <Card className="panel work-panel"><div className="work-body work-stack">
    {connecting ? <p className="work-notice" role="status">Attivazione della sessione live…</p> :
      <p className="work-error" role="alert">{connectionError || "Sessione live non disponibile."}</p>}
    {!connecting && <Button className="w-fit" variant="outline" onClick={() => void choose("live")}>Riprova attivazione live</Button>}
  </div></Card>;
}

export function Refresh({ refresh, loading, cancel }: { refresh: () => void; loading?: boolean; cancel?: () => void }) {
  if (loading && cancel) return <Button variant="outline" size="sm" onClick={cancel}>Annulla attesa</Button>;
  return <Button variant="outline" size="sm" onClick={refresh} disabled={loading}><RefreshCw size={14} /> Aggiorna</Button>;
}

export function RemoteNote({ loading, error, capturedAt }: { loading?: boolean; error?: string; capturedAt?: string }) {
  return <div className="live-note" aria-live="polite">
    {loading && <p>Acquisizione live in corso…</p>}
    {error && <p className="work-error" role="alert">{error}{capturedAt ? " È visibile l’ultima acquisizione riuscita." : ""}</p>}
    {capturedAt && <p>Acquisizione · {liveStamp(capturedAt)} UTC</p>}
  </div>;
}

export function RealDecision({ value }: { value: string }) {
  return value === "ALLOW" || value === "DENY" || value === "QUARANTINE"
    ? <DecisionBadge value={value} /> : <span className="panel-muted">{literal(value) || "n.d."}</span>;
}

export function auditRows(snapshot?: AuditSnapshot) {
  return [snapshot?.gateway, snapshot?.evaluator].flatMap((side) => side && "data" in side ? side.data : [])
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}

export function relatedAudit(row: LiveAuditRow, records: LiveAuditRow[]) {
  return records.filter((candidate) => row.source !== candidate.source &&
    (row.source === "Gateway" ? Boolean(row.policyAuditId && row.policyAuditId === candidate.eventId)
      : Boolean(row.eventId && row.eventId === candidate.policyAuditId)));
}
