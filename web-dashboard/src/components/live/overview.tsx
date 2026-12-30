"use client";

import { Activity, Radio, ScrollText, Archive, Box } from "lucide-react";
import { BenchmarkKpis, DecisionsPanel, LatencyPanel, SecurityFlow } from "@/components/dashboard-panels";
import { Card } from "@/components/ui/card";
import { Facts, Panel } from "@/components/workbench/shared";
import { useLive, useRemote, liveStamp } from "@/lib/live-state";
import type { AuditSnapshot, GatewayHealth, LiveCatalog, QuarantineSnapshot } from "@/lib/live-types";
import { Refresh } from "./common";

export function LiveOverview() {
  const { capabilities } = useLive();
  const status = useRemote<GatewayHealth>("health");
  const catalog = useRemote<LiveCatalog>("catalog");
  const audit = useRemote<AuditSnapshot>(capabilities?.project ? "audit" : null);
  const quarantine = useRemote<QuarantineSnapshot>(capabilities?.project ? "quarantine" : null);
  const gateway = audit.data?.gateway;
  const evaluator = audit.data?.evaluator;
  const auditCount = (gateway && "data" in gateway ? gateway.data.length : 0) +
    (evaluator && "data" in evaluator ? evaluator.data.length : 0);
  const auditAvailable = [gateway, evaluator].some((source) => source && "data" in source);
  const auditPartial = [gateway, evaluator].some((source) => source && "error" in source);
  const refresh = () => { status.refresh(); catalog.refresh(); audit.refresh(); quarantine.refresh(); };
  const cancel = () => { status.cancel(); catalog.cancel(); audit.cancel(); quarantine.cancel(); };
  const busy = status.loading || catalog.loading || (Boolean(capabilities?.project) && (audit.loading || quarantine.loading));
  const stats = [
    { title: "Gateway", value: status.loading ? "…" : status.data?.ready ? "Pronto" : status.data?.reachable ? "Non pronto" : "Non raggiunto", icon: Radio,
      note: status.error || status.data?.message || "Sonda /health" },
    { title: "Tool MCP", value: catalog.loading && !catalog.data ? "…" : catalog.data ? String(catalog.data.tools.length) : "n.d.", icon: Box,
      note: catalog.error ? (catalog.data ? "Catalogo precedente · " : "") + catalog.error : catalog.data?.protocol ?? "Acquisizione tools/list" },
    { title: "Eventi audit", value: auditAvailable ? String(auditCount) : audit.loading && capabilities?.project ? "…" : "n.d.", icon: ScrollText,
      note: audit.error || (audit.loading && capabilities?.project && !auditAvailable ? "Acquisizione audit in corso" : auditPartial ? "Acquisizione parziale" : capabilities?.project ? "Eventi nella finestra visualizzata" : "Progetto Compose non configurato") },
    { title: "Quarantena", value: quarantine.data ? String(quarantine.data.rows.length) : quarantine.loading && capabilities?.project ? "…" : "n.d.", icon: Archive,
      note: quarantine.error || (quarantine.data ? `${quarantine.data.rows.filter((row) => row.status === "pending").length} pending`
        : quarantine.loading && capabilities?.project ? "Acquisizione SQLite in corso" : capabilities?.project ? "Snapshot SQLite" : "Progetto Compose non configurato") },
  ];
  return (
    <>
      <div className="work-toolbar">
        <span className="live-prefix">Dati live · {capabilities?.project ?? "Gateway configurato"}</span>
        <Refresh loading={busy} refresh={refresh} cancel={cancel} />
      </div>
      <dl className="metrics-grid live-stats">{stats.map(({ title, value, icon: Icon, note }) =>
        <Card key={title} className="metric-card" data-tone="cyan">
          <dt>{title}</dt><dd className="metric-value">{value}</dd><dd className="metric-detail">{note}</dd>
          <span className="metric-icon" aria-hidden><Icon size={18} /></span>
        </Card>)}</dl>
      <Panel title="Ultima acquisizione" label="Live" description="Readiness misurata sul Gateway. Health individuale di Detection, Evaluator, OPA e backend non verificata.">
        <div className="work-body">
          <Facts rows={[
            { label: "Raggiungibilità Gateway", value: status.data ? status.data.reachable ? "Risposta ricevuta" : "Risposta non disponibile" : "n.d." },
            { label: "HTTP /health", value: status.data?.status ?? "n.d.", mono: true },
            { label: "Ultima sonda Gateway", value: status.data ? liveStamp(status.data.capturedAt) + " UTC" : "n.d." },
            { label: "Discovery MCP", value: catalog.data ? liveStamp(catalog.data.capturedAt) + " UTC" : "n.d." },
            { label: "Audit / Quarantena", value: [audit.data?.capturedAt, quarantine.data?.capturedAt].map((time) => time ? liveStamp(time) + " UTC" : "n.d.").join(" · ") },
          ]} />
        </div>
      </Panel>
      <div className="work-heading-row"><h2><Activity size={17} className="inline mr-2" aria-hidden />Risultati del benchmark</h2></div>
      <BenchmarkKpis />
      <div className="dashboard-grid"><DecisionsPanel /><LatencyPanel /></div>
      <SecurityFlow />
    </>
  );
}
