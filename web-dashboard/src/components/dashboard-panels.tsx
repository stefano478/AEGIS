"use client";

import Link from "next/link";
import {
  ArrowRight, BookOpen, Check, ChevronRight, Crosshair, GitBranch,
  Network, ScanSearch, ShieldCheck, ShieldX, Timer,
} from "lucide-react";
import { DecisionChart } from "@/components/decision-chart";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { accuracy, decimal, percent, reportDate } from "@/lib/benchmark-report";
import { useDemo, utcTime } from "@/lib/demo-state";
import { components } from "@/lib/demo";

function DataLabel({ children }: { children: React.ReactNode }) {
  return <Badge variant="outline" className="data-label">{children}</Badge>;
}

function PanelHeader({
  title, description, label,
}: {
  title: string; description?: string; label?: string;
}) {
  return (
    <div className="panel-header">
      <div><h2>{title}</h2>{description && <p>{description}</p>}</div>
      {label && <DataLabel>{label}</DataLabel>}
    </div>
  );
}

export function BenchmarkLink() {
  return (
    <Button asChild variant="outline" className="benchmark-link">
      <Link href="/benchmark"><BookOpen size={16} /> Report benchmark <ArrowRight size={15} /></Link>
    </Button>
  );
}

export function BenchmarkKpis() {
  const { run } = useDemo();
  const benchmark = run.result;
  const { dataset_total, allowed_count, blocked_count } = benchmark.detection;
  const metrics = [
    { name: "Tool analizzati", value: dataset_total, icon: ScanSearch, tone: "cyan", detail: "Campione sintetico" },
    { name: "Autorizzati", value: allowed_count, icon: ShieldCheck, tone: "allow", detail: "Decisioni ALLOW" },
    { name: "Bloccati", value: blocked_count, icon: ShieldX, tone: "deny", detail: "Decisioni DENY" },
    { name: "Accuracy", value: percent(accuracy(benchmark)), icon: Crosshair, tone: "cyan", detail: `Sul campione di ${dataset_total} tool` },
  ];

  return (
    <section aria-label="Indicatori del benchmark storico">
      <div className="section-context">
        <span><span className="context-dot" />{run.kind === "imported" ? "Report locale importato" : run.kind === "harness" ? "Report Evaluation Harness" : "Benchmark storico"}</span>
        <time dateTime={benchmark.timestamp_utc}>{reportDate(benchmark)}</time>
      </div>
      <dl className="metrics-grid">
        {metrics.map(({ name, value, icon: Icon, tone, detail }) => (
          <Card key={name} className="metric-card" data-tone={tone}>
            <dt>{name}<span className="metric-icon" aria-hidden><Icon size={19} strokeWidth={1.75} /></span></dt>
            <dd className="metric-value">{value}</dd>
            <dd className="metric-detail">{detail}</dd>
          </Card>
        ))}
      </dl>
    </section>
  );
}

export function DecisionsPanel() {
  const { run } = useDemo();
  const benchmark = run.result;
  const { dataset_total, allowed_count, blocked_count } = benchmark.detection;
  return (
    <Card className="panel">
      <PanelHeader title="Distribuzione decisioni" description="Ammissione dei tool nel Flow A" label={run.kind === "imported" ? "Locale" : run.kind === "harness" ? "Harness" : "Storico"} />
      <DecisionChart total={dataset_total} allow={allowed_count} deny={blocked_count} />
      <p className="panel-note">L’accuracy del {percent(accuracy(benchmark))} riguarda soltanto i {dataset_total} tool del campione. Non è una garanzia generale.</p>
    </Card>
  );
}

export function ComponentStatus() {
  return (
    <Card className="panel">
      <PanelHeader title="Stato dei componenti" description="Stati di esempio dei servizi AEGIS" label="Simulato" />
      <ul className="service-list">
        {components.map(({ name, role, icon: Icon }) => (
          <li key={name}>
            <span className="service-icon"><Icon size={17} strokeWidth={1.65} /></span>
            <div className="service-text"><strong>{name}</strong><span>{role}</span></div>
            <span className="service-state"><span />Operativo</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function RecentDecisions() {
  const { audit } = useDemo();
  const decisions = audit.filter((event) => event.source === "Gateway" || event.operation === "Quarantena").slice(0, 4);
  return (
    <Card className="panel recent-panel">
      <PanelHeader title="Decisioni recenti" description="Esempi di eventi per discovery ed esecuzione" label="Simulato" />
      <Table aria-label="Decisioni recenti dimostrative">
        <TableHeader>
          <TableRow><TableHead>Tool</TableHead><TableHead>Esito</TableHead><TableHead>Flusso</TableHead><TableHead className="text-right">Ora</TableHead></TableRow>
        </TableHeader>
        <TableBody>
          {decisions.map(({ id, timestamp, tool, decision, operation }) => {
            const time = utcTime.format(new Date(timestamp));
            return (
            <TableRow key={id}>
              <TableCell><code>{tool}</code><span className="mobile-row-detail">{operation} · {time}</span></TableCell>
              <TableCell><Badge className="decision-badge" data-decision={decision}>{decision}</Badge></TableCell>
              <TableCell>{operation}</TableCell>
              <TableCell className="text-right font-mono">{time}</TableCell>
            </TableRow>
          ); })}
        </TableBody>
      </Table>
    </Card>
  );
}

export function LatencyPanel() {
  const { run } = useDemo();
  const report = run.result;
  const warm = report.latency.warm_tools_list;
  const call = report.flow_b.approved_call_latency;
  const latencyRows = [
    { label: "Discovery a freddo", operation: "tools/list", runs: 1, p50: report.latency.cold_tools_list_ms, p95: null },
    { label: "Discovery con cache", operation: "tools/list", runs: warm.count, p50: warm.p50_ms, p95: warm.p95_ms },
    { label: "Esecuzione autorizzata", operation: "tools/call", runs: call.count, p50: call.p50_ms, p95: call.p95_ms },
  ];
  return (
    <Card className="panel">
      <PanelHeader title="Latenze" description="Tempo mediano per operazione" label={run.kind === "imported" ? "Locale" : run.kind === "harness" ? "Harness" : "Storico"} />
      <ul className="latency-list">
        {latencyRows.map(({ label, operation, runs, p50, p95 }) => (
          <li key={label}>
            <Timer size={15} strokeWidth={1.7} aria-hidden />
            <div className="latency-name"><strong>{label}</strong><code>{operation}</code></div>
            <div className="latency-value">
              <strong>{runs ? decimal(p50) : "—"} <small>ms</small></strong>
              <span>{!runs ? "Nessuna misura" : p95 === null ? "1 misura" : `p95 ${decimal(p95)} ms · ${runs} prove`}</span>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function SecurityFlow() {
  const steps = [
    { title: "Gateway", text: "Media la richiesta MCP", icon: Network },
    { title: "Detection", text: "Valuta i tool in discovery", icon: ScanSearch },
    { title: "Evaluator", text: "Valuta policy e quarantena", icon: GitBranch },
    { title: "Decisione", text: "ALLOW, DENY o quarantena", icon: Check },
  ];

  return (
    <Card className="panel flow-panel">
      <PanelHeader title="Flusso di sicurezza" description="Discovery ed esecuzione, dalla richiesta alla decisione" />
      <ol className="flow-list">
        {steps.map(({ title, text, icon: Icon }) => (
          <li key={title}>
            <span className="flow-icon"><Icon size={17} strokeWidth={1.7} /></span>
            <div><strong>{title}</strong><span>{text}</span></div>
            <ChevronRight className="flow-arrow" size={16} aria-hidden />
          </li>
        ))}
      </ol>
    </Card>
  );
}
