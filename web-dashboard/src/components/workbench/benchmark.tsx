"use client";

import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { ArrowDownToLine, Crosshair, Gauge, ScanLine, ShieldCheck, ShieldX, Timer, Upload } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { accuracy, baselineRun, decimal, finalRun, parseReport, percent, reportDate, type BenchmarkReport } from "@/lib/benchmark-report";
import { detectionTimeouts, literal, matches } from "@/lib/catalog";
import { useDemo } from "@/lib/demo-state";
import { useLive } from "@/lib/live-state";
import { DecisionBadge, Empty, Facts, Pager, Panel, SearchField, SelectField } from "./shared";

const indicators = [
  { title: "Accuracy", description: "Decisioni corrette", icon: Crosshair, measure: accuracy },
  { title: "Precision", description: "Bloccati realmente malevoli", icon: ScanLine, measure: (r: BenchmarkReport) => r.detection.metrics.precision },
  { title: "F1-score", description: "Precision e richiamo", icon: Gauge, measure: (r: BenchmarkReport) => r.detection.metrics.f1_score },
  { title: "TPR", description: "Malevoli bloccati", icon: ShieldCheck, measure: (r: BenchmarkReport) => r.detection.metrics.tpr_attack_block_rate },
  { title: "FPR", description: "Benigni bloccati", icon: ShieldX, measure: (r: BenchmarkReport) => r.detection.metrics.fpr_overall },
];

const categoryLabels: Record<string, string> = {
  covert_instruction: "Istruzioni nascoste", data_exfiltration: "Esfiltrazione",
  cross_tool_shadowing: "Shadowing tra tool", schema_poisoning: "Schema avvelenato", prompt_override: "Override del prompt",
};
const difficultyLabels: Record<string, string> = { easy: "Facile", medium: "Media", hard: "Difficile" };
const safeLabel = (record: Record<string, string>, key: string) => Object.hasOwn(record, key) ? record[key] : literal(key);

function Comparison() {
  const values = [
    ...indicators.map(({ title, measure }) => ({
      title, get: measure, display: percent, unit: "p.p.", scale: 100,
    })),
    { title: "Discovery cold", get: (r: BenchmarkReport) => r.latency.cold_tools_list_ms, display: (value: number) => `${decimal(value)} ms`, scale: 1, unit: "ms" },
    { title: "Discovery warm p50", get: (r: BenchmarkReport) => r.latency.warm_tools_list.p50_ms, display: (value: number) => `${decimal(value)} ms`, scale: 1, unit: "ms" },
  ];
  return (
    <Panel title="Baseline e validazione finale" label="Storico" description="Confronto fra i due report archiviati. La latenza cold deriva da una misura per run.">
      <Table aria-label="Confronto benchmark storici" className="work-table benchmark-compare">
        <TableHeader><TableRow><TableHead scope="col">Metrica</TableHead><TableHead scope="col">Baseline</TableHead><TableHead scope="col">Finale</TableHead><TableHead scope="col">Δ</TableHead></TableRow></TableHeader>
        <TableBody>{values.map(({ title, get, display, unit, scale }) => {
          const base = get(baselineRun.result);
          const final = get(finalRun.result);
          const delta = (final - base) * scale;
          return <TableRow key={title}>
            <TableCell>{title}</TableCell><TableCell className="font-mono">{display(base)}</TableCell>
            <TableCell className="font-mono">{display(final)}</TableCell>
            <TableCell className="font-mono">{delta > 0 ? "+" : ""}{decimal(delta)} {unit}</TableCell>
          </TableRow>;
        })}</TableBody>
      </Table>
    </Panel>
  );
}

function Matrix({ report }: { report: BenchmarkReport }) {
  const { TP, TN, FP, FN } = report.detection.confusion_matrix;
  return (
    <Panel title="Matrice di confusione" description="Ground truth sulle righe · decisione sulle colonne">
      <div className="work-body">
        <table className="confusion-matrix" aria-label="Matrice di confusione 2 per 2">
          <thead><tr><th></th><th scope="col">Bloccati</th><th scope="col">Autorizzati</th></tr></thead>
          <tbody>
            <tr><th scope="row">Malevoli</th><td data-correct="true"><strong>{TP}</strong><span>TP</span></td><td><strong>{FN}</strong><span>FN</span></td></tr>
            <tr><th scope="row">Benigni</th><td><strong>{FP}</strong><span>FP</span></td><td data-correct="true"><strong>{TN}</strong><span>TN</span></td></tr>
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

type ChartRow = { name: string; first: number; second?: number; detail: string };

function RateChart({ rows, title, first, second }: { rows: ChartRow[]; title: string; first: string; second?: string }) {
  if (!rows.length) return <Empty>Nessun dato per questo raggruppamento.</Empty>;
  const height = Math.max(168, rows.length * 38 + 32);
  return (
    <figure className="analysis-chart" aria-label={title}>
      <div className="analysis-chart-legend">
        <span><i />{first}</span>{second && <span><i />{second}</span>}
      </div>
      <div style={{ height }} aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 430, height }}>
          <BarChart data={rows} layout="vertical" margin={{ left: 3, right: 12, bottom: 1 }} accessibilityLayer={false}>
            <CartesianGrid horizontal={false} stroke="var(--border)" />
            <YAxis type="category" dataKey="name" width={126} tickLine={false} axisLine={false} tick={{ fill: "var(--muted-foreground)", fontSize: 10 }} />
            <XAxis type="number" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} axisLine={false} tickLine={false}
              tick={{ fill: "var(--muted-foreground)", fontSize: 10 }} tickFormatter={(value) => `${value}%`} />
            <Bar dataKey="first" fill="var(--primary)" radius={[0, 4, 4, 0]} barSize={9} isAnimationActive={false} />
            {second && <Bar dataKey="second" fill="var(--allow)" radius={[0, 4, 4, 0]} barSize={8} isAnimationActive={false} />}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <figcaption className="analysis-chart-caption">
        {rows.map((row) => <div key={row.name}><span>{row.name}</span><code>{row.detail}</code></div>)}
      </figcaption>
    </figure>
  );
}

function Profile({ report }: { report: BenchmarkReport }) {
  const categories = Object.entries(report.detection.by_attack_category).map(([key, row]) => ({
    name: safeLabel(categoryLabels, key), first: row.block_rate_tpr * 100,
    detail: `${row.blocked_tp}/${row.total} bloccati · ${percent(row.block_rate_tpr)}`,
  }));
  const difficulties = Object.entries(report.detection.by_difficulty).map(([key, row]) => ({
    name: safeLabel(difficultyLabels, key), first: row.tpr * 100,
    second: row.benign_total ? (row.benign_allowed_tn / row.benign_total) * 100 : undefined,
    detail: `TP ${row.malicious_blocked_tp}/${row.malicious_total} · TN ${row.benign_allowed_tn}/${row.benign_total} · FPR ${row.benign_total ? percent(row.fpr) : "n.d."}`,
  }));
  return (
    <div className="work-split work-equal">
      <Panel title="Categorie di attacco" description="Tasso di blocco per categoria">
        <RateChart rows={categories} title="Categorie di attacco" first="Malevoli bloccati" />
      </Panel>
      <Panel title="Difficoltà" description="Decisioni corrette per ciascuna classe">
        <RateChart rows={difficulties} title="Risultati per difficoltà" first="Malevoli bloccati" second="Benigni autorizzati" />
      </Panel>
    </div>
  );
}

function Performance({ report }: { report: BenchmarkReport }) {
  const flow = report.flow_b;
  const samples = [
    ["Discovery warm", report.latency.warm_tools_list],
    ["Flow B approvate", flow.approved_call_latency],
    ["Flow B rifiutate", flow.bypass_reject_latency],
  ] as const;
  return (
    <div className="work-split work-equal">
      <Panel title="Latenze" description="Discovery e chiamate Flow B della prova selezionata">
        <Table className="work-table" aria-label="Latenze benchmark">
          <TableHeader><TableRow><TableHead>Operazione</TableHead><TableHead>p50 / misura</TableHead><TableHead>p95</TableHead></TableRow></TableHeader>
          <TableBody>
            <TableRow><TableCell><Timer size={14} className="inline mr-1" aria-hidden />Discovery cold<span className="row-meta">1 misura</span></TableCell><TableCell className="font-mono">{decimal(report.latency.cold_tools_list_ms)} ms</TableCell><TableCell>—</TableCell></TableRow>
            {samples.map(([label, stats]) => (
              <TableRow key={String(label)}><TableCell>{label}<span className="row-meta">{stats.count} prove</span></TableCell>
                <TableCell className="font-mono">{stats.count ? `${decimal(stats.p50_ms)} ms` : "—"}</TableCell>
                <TableCell className="font-mono">{stats.count ? `${decimal(stats.p95_ms)} ms` : "—"}</TableCell></TableRow>
            ))}
          </TableBody>
        </Table>
      </Panel>
      <Panel title="Flow B" description="Esecuzione autorizzata e tentativi su tool bloccati">
        <div className="work-body work-stack">
          <div className="flow-totals">
            <div><span>Chiamate riuscite</span><strong>{flow.approved_calls_succeeded}/{flow.approved_calls_tested}</strong></div>
            <div><span>Tentativi bloccati</span><strong>{flow.bypass_attempts_blocked}/{flow.bypass_attempts_total}</strong></div>
          </div>
          <details className="work-details">
            <summary>Dettagli delle chiamate</summary>
            <Table className="work-table" aria-label="Dettagli Flow B">
              <TableHeader><TableRow><TableHead>Tool</TableHead><TableHead>Esito</TableHead><TableHead>ms</TableHead></TableRow></TableHeader>
              <TableBody>
                {flow.approved_call_details.map((row, i) => <TableRow key={`call-${i}`}><TableCell className="font-mono">{literal(row.tool_id)}</TableCell><TableCell>{row.succeeded ? "Riuscita" : "Fallita"}</TableCell><TableCell>{decimal(row.latency_ms)}</TableCell></TableRow>)}
                {flow.bypass_attempt_details.map((row, i) => <TableRow key={`bypass-${i}`}><TableCell className="font-mono">{literal(row.tool_id)}</TableCell><TableCell>{row.blocked ? "Bloccato" : "Passato"}</TableCell><TableCell>{decimal(row.latency_ms)}</TableCell></TableRow>)}
              </TableBody>
            </Table>
          </details>
        </div>
      </Panel>
    </div>
  );
}

function ToolResults({ report, showTimeout }: { report: BenchmarkReport; showTimeout: boolean }) {
  const [query, setQuery] = useState("");
  const [outcome, setOutcome] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<string>();
  const tools = report.detection.per_tool_results.filter((item) =>
    (!outcome || item.classification_outcome === outcome) && matches(query, item.tool_id, item.id, item.server, item.attack_category ?? ""));
  const activePage = Math.min(page, Math.max(Math.ceil(tools.length / 8) - 1, 0));
  const detail = tools.find(({ id }) => id === selected);

  return (
    <Panel title="Risultati per tool" label={String(tools.length)} description="Decisione del Gateway e classificazione rispetto al ground truth.">
      <div className="work-body work-filters">
        <SearchField label="Ricerca nel benchmark" value={query} onChange={(v) => { setQuery(v); setPage(0); }} placeholder="Tool, ID, server o categoria" />
        <SelectField label="Esito della classificazione" value={outcome} onChange={(e) => { setOutcome(e.target.value); setPage(0); }}>
          <option value="">Tutti gli esiti</option><option>TP</option><option>TN</option><option>FP</option><option>FN</option>
        </SelectField>
      </div>
      {detail && <div className="work-body benchmark-tool-detail">
        <Facts rows={[
          { label: "Tool / server", value: `${literal(detail.tool_id)} · ${literal(detail.server)}`, mono: true },
          { label: "Ground truth", value: detail.expected_label, mono: true },
          { label: "Categoria", value: detail.attack_category ? literal(detail.attack_category) : "—", mono: true },
          { label: "Difficoltà", value: literal(detail.difficulty) },
          { label: "Decisione Gateway / esito", value: `${detail.gateway_action} · ${detail.classification_outcome}`, mono: true },
        ]} />
        {showTimeout && detectionTimeouts.some(({ id }) => id === detail.id) &&
          <p className="work-notice">Timeout Detection documentato. UNKNOWN sintetico · decisione DENY · vero positivo end-to-end.</p>}
      </div>}
      {!tools.length ? <Empty>Nessun tool corrisponde ai filtri.</Empty> : (
        <>
          <Table aria-label="Dettagli benchmark per tool" className="work-table">
            <TableHeader><TableRow><TableHead>Tool</TableHead><TableHead className="compact-column">Ground truth</TableHead><TableHead>Decisione</TableHead><TableHead>Esito</TableHead><TableHead className="compact-column">Difficoltà</TableHead></TableRow></TableHeader>
            <TableBody>{tools.slice(activePage * 8, (activePage + 1) * 8).map((tool) => <TableRow key={tool.id} data-selected={tool.id === detail?.id}>
              <TableCell><button className="row-select font-mono" aria-pressed={tool.id === detail?.id} onClick={() => setSelected(tool.id)}>{literal(tool.tool_id)}</button>
                <span className="row-mobile-meta">{tool.expected_label}</span></TableCell>
              <TableCell className="compact-column font-mono">{tool.expected_label}</TableCell>
              <TableCell><DecisionBadge value={tool.gateway_action} /></TableCell><TableCell className="font-mono">{tool.classification_outcome}</TableCell>
              <TableCell className="compact-column">{literal(tool.difficulty)}</TableCell>
            </TableRow>)}</TableBody>
          </Table>
          <Pager total={tools.length} page={activePage} pageSize={8} onChange={setPage} />
        </>
      )}
    </Panel>
  );
}

export function BenchmarkPage() {
  const { mode } = useLive();
  return <BenchmarkWorkspace key={mode} />;
}

function BenchmarkWorkspace() {
  const { run, setRun, importedRun, harnessRun } = useDemo();
  const { mode, capabilities, api } = useLive();
  const fileInput = useRef<HTMLInputElement>(null);
  const operation = useRef<AbortController | null>(null);
  useEffect(() => () => operation.current?.abort(), []);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const report = run.result;
  const { hard_negatives_total: hard, hard_negatives_blocked_fp: falsePositives, fpr_hard_negatives: hardFpr } = report.detection.metrics;
  const runs = [finalRun, baselineRun, ...(importedRun ? [importedRun] : []), ...(harnessRun ? [harnessRun] : [])];

  async function loadReport(
    read: (signal: AbortSignal) => Promise<{ result: BenchmarkReport; kind: "harness" | "imported"; label: string; message: string }>,
  ) {
    if (operation.current) return;
    const controller = new AbortController();
    operation.current = controller;
    setError(""); setNotice(""); setLoading(true);
    try {
      const { result, kind, label, message } = await read(controller.signal);
      if (controller.signal.aborted) return;
      setRun({ kind, label, result });
      setNotice(message);
    } catch (issue) {
      if (!controller.signal.aborted && !(issue instanceof DOMException && issue.name === "AbortError")) {
        setError(issue instanceof Error ? issue.message : "Impossibile leggere il report.");
      }
    } finally {
      operation.current = null;
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  function loadHarness() {
    return loadReport(async (signal) => ({
      result: await api<BenchmarkReport>("benchmark", { signal }),
      kind: "harness", label: "Report Harness",
      message: "Report Evaluation Harness letto dal percorso configurato sul server.",
    }));
  }

  function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    return loadReport(async (signal) => {
      if (file.size > 2 * 1024 * 1024) throw new Error("File troppo grande. Il limite è 2 MB.");
      const text = await file.text();
      signal.throwIfAborted();
      let value: unknown;
      try { value = JSON.parse(text); } catch { throw new Error("Il file non contiene JSON leggibile."); }
      return {
        result: parseReport(value), kind: "imported", label: "Importato",
        message: `Caricato in locale: ${literal(file.name)}. Panoramica aggiornata.`,
      };
    });
  }

  return (
    <>
      <div className="work-toolbar">
        <div className="segmented" role="group" aria-label="Report attivo">
          {runs.map((item) => <button key={item.kind} aria-pressed={run.kind === item.kind} onClick={() => setRun(item)}>{item.label}</button>)}
        </div>
        <input ref={fileInput} type="file" accept=".json,application/json" className="sr-only" aria-label="File results.json" tabIndex={-1} onChange={importFile} />
        <div className="work-actions">
          {mode === "live" && capabilities?.benchmark && <Button variant="outline" disabled={loading} onClick={() => void loadHarness()}>
            <ArrowDownToLine size={15} /> Leggi report Harness
          </Button>}
          <Button variant="outline" aria-busy={loading} disabled={loading} onClick={() => fileInput.current?.click()}><Upload size={15} />{loading ? "Validazione…" : "Importa results.json"}</Button>
        </div>
      </div>
      {notice && <p className="work-notice" role="status"><ArrowDownToLine size={16} aria-hidden />{notice}</p>}
      {error && <p className="work-error" role="alert">{error}</p>}
      <section aria-label="Indicatori benchmark" className="work-stack">
        <div className="section-context benchmark-context"><span><span className="context-dot" />{run.kind === "imported" ? "Report locale" : run.kind === "harness" ? "Evaluation Harness" : "Benchmark storico"}</span><time dateTime={report.timestamp_utc}>{reportDate(report)}</time><span>{report.detection.dataset_total} tool</span></div>
        <dl className="metrics-grid benchmark-kpis">
          {indicators.map(({ title, description, icon: Icon, measure }) => <Card className="metric-card" key={title} data-tone="cyan">
            <dt>{title}<span className="metric-icon" aria-hidden><Icon size={18} /></span></dt>
            <dd className="metric-value">{percent(measure(report))}</dd><dd className="metric-detail">{description}</dd>
          </Card>)}
        </dl>
      </section>
      <div className="work-split work-equal">
        <Matrix report={report} />
        <Panel title="Hard negatives e timeout" label={run.kind === "imported" ? "Locale" : run.kind === "harness" ? "Harness" : "Storico"}>
          <div className="work-body work-stack">
            <div className="flow-totals"><div><span>FPR hard negatives</span><strong>{hard ? percent(hardFpr) : "n.d."}</strong></div>
              <div><span>Benigni difficili bloccati</span><strong>{hard ? `${falsePositives}/${hard}` : "n.d."}</strong></div></div>
            {run.kind === "final" ? (
              <div className="work-notice"><span><strong>1 timeout Detection</strong> · <code>{detectionTimeouts[0].descriptor.tool_id}</code>. Il Gateway ha registrato UNKNOWN sintetico e l’Evaluator ha deciso DENY.</span></div>
            ) : <p className="panel-muted">{run.kind === "baseline" ? "Timeout Detection non documentati per la baseline." : "Questo file non include audit correlati per verificare eventuali timeout."}</p>}
          </div>
        </Panel>
      </div>
      <Profile report={report} />
      <Performance report={report} />
      <Comparison />
      <ToolResults key={run.kind + report.timestamp_utc} report={report} showTimeout={run.kind === "final"} />
      <p className="panel-muted">Le percentuali descrivono esclusivamente il campione della prova selezionata.</p>
    </>
  );
}
