"use client";

import { useEffect, useRef, useState } from "react";
import { Link2, Play, Terminal } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Confirmation, Empty, Facts, JsonBlock, JsonEditor, Panel, SelectField } from "@/components/workbench/shared";
import { exampleArguments, validateArguments } from "@/lib/argument-validation";
import { blockedTools, catalog, literal } from "@/lib/catalog";
import { decimal } from "@/lib/benchmark-report";
import { liveStamp, useLive, useRemote } from "@/lib/live-state";
import type { AuditSnapshot, CallMode, LiveCall, LiveCatalog } from "@/lib/live-types";
import { auditRows, RealDecision, Refresh, RemoteNote } from "./common";

const statusNames: Record<LiveCall["status"], string> = {
  success: "Risposta riuscita", refused: "Rifiutata", "tool-error": "Errore del tool",
  timeout: "Timeout", cancelled: "Attesa annullata", "transport-error": "Errore di comunicazione",
};

export function LiveExecution() {
  const { api, calls, storeCall, capabilities } = useLive();
  const catalogResult = useRemote<LiveCatalog>("catalog");
  const [mode, setMode] = useState<CallMode>("normal");
  const [selection, setSelection] = useState("");
  const [editor, setEditor] = useState<{ tool: string; text: string }>();
  const [requestError, setRequestError] = useState("");
  const [review, setReview] = useState<{ ticket: string; name: string; details: string; schemaSource: string }>();
  const [preparing, setPreparing] = useState(false);
  const [running, setRunning] = useState(false);
  const [selectedCall, setSelectedCall] = useState<LiveCall>();
  const [correlation, setCorrelation] = useState<{ call: LiveCall; snapshot?: AuditSnapshot; error?: string; loading?: boolean }>();
  const execution = useRef<AbortController | null>(null);
  const reviewRequest = useRef<AbortController | null>(null);
  useEffect(() => () => { execution.current?.abort(); reviewRequest.current?.abort(); }, []);
  const names = mode === "normal" ? (catalogResult.data?.tools ?? []).map(({ name }) => name)
    : [...blockedTools, ...catalog.filter((entry) => entry.evidence.exposed)].map((entry) => entry.descriptor.tool_id);
  const name = names.includes(selection) ? selection : names[0] ?? "";
  const liveTool = catalogResult.data?.tools.find((item) => item.name === name);
  const fixture = catalog.find((item) => item.descriptor.tool_id === name);
  const schema = liveTool?.inputSchema ?? (mode === "security" ? fixture?.descriptor.input_schema : undefined);
  const example = fixture ? exampleArguments(fixture) : "{}";
  const input = editor?.tool === name ? editor.text : example;
  const call = selectedCall ?? calls[0];

  async function prepare() {
    if (!name || preparing || running) return;
    const valid = validateArguments(input, { type: "object" });
    if ("errors" in valid) { setRequestError(valid.errors.join(" ")); return; }
    setPreparing(true);
    setRequestError("");
    const controller = new AbortController();
    reviewRequest.current = controller;
    try {
      const confirmed = await api<{ ticket: string; schemaSource: string }>("review-call", {
        body: { name, mode, args: valid.data }, signal: controller.signal,
      });
      setReview({ ...confirmed, name, details: JSON.stringify(valid.data, null, 2) });
    } catch (error) {
      if (!controller.signal.aborted) setRequestError((error as Error).message);
    } finally { reviewRequest.current = null; setPreparing(false); }
  }

  async function confirm() {
    if (!review || execution.current) return;
    const { ticket, name } = review;
    const controller = new AbortController();
    execution.current = controller;
    setReview(undefined);
    setRunning(true);
    setCorrelation(undefined);
    const start = Date.now();
    let result: LiveCall;
    try { result = await api<LiveCall>("call", { body: { ticket, confirmed: true }, signal: controller.signal }); }
    catch (error) {
      result = { name, timestamp: new Date(start).toISOString(), phase: "tools/call",
        status: controller.signal.aborted ? "cancelled" : "transport-error", durationMs: Date.now() - start,
        message: controller.signal.aborted ? "Attesa annullata nel browser. L’esito remoto resta da verificare."
          : (error as Error).message };
    }
    execution.current = null;
    storeCall(result);
    setSelectedCall(result);
    setRunning(false);
  }

  async function correlate(value: LiveCall) {
    if (!value.clientVersion) return;
    setCorrelation({ call: value, loading: true });
    try {
      const snapshot = await api<AuditSnapshot>(`audit?clientVersion=${encodeURIComponent(value.clientVersion)}`);
      setCorrelation({ call: value, snapshot });
    } catch (error) { setCorrelation({ call: value, error: (error as Error).message }); }
  }

  return <>
    <div className="work-split work-equal">
      <Panel title="Richiesta al Gateway" label="Live · Flow B" description="Invocazione MCP con conferma singola.">
        <div className="work-body work-stack">
          <div className="work-toolbar">
            <div className="segmented" role="group" aria-label="Modalità esecuzione live">
              {(["normal", "security"] as const).map((value) => <button key={value} aria-pressed={mode === value} disabled={running || preparing}
                onClick={() => { setMode(value); setSelection(""); setEditor(undefined); setRequestError(""); }}>
                {value === "normal" ? "Normale" : "Test di sicurezza"}</button>)}
            </div>
            <Refresh refresh={catalogResult.refresh} loading={catalogResult.loading} cancel={catalogResult.cancel} />
          </div>
          {mode === "normal" ? <RemoteNote loading={catalogResult.loading} error={catalogResult.error} capturedAt={catalogResult.data?.capturedAt} />
            : <p className="panel-muted">Identificativi del dataset AEGIS. È il Gateway live a decidere l’esito.</p>}
          <SelectField label="Tool live" value={name} disabled={!names.length || running || preparing}
            onChange={(event) => { setSelection(event.target.value); setEditor(undefined); setRequestError(""); }}>
            {!names.length && <option value="">Nessun tool selezionabile</option>}
            {names.map((entry) => <option key={entry} value={entry}>{literal(entry)}</option>)}
          </SelectField>
          <details className="work-details"><summary>Schema degli argomenti {schema ? (liveTool?.inputSchema ? "· Gateway" : "· dataset") : ""}</summary>
            {schema ? <JsonBlock value={schema} label="Schema argomenti live" /> : <Empty>Schema assente. Viene validato l’oggetto JSON.</Empty>}
          </details>
          <label className="work-field" htmlFor="live-arguments"><span>Argomenti JSON</span></label>
          <JsonEditor id="live-arguments" value={input} errorId={requestError ? "live-argument-error" : undefined}
            change={(text) => { setEditor({ tool: name, text }); setRequestError(""); }} />
          {requestError && <p id="live-argument-error" className="work-error" role="alert">{literal(requestError)}</p>}
          <div className="work-actions">
            <Button variant="outline" onClick={() => { setEditor(undefined); setRequestError(""); }}>Ripristina esempio</Button>
            <Button onClick={prepare} disabled={!name || running || preparing}><Play size={15} />{preparing ? "Validazione…" : "Prepara invocazione live"}</Button>
          </div>
        </div>
      </Panel>
      <Panel title="Risposta MCP" description="Latenza, trasporto ed esito effettivamente osservati." label="Live">
        {running && <div className="work-body work-toolbar"><p role="status">Richiesta in corso…</p>
          <Button variant="outline" onClick={() => execution.current?.abort()}>Annulla attesa</Button></div>}
        {call ? <div className="work-body work-stack">
          <Facts rows={[
            { label: "Tool", value: literal(call.name), mono: true },
            { label: "Esito", value: <Badge className="live-response-badge" data-outcome={call.status}>{statusNames[call.status]}</Badge> },
            { label: "Fase / latenza", value: `${call.phase} · ${decimal(call.durationMs)} ms`, mono: true },
            { label: "HTTP / JSON-RPC", value: `${call.httpStatus ?? "n.d."} / ${call.rpcCode ?? "—"}`, mono: true },
            { label: "Correlazione client_version", value: call.clientVersion ?? "n.d.", mono: true },
          ]} />
          {call.message && <p className="work-notice">{literal(call.message)}</p>}
          {call.result && <JsonBlock value={call.result} label="Risposta MCP live in JSON" />}
          {call.clientVersion && capabilities?.project && <Button variant="outline" className="w-fit" onClick={() => void correlate(call)}
            disabled={correlation?.call === call && correlation.loading}><Link2 size={15} /> Correlazione audit live</Button>}
          {correlation?.call === call && <div className="work-stack">
            <RemoteNote error={correlation.error} loading={correlation.loading} capturedAt={correlation.snapshot?.capturedAt} />
            {correlation.snapshot?.gateway && "error" in correlation.snapshot.gateway &&
              <p className="work-error">{correlation.snapshot.gateway.error}</p>}
            {correlation.snapshot && (auditRows(correlation.snapshot).length
              ? auditRows(correlation.snapshot).map((event) => <p className="work-notice" key={event.key}>
                <span>{event.source} · <code>{literal(event.kind)}</code> · {liveStamp(event.timestamp)} UTC</span>
                <RealDecision value={event.decision} />
              </p>)
              : <p className="panel-muted">Nessun evento correlato nell’acquisizione corrente. L’assenza di eventi non prova il mancato inoltro.</p>)}
          </div>}
        </div> : !running && <div className="work-placeholder"><Terminal size={24} aria-hidden /><Empty>Nessuna invocazione live in questa sessione.</Empty></div>}
      </Panel>
    </div>
    <Panel title="Cronologia della sessione live" label={String(calls.length)}>
      {calls.length ? <Table aria-label="Cronologia chiamate live" className="work-table live-call-history">
        <TableHeader><TableRow><TableHead>Tool</TableHead><TableHead>Esito</TableHead><TableHead>Ora UTC</TableHead></TableRow></TableHeader>
        <TableBody>{calls.map((item, index) => <TableRow key={item.clientVersion ?? `${item.timestamp}-${index}`} data-selected={call === item}>
          <TableCell><button className="row-select font-mono" aria-pressed={call === item} onClick={() => setSelectedCall(item)}>{literal(item.name)}</button></TableCell>
          <TableCell>{statusNames[item.status]}</TableCell><TableCell className="font-mono">{liveStamp(item.timestamp)}</TableCell>
        </TableRow>)}</TableBody>
      </Table> : <Empty>Le chiamate live confermate compaiono qui.</Empty>}
    </Panel>
    {review && <Confirmation open onOpenChange={(open) => { if (!open) setReview(undefined); }}
      title="Conferma invocazione live" description={`Una chiamata reale a ${literal(review.name)} passerà dal Gateway. Validazione: ${review.schemaSource}.`}
      confirm="Invoca il Gateway" onConfirm={() => void confirm()} source="Modalità live">
      <JsonBlock value={JSON.parse(review.details)} label="Argomenti da confermare" />
    </Confirmation>}
  </>;
}
