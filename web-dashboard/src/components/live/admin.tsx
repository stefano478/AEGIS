"use client";

import { useState } from "react";
import { Link2, Shield, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Confirmation, Empty, Facts, JsonBlock, Pager, Panel, SearchField, SelectField, revealDetail } from "@/components/workbench/shared";
import { literal, matches } from "@/lib/catalog";
import { liveStamp, useLive, useRemote } from "@/lib/live-state";
import type { AuditSnapshot, LiveAuditRow, QuarantineRecord, QuarantineSnapshot } from "@/lib/live-types";
import { RealDecision, Refresh, RemoteNote, auditRows, relatedAudit } from "./common";

const pageSize = 10;
const text = (value: string | undefined) => literal(value ?? "") || "n.d.";

export function LiveAudit() {
  const { capabilities } = useLive();
  const resource = useRemote<AuditSnapshot>(capabilities?.project ? "audit" : null);
  const [query, setQuery] = useState("");
  const [decision, setDecision] = useState("");
  const [source, setSource] = useState("");
  const [page, setPage] = useState(0);
  const [id, setId] = useState("");
  const [json, setJson] = useState(false);
  const all = auditRows(resource.data);
  const filtered = all.filter((event) => (!decision || event.decision === decision) && (!source || event.source === source) &&
    matches(query, event.tool, event.eventId, event.policyAuditId, event.clientVersion));
  const active = filtered.find((row) => row.key === id) ?? filtered[0];
  const related = active ? relatedAudit(active, all) : [];
  const selectedPage = Math.min(page, Math.max(Math.ceil(filtered.length / pageSize) - 1, 0));
  const integrity = resource.data?.integrity;

  function select(event: LiveAuditRow) { setId(event.key); revealDetail("live-audit-detail"); }

  return <>
    <div className="work-toolbar">
      <span className="live-prefix">Audit live · {capabilities?.project ?? "fonte non configurata"}</span>
      {capabilities?.project && <Refresh refresh={resource.refresh} loading={resource.loading} cancel={resource.cancel} />}
    </div>
    <div className="work-filters">
      <SearchField label="Ricerca audit live" value={query} onChange={(value) => { setQuery(value); setPage(0); }} placeholder="Tool, ID, policy o versione client" />
      <SelectField label="Decisione live" value={decision} onChange={(e) => { setDecision(e.target.value); setPage(0); }}>
        <option value="">Tutte</option><option>ALLOW</option><option>DENY</option><option>QUARANTINE</option>
      </SelectField>
      <SelectField label="Sorgente live" value={source} onChange={(e) => { setSource(e.target.value); setPage(0); }}>
        <option value="">Tutte le sorgenti</option><option>Gateway</option><option>Evaluator</option>
      </SelectField>
    </div>
    <p className={integrity?.status === "invalid" ? "work-error" : "work-notice"}>
      <Shield size={16} aria-hidden />
      <span><strong>Integrità Evaluator · {integrity?.status === "valid" ? "verificata" : integrity?.status === "invalid" ? "non valida" : "non verificata"}</strong>
        {integrity?.message ? " · " + literal(integrity.message) : ""}. Il registro Gateway resta fuori da questa verifica.</span>
    </p>
    <div className="work-split">
      <Panel title="Eventi audit acquisiti" label="Live" description={`${filtered.length} eventi · finestra di consultazione`}>
        <div className="work-body work-stack">
          <RemoteNote loading={Boolean(capabilities?.project && resource.loading)} capturedAt={resource.data?.capturedAt} error={resource.error} />
          {resource.data && (["gateway", "evaluator"] as const).map((field) => {
            const result = resource.data?.[field];
            return result && "error" in result ? <p className="work-error" key={field}>{field}: {literal(result.error)}</p> : null;
          })}
        </div>
        {filtered.length ? <>
          <Table aria-label="Eventi audit live" className="work-table">
            <TableHeader><TableRow><TableHead>Tool / evento</TableHead><TableHead>Decisione</TableHead><TableHead className="compact-column">Sorgente / ora UTC</TableHead></TableRow></TableHeader>
            <TableBody>{filtered.slice(selectedPage * pageSize, (selectedPage + 1) * pageSize).map((event) => (
              <TableRow key={event.key} data-selected={event.key === active?.key}>
                <TableCell><button className="row-select font-mono" aria-pressed={event.key === active?.key} onClick={() => select(event)}>{text(event.tool)}</button>
                  <span className="row-meta">{text(event.kind)}{event.eventId ? " · " + text(event.eventId) : ""}</span>
                  <span className="row-mobile-meta">{event.source} · {liveStamp(event.timestamp)}</span>
                </TableCell>
                <TableCell><RealDecision value={event.decision} /></TableCell>
                <TableCell className="compact-column">{event.source}<span className="row-meta">{liveStamp(event.timestamp)}</span></TableCell>
              </TableRow>
            ))}</TableBody>
          </Table>
          <Pager page={selectedPage} total={filtered.length} pageSize={pageSize} onChange={setPage} />
        </> : <Empty>{capabilities?.project ? "Nessun evento live corrisponde ai filtri." : "Configura il progetto Compose per leggere i registri."}</Empty>}
      </Panel>
      <Panel title="Dettaglio evento live" id="live-audit-detail">
        {active ? <div className="work-body work-stack">
          <div className="segmented" role="group" aria-label="Dettaglio audit live">
            <button aria-pressed={!json} onClick={() => setJson(false)}>Strutturato</button>
            <button aria-pressed={json} onClick={() => setJson(true)}>JSON</button>
          </div>
          {json ? <JsonBlock value={active.raw} label="Evento live in JSON" /> : <Facts rows={[
            { label: "Evento", value: text(active.kind), mono: true },
            { label: "Identificativo registrato", value: text(active.eventId), mono: true },
            { label: "Timestamp UTC", value: liveStamp(active.timestamp), mono: true },
            { label: "Tool / server", value: text(active.tool) + " · " + text(active.server), mono: true },
            { label: "Decisione", value: <RealDecision value={active.decision} /> },
            { label: "Fingerprint", value: text(active.fingerprint), mono: true },
            { label: "Verdetto / motivi", value: text(active.verdict) + (active.reasonCodes.length ? " · " + text(active.reasonCodes.join(", ")) : "") },
            { label: "ID policy audit", value: text(active.policyAuditId), mono: true },
            { label: "Versione client", value: text(active.clientVersion), mono: true },
          ]} />}
          <div className="correlation">
            <h3><Link2 size={16} aria-hidden /> Correlazione Gateway–Evaluator</h3>
            {related.length ? related.map((event) => <button key={event.key} className="row-select font-mono" onClick={() => {
              setQuery(""); setSource(""); setDecision(""); setPage(0); select(event);
            }}>{event.source} · {text(event.policyAuditId || event.eventId)}</button>)
              : <p>Nessun collegamento per ID nella finestra acquisita.</p>}
          </div>
        </div> : <Empty>Seleziona un evento del registro live.</Empty>}
      </Panel>
    </div>
  </>;
}

export function LiveQuarantine() {
  const { api, capabilities } = useLive();
  const resource = useRemote<QuarantineSnapshot>(capabilities?.project ? "quarantine" : null);
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const [selected, setSelected] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState<{ ticket: string; row: QuarantineRecord; actor: string; project: string }>();
  const visible = (resource.data?.rows ?? []).filter((row) => (!state || row.status === state) &&
    matches(query, row.id, row.tool, row.server, row.fingerprint));
  const detail = visible.find((row) => row.id === selected) ?? visible[0];

  async function prepare(id: string) {
    setBusy(true); setError(""); setNotice("");
    try { setReview(await api("review-approval", { body: { id } })); }
    catch (issue) { setError((issue as Error).message); }
    finally { setBusy(false); }
  }

  async function confirm() {
    if (!review) return;
    const { ticket } = review;
    setReview(undefined); setBusy(true);
    try {
      const result = await api<{ id: string }>("approve", { body: { ticket, confirmed: true } });
      setNotice(`La CLI ha confermato l’approvazione ${result.id}.`);
    } catch (issue) { setError((issue as Error).message); }
    finally { setBusy(false); resource.refresh(); }
  }

  return <>
    <div className="work-toolbar"><span className="live-prefix">Quarantena live · {capabilities?.project ?? "fonte non configurata"}</span>
      {capabilities?.project && <Refresh refresh={resource.refresh} loading={resource.loading} cancel={resource.cancel} />}
    </div>
    <p className="work-notice"><Shield size={16} aria-hidden />{capabilities?.actor ? `Approvazione live abilitata per ${capabilities.actor}.` : "Quarantena in sola lettura."}</p>
    {notice && <p className="work-notice" role="status">{literal(notice)}</p>}
    {error && <p className="work-error" role="alert">{literal(error)}</p>}
    <div className="work-filters">
      <SearchField label="Ricerca richieste live" value={query} onChange={setQuery} placeholder="Tool, ID, server o fingerprint" />
      <SelectField label="Stato richiesta live" value={state} onChange={(e) => setState(e.target.value)}>
        <option value="">Tutti gli stati</option><option value="pending">PENDING</option><option value="active">ACTIVE</option>
      </SelectField>
    </div>
    <div className="work-split">
      <Panel title="Registro quarantena" label="Live" description="Snapshot SQLite coerente · CLI originale">
        <div className="work-body"><RemoteNote loading={Boolean(resource.loading && capabilities?.project)} error={resource.error}
          capturedAt={resource.data?.capturedAt} /></div>
        {visible.length ? <Table aria-label="Richieste di quarantena live" className="work-table">
          <TableHeader><TableRow><TableHead>Identificativo / tool</TableHead><TableHead>Stato</TableHead></TableRow></TableHeader>
          <TableBody>{visible.map((row) => <TableRow key={row.id} data-selected={detail?.id === row.id}>
            <TableCell><button className="row-select font-mono" aria-pressed={detail?.id === row.id}
              onClick={() => { setSelected(row.id); revealDetail("live-quarantine-detail"); }}>{literal(row.id)}</button>
              <span className="row-meta">{literal(row.tool)}</span></TableCell>
            <TableCell><span className="request-state" data-state={row.status.toUpperCase()}>{row.status.toUpperCase()}</span></TableCell>
          </TableRow>)}</TableBody>
        </Table> : <Empty>{resource.data ? (resource.data.rows.length ? "Nessuna richiesta nella selezione." : "Nessuna richiesta nello snapshot live.") : "Snapshot live non ancora disponibile."}</Empty>}
      </Panel>
      <Panel title="Dettaglio richiesta live" id="live-quarantine-detail">
        {detail ? <div className="work-body work-stack">
          <Facts rows={[
            { label: "ID", value: literal(detail.id), mono: true },
            { label: "Tool / server", value: literal(detail.tool) + " · " + literal(detail.server), mono: true },
            { label: "Fingerprint", value: literal(detail.fingerprint), mono: true },
            { label: "Motivazione", value: text(detail.detail.reason) === "n.d." ? "Non esposta dalla CLI." : text(detail.detail.reason) },
            { label: "Richiesta da / il", value: text(detail.detail.requested_by) + " · " + text(detail.detail.requested_at), mono: true },
            ...(detail.status === "active" ? [{ label: "Attivazione", value: text(detail.detail.activated_by) + " · " + text(detail.detail.activated_at), mono: true }] : []),
          ]} />
          {detail.status === "pending" && <div className="work-actions">
            <Button disabled={!capabilities?.actor || busy} onClick={() => void prepare(detail.id)}><ShieldCheck size={16} /> Prepara approvazione live</Button>
          </div>}
        </div> : <Empty>Nessuna richiesta live selezionata.</Empty>}
      </Panel>
    </div>
    {review && <Confirmation open onOpenChange={(open) => { if (!open) setReview(undefined); }}
      title="Conferma approvazione reale" description="L’approvazione verrà scritta nel registro live del progetto autorizzato."
      confirm="Approva realmente" source="Operazione live" onConfirm={() => void confirm()}>
      <Facts rows={[
        { label: "Progetto / amministratore", value: literal(review.project + " · " + review.actor), mono: true },
        { label: "Richiesta", value: literal(review.row.id), mono: true },
        { label: "Tool / server", value: literal(review.row.tool + " · " + review.row.server), mono: true },
        { label: "Fingerprint", value: literal(review.row.fingerprint), mono: true },
      ]} />
    </Confirmation>}
  </>;
}
