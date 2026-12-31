"use client";

import { useState } from "react";
import { Link2, Shield } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { matches } from "@/lib/catalog";
import { utcDateTime, utcTime, useDemo } from "@/lib/demo-state";
import { DecisionBadge, Empty, Facts, JsonBlock, Pager, Panel, revealDetail, SearchField, SelectField } from "./shared";

const pageSize = 10;

export function AuditPage() {
  const { audit } = useDemo();
  const [query, setQuery] = useState("");
  const [decision, setDecision] = useState("");
  const [source, setSource] = useState("");
  const [selection, setSelection] = useState(audit[0]?.id);
  const [view, setView] = useState("detail");
  const [page, setPage] = useState(0);
  const filtered = audit.filter((event) => (!decision || event.decision === decision) && (!source || event.source === source) &&
    matches(query, event.tool, event.id, event.correlationId));
  const activePage = Math.min(page, Math.max(Math.ceil(filtered.length / pageSize) - 1, 0));
  const detail = filtered.find(({ id }) => id === selection);
  const related = detail ? audit.filter(({ correlationId, id }) => correlationId === detail.correlationId && id !== detail.id) : [];

  return (
    <>
      <div className="work-filters">
        <SearchField label="Ricerca audit" value={query} onChange={(v) => { setQuery(v); setPage(0); }} placeholder="Tool, ID evento o correlazione" />
        <SelectField label="Decisione" value={decision} onChange={(e) => { setDecision(e.target.value); setPage(0); }}>
          <option value="">Tutte le decisioni</option><option>ALLOW</option><option>DENY</option><option>QUARANTINE</option>
        </SelectField>
        <SelectField label="Sorgente" value={source} onChange={(e) => { setSource(e.target.value); setPage(0); }}>
          <option value="">Tutte le sorgenti</option><option>Gateway</option><option>Evaluator</option>
        </SelectField>
      </div>
      <p className="work-notice"><Shield size={16} aria-hidden /> Integrità simulata · nessuna verifica crittografica eseguita.</p>
      <div className="work-split">
        <Panel title="Eventi della sessione" label="Simulato" description={`${filtered.length} eventi · più recenti per primi`}>
          {!filtered.length ? <Empty>Nessun evento corrisponde ai filtri.</Empty> : (
            <>
              <Table aria-label="Eventi audit dimostrativi" className="work-table">
                <TableHeader><TableRow><TableHead>Tool / evento</TableHead><TableHead>Decisione</TableHead><TableHead className="compact-column">Sorgente</TableHead><TableHead className="compact-column text-right">Ora UTC</TableHead></TableRow></TableHeader>
                <TableBody>{filtered.slice(activePage * pageSize, (activePage + 1) * pageSize).map((event) => (
                  <TableRow key={event.id} data-selected={event.id === detail?.id}>
                    <TableCell>
                      <button className="row-select font-mono" aria-pressed={event.id === detail?.id} aria-label={`${event.tool} · ${event.source} · ${event.id}`}
                        onClick={() => { setSelection(event.id); revealDetail("audit-detail"); }}>{event.tool}</button>
                      <span className="row-meta">{event.id}</span>
                      <span className="row-mobile-meta">{event.source} · {utcTime.format(new Date(event.timestamp))}</span>
                    </TableCell>
                    <TableCell><DecisionBadge value={event.decision} /></TableCell>
                    <TableCell className="compact-column">{event.source}</TableCell>
                    <TableCell className="compact-column text-right font-mono">{utcTime.format(new Date(event.timestamp))}</TableCell>
                  </TableRow>
                ))}</TableBody>
              </Table>
              <Pager total={filtered.length} page={activePage} pageSize={pageSize} onChange={setPage} />
            </>
          )}
        </Panel>
        <Panel id="audit-detail" title="Dettaglio evento" label="Demo">
          {detail ? (
            <div className="work-body work-stack">
              <div className="segmented" role="group" aria-label="Visualizzazione evento">
                <button aria-pressed={view === "detail"} onClick={() => setView("detail")}>Strutturato</button>
                <button aria-pressed={view === "json"} onClick={() => setView("json")}>JSON</button>
              </div>
              {view === "json" ? <JsonBlock value={detail} label="Evento JSON" /> : <Facts rows={[
                { label: "ID evento", value: detail.id, mono: true },
                { label: "Timestamp UTC", value: utcDateTime.format(new Date(detail.timestamp)), mono: true },
                { label: "Decisione", value: <DecisionBadge value={detail.decision} /> },
                { label: "Tool", value: detail.tool, mono: true },
                { label: "Server", value: detail.server, mono: true },
                { label: "Sorgente / flusso", value: `${detail.source} · ${detail.operation}` },
                { label: "Fingerprint osservato", value: detail.fingerprint, mono: true },
                { label: "Motivazione", value: detail.reason },
              ]} />}
              <div className="correlation">
                <h3><Link2 size={16} aria-hidden /> Correlazione demo</h3>
                <code>{detail.correlationId}</code>
                {related.length > 0 ? related.map((event) => (
                  <button className="row-select font-mono" key={event.id} onClick={() => {
                    setQuery(event.id); setSource(""); setDecision(""); setPage(0); setSelection(event.id);
                  }}>{event.source} · {event.id}</button>
                )) : <p>Un solo evento nella sessione per questa correlazione.</p>}
              </div>
            </div>
          ) : <Empty>Seleziona un evento visibile nel registro.</Empty>}
        </Panel>
      </div>
    </>
  );
}
