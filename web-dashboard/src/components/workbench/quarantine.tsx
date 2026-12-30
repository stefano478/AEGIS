"use client";

import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { findTool, matches } from "@/lib/catalog";
import { utcDateTime, useDemo } from "@/lib/demo-state";
import { Confirmation, Empty, Facts, Panel, revealDetail, SearchField, SelectField } from "./shared";

export function QuarantinePage() {
  const { quarantine, approve } = useDemo();
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const [selectedId, setSelectedId] = useState(quarantine[0].id);
  const [confirmationId, setConfirmationId] = useState<string>();
  const [notice, setNotice] = useState("");
  const rows = quarantine.filter((request) => (!state || request.status === state) &&
    matches(query, request.id, findTool(request.toolId)?.descriptor.tool_id, request.reason));
  const pending = quarantine.filter(({ status }) => status === "PENDING").length;
  const detail = rows.find(({ id }) => id === selectedId);
  const tool = detail && findTool(detail.toolId);

  function confirm() {
    if (!confirmationId) return;
    approve(confirmationId);
    setNotice(`${confirmationId} è ACTIVE nella sessione. Evento aggiunto all’audit demo.`);
    setConfirmationId(undefined);
  }

  return (
    <>
      <div className="work-filters">
        <SearchField label="Ricerca richieste" value={query} onChange={setQuery} placeholder="Tool, identificativo o motivazione" />
        <SelectField label="Stato" value={state} onChange={(event) => setState(event.target.value)}>
          <option value="">Tutti gli stati</option><option>PENDING</option><option>ACTIVE</option>
        </SelectField>
      </div>
      {notice && <p className="work-notice" role="status">{notice}</p>}
      <div className="work-split">
        <Panel title="Registro quarantena" description={`${pending} pending · ${quarantine.length - pending} active`} label="Simulato">
          {!rows.length ? <Empty>Nessuna richiesta corrisponde ai filtri.</Empty> : (
            <Table aria-label="Richieste di quarantena" className="work-table">
              <TableHeader><TableRow><TableHead>Richiesta</TableHead><TableHead>Stato</TableHead><TableHead className="compact-column">Aggiornata (UTC)</TableHead></TableRow></TableHeader>
              <TableBody>{rows.map((request) => (
                <TableRow key={request.id} data-selected={request.id === detail?.id}>
                  <TableCell>
                    <button className="row-select font-mono" aria-pressed={request.id === detail?.id} onClick={() => { setSelectedId(request.id); revealDetail("quarantine-detail"); }}>{request.id}</button>
                    <span className="row-meta">{findTool(request.toolId)?.descriptor.tool_id}</span>
                  </TableCell>
                  <TableCell><span className="request-state" data-state={request.status}>{request.status}</span></TableCell>
                  <TableCell className="compact-column font-mono">{utcDateTime.format(new Date(request.timestamp))}</TableCell>
                </TableRow>
              ))}</TableBody>
            </Table>
          )}
        </Panel>
        <Panel id="quarantine-detail" title="Dettaglio richiesta" label="Modalità demo">
          {detail && tool ? (
            <div className="work-body work-detail">
              <h3 className="work-id">{detail.id}</h3>
              <p>{detail.reason}</p>
              <Facts rows={[
                { label: "Tool", value: tool.descriptor.tool_id, mono: true },
                { label: "Server", value: tool.descriptor.server_id, mono: true },
                { label: "Fingerprint osservato", value: tool.evidence.fingerprint, mono: true },
                { label: "Stato della richiesta", value: <span className="request-state" data-state={detail.status}>{detail.status}</span> },
                { label: "Ultimo aggiornamento UTC", value: utcDateTime.format(new Date(detail.timestamp)), mono: true },
              ]} />
              {detail.status === "PENDING" && <div className="work-actions">
                <Button onClick={() => setConfirmationId(detail.id)}><ShieldCheck size={16} /> Simula approvazione</Button>
              </div>}
            </div>
          ) : <Empty>Seleziona una richiesta visibile nel registro.</Empty>}
        </Panel>
      </div>
      <Confirmation open={Boolean(confirmationId)} onOpenChange={(open) => { if (!open) setConfirmationId(undefined); }}
        title="Conferma approvazione simulata"
        description={`La richiesta ${confirmationId ?? ""} passerà da PENDING ad ACTIVE soltanto nella sessione demo. Verrà registrato un evento Evaluator dimostrativo.`}
        confirm="Conferma approvazione demo" onConfirm={confirm} />
    </>
  );
}
