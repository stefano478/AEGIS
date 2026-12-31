"use client";

import { useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Empty, Facts, JsonBlock, Pager, Panel, SearchField, SelectField, revealDetail } from "@/components/workbench/shared";
import { literal, matches } from "@/lib/catalog";
import { liveStamp, useLive, useRemote } from "@/lib/live-state";
import type { AuditSnapshot, LiveAuditRow, LiveCatalog } from "@/lib/live-types";
import { Refresh, RemoteNote, RealDecision, auditRows, relatedAudit } from "./common";

const pageSize = 8;

export function LiveDiscovery() {
  const { capabilities } = useLive();
  const live = useRemote<LiveCatalog>("catalog");
  const audit = useRemote<AuditSnapshot>(capabilities?.project ? "audit" : null);
  const [query, setQuery] = useState("");
  const [server, setServer] = useState("");
  const [decision, setDecision] = useState("");
  const [selection, setSelection] = useState<{ type: "catalog" | "audit"; name: string }>();
  const [page, setPage] = useState(0);
  const [auditPage, setAuditPage] = useState(0);
  const [schema, setSchema] = useState<"input" | "output">("input");
  const all = auditRows(audit.data);
  const source = audit.data?.gateway;
  const auditLoading = Boolean(capabilities?.project && audit.loading);
  const discovery = all.filter((row) => row.source === "Gateway" && row.kind === "discovery_evaluated");
  const latest = new Map<string, LiveAuditRow>();
  const byName = new Map<string, LiveAuditRow>();
  const ambiguous = new Set<string>();
  for (const row of discovery) {
    const key = row.server + "\u0000" + row.tool;
    if (!latest.has(key)) latest.set(key, row);
    const previous = byName.get(row.tool);
    if (!previous) byName.set(row.tool, row);
    else if (previous.server !== row.server) ambiguous.add(row.tool);
  }
  for (const key of ambiguous) byName.delete(key);
  const availableServers = [...new Set(discovery.map((row) => row.server).filter(Boolean))].sort();
  const catalog = (live.data?.tools ?? []).filter((tool) => {
    const prior = byName.get(tool.name);
    return matches(query, tool.name, tool.description) && (!server || prior?.server === server) &&
      (!decision || prior?.decision === decision);
  });
  const blocked = [...latest.values()].filter((row) =>
    ["DENY", "QUARANTINE"].includes(row.decision) && matches(query, row.tool, row.server) &&
    (!server || row.server === server) && (!decision || row.decision === decision));
  const cp = Math.min(page, Math.max(Math.ceil(catalog.length / pageSize) - 1, 0));
  const bp = Math.min(auditPage, Math.max(Math.ceil(blocked.length / pageSize) - 1, 0));
  const tool = selection?.type === "audit" ? undefined : catalog.find((row) => row.name === selection?.name) ?? catalog[0];
  const row = selection?.type === "audit" ? blocked.find((item) => item.key === selection.name) : tool && byName.get(tool.name);
  const policy = row && relatedAudit(row, all)[0];
  const selectedSchema = schema === "input" ? tool?.inputSchema : tool?.outputSchema;
  const reset = () => { setPage(0); setAuditPage(0); };
  const refresh = () => { live.refresh(); if (capabilities?.project) audit.refresh(); };

  return <>
    <div className="work-toolbar"><span className="live-prefix">Discovery MCP live</span>
      <Refresh refresh={refresh} loading={live.loading} cancel={live.cancel} /></div>
    <div className="work-filters">
      <SearchField label="Ricerca tool live" value={query} onChange={(v) => { setQuery(v); reset(); }} placeholder="Nome o descrizione MCP" />
      <SelectField label="Server da audit" value={server} disabled={!availableServers.length} onChange={(e) => { setServer(e.target.value); reset(); }}>
        <option value="">Tutti i server</option>{availableServers.map((name) => <option key={name} value={name}>{literal(name)}</option>)}
      </SelectField>
      <SelectField label="Decisione da audit" value={decision} disabled={!discovery.length} onChange={(e) => { setDecision(e.target.value); reset(); }}>
        <option value="">Tutte</option><option>ALLOW</option><option>DENY</option><option>QUARANTINE</option>
      </SelectField>
    </div>
    <div className="work-split">
      <div className="work-stack">
        <Panel title="Catalogo esposto" label="Live" description={live.data ? `${live.data.tools.length} tool · MCP ${live.data.protocol} · ${Math.round(live.data.durationMs)} ms` : "Acquisizione tramite tools/list."}>
          <div className="work-body"><RemoteNote loading={live.loading} error={live.error} capturedAt={live.data?.capturedAt} /></div>
          {catalog.length ? <>
            <Table aria-label="Catalogo MCP live" className="work-table">
              <TableHeader><TableRow><TableHead>Tool esposto</TableHead><TableHead>Server da audit</TableHead></TableRow></TableHeader>
              <TableBody>{catalog.slice(cp * pageSize, (cp + 1) * pageSize).map((item) => (
                <TableRow key={item.name} data-selected={tool?.name === item.name}>
                  <TableCell><button className="row-select font-mono" aria-pressed={tool?.name === item.name}
                    onClick={() => { setSelection({ type: "catalog", name: item.name }); setSchema("input"); revealDetail("live-discovery-detail"); }}>
                    {literal(item.name)}</button></TableCell>
                  <TableCell className="font-mono">{literal(byName.get(item.name)?.server || "n.d.")}</TableCell>
                </TableRow>
              ))}</TableBody>
            </Table>
            <Pager page={cp} total={catalog.length} pageSize={pageSize} onChange={setPage} />
          </> : !live.loading && <Empty>{live.data ? "Nessun tool esposto corrisponde ai filtri." : "Catalogo live non disponibile."}</Empty>}
        </Panel>
        <Panel title="Blocchi e quarantena da audit" label="Audit live" description="Ultime decisioni Gateway di discovery per server e tool.">
          <div className="work-body"><RemoteNote loading={auditLoading}
            capturedAt={audit.data?.capturedAt} error={audit.error || (source && "error" in source ? source.error : undefined)} /></div>
          {blocked.length ? <>
            <Table aria-label="Decisioni di blocco da audit" className="work-table">
              <TableHeader><TableRow><TableHead>Tool / server</TableHead><TableHead>Decisione</TableHead></TableRow></TableHeader>
              <TableBody>{blocked.slice(bp * pageSize, (bp + 1) * pageSize).map((item) => (
                <TableRow key={item.key} data-selected={selection?.type === "audit" && item.key === row?.key}>
                  <TableCell><button className="row-select font-mono"
                    onClick={() => { setSelection({ type: "audit", name: item.key }); revealDetail("live-discovery-detail"); }}>{literal(item.tool)}</button>
                    <span className="row-meta">{literal(item.server)} · {liveStamp(item.timestamp)} UTC</span></TableCell>
                  <TableCell><RealDecision value={item.decision} /></TableCell>
                </TableRow>
              ))}</TableBody>
            </Table>
            <Pager page={bp} total={blocked.length} pageSize={pageSize} onChange={setAuditPage} />
          </> : !auditLoading && <Empty>{!capabilities?.project ? "Fonte audit non configurata." : "Nessun blocco da audit disponibile per i filtri."}</Empty>}
        </Panel>
      </div>
      <Panel title="Dettaglio live" id="live-discovery-detail" label={tool ? "MCP" : "Audit"}>
        {tool || row ? (
          <div className="work-body work-detail">
            <h3 className="work-id">{literal(tool?.name ?? row?.tool ?? "")}</h3>
            {tool?.description && <p className="literal-copy">{literal(tool.description)}</p>}
            <Facts rows={[
              { label: "Server da audit", value: literal(row?.server || "n.d."), mono: true },
              { label: "Fingerprint osservato in audit", value: literal(row?.fingerprint || "n.d."), mono: true },
              { label: "Ultima decisione registrata", value: <RealDecision value={row?.decision ?? ""} /> },
              { label: "Verdetto registrato", value: literal(policy?.verdict || "n.d."), mono: true },
              { label: "Timestamp audit UTC", value: liveStamp(row?.timestamp ?? ""), mono: true },
            ]} />
            {tool && <>
              <div className="work-heading-row"><h3>JSON Schema</h3>
                <div className="segmented" role="group" aria-label="Schema del Gateway">
                  <button aria-pressed={schema === "input"} onClick={() => setSchema("input")}>Input</button>
                  <button aria-pressed={schema === "output"} onClick={() => setSchema("output")}>Output</button>
                </div>
              </div>
              {selectedSchema ? <JsonBlock value={selectedSchema} label="Schema MCP" /> : <Empty>Schema non disponibile nel descrittore.</Empty>}
            </>}
            {!tool && row && <JsonBlock value={row.raw} label="Evento live origine Gateway" />}
          </div>
        ) : <Empty>Seleziona un descrittore o una decisione dall’audit.</Empty>}
      </Panel>
    </div>
  </>;
}
