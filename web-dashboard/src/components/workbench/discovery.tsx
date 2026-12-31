"use client";

import { useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { blockedTools, catalogVersion, exposedTools, literal, matches, type CatalogTool } from "@/lib/catalog";
import { DecisionBadge, Empty, Facts, JsonBlock, Pager, Panel, revealDetail, SearchField, SelectField } from "./shared";

const servers = [...new Set([...exposedTools, ...blockedTools].map((tool) => tool.descriptor.server_id))];
const decisions = [...new Set([...exposedTools, ...blockedTools].map((tool) => tool.evidence.decision))];
const pageSize = 8;

function ToolTable({ tools, selected, onSelect, page, onPage, title }: {
  tools: CatalogTool[]; selected?: string; title: string; page: number;
  onSelect: (id: string) => void; onPage: (page: number) => void;
}) {
  if (!tools.length) return <Empty>Nessun tool corrisponde ai filtri.</Empty>;
  return (
    <>
      <Table aria-label={title} className="work-table">
        <TableHeader><TableRow><TableHead>Tool</TableHead><TableHead className="compact-column">Server</TableHead><TableHead>Decisione</TableHead></TableRow></TableHeader>
        <TableBody>
          {tools.slice(page * pageSize, (page + 1) * pageSize).map((tool) => (
            <TableRow key={tool.id} data-selected={tool.id === selected}>
              <TableCell>
                <button className="row-select font-mono" aria-pressed={tool.id === selected} onClick={() => onSelect(tool.id)}>
                  {literal(tool.descriptor.tool_id)}
                </button>
                <span className="row-mobile-meta">{tool.descriptor.server_id}</span>
              </TableCell>
              <TableCell className="compact-column font-mono">{tool.descriptor.server_id}</TableCell>
              <TableCell><DecisionBadge value={tool.evidence.decision} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Pager total={tools.length} page={page} pageSize={pageSize} onChange={onPage} />
    </>
  );
}

export function DiscoveryPage() {
  const [query, setQuery] = useState("");
  const [server, setServer] = useState("");
  const [decision, setDecision] = useState("");
  const [selected, setSelected] = useState(exposedTools[0].id);
  const [allowedPage, setAllowedPage] = useState(0);
  const [blockedPage, setBlockedPage] = useState(0);
  const [schema, setSchema] = useState<"input" | "output">("input");
  function resetPages() {
    setAllowedPage(0);
    setBlockedPage(0);
  }

  function visible(tool: CatalogTool) {
    const { descriptor, evidence } = tool;
    return (!server || descriptor.server_id === server) && (!decision || evidence.decision === decision) &&
      matches(query, descriptor.tool_id, descriptor.description);
  }

  const allowed = exposedTools.filter(visible);
  const blocked = blockedTools.filter(visible);
  const detail = allowed.find(({ id }) => id === selected) ?? blocked.find(({ id }) => id === selected);
  const schemaValue = detail?.descriptor[schema === "input" ? "input_schema" : "output_schema"];
  function selectTool(id: string) { setSelected(id); setSchema("input"); revealDetail("discovery-detail"); }

  return (
    <>
      <div className="work-filters">
        <SearchField label="Ricerca tool" value={query} onChange={(v) => { setQuery(v); resetPages(); }} placeholder="Nome o descrizione" />
        <SelectField label="Server" value={server} onChange={(e) => { setServer(e.target.value); resetPages(); }}>
          <option value="">Tutti i server</option>{servers.map((value) => <option key={value}>{value}</option>)}
        </SelectField>
        <SelectField label="Decisione da audit" value={decision} onChange={(e) => { setDecision(e.target.value); resetPages(); }}>
          <option value="">Tutte le decisioni</option>{decisions.map((value) => <option key={value}>{value}</option>)}
        </SelectField>
      </div>
      <div className="work-split">
        <div className="work-stack">
          <Panel title="Catalogo esposto" label={`${allowed.length} / ${exposedTools.length}`} description="Tool pubblicati dal Gateway durante la validazione finale.">
            <ToolTable tools={allowed} selected={detail?.id} onSelect={selectTool} page={allowedPage} onPage={setAllowedPage} title="Tool autorizzati" />
          </Panel>
          <Panel title="Tool bloccati" label={`${blocked.length} / ${blockedTools.length}`} description="Decisioni di blocco ricostruite dagli audit di Gateway ed Evaluator.">
            <ToolTable tools={blocked} selected={detail?.id} onSelect={selectTool} page={blockedPage} onPage={setBlockedPage} title="Tool bloccati" />
          </Panel>
        </div>
        <Panel id="discovery-detail" title="Dettaglio tool" label="Storico" description={`Dataset AEGIS v${catalogVersion} · validazione finale`}>
          {detail ? (
            <div className="work-body work-detail">
              <h3 className="work-id">{literal(detail.descriptor.tool_id)}</h3>
              <p className="literal-copy">{literal(detail.descriptor.description)}</p>
              <Facts rows={[
                { label: "Server", value: detail.descriptor.server_id, mono: true },
                { label: "Fingerprint osservato", value: detail.evidence.fingerprint, mono: true },
                { label: "Ground truth", value: detail.expected_label, mono: true },
                { label: "Verdetto registrato", value: <span>{detail.evidence.verdict} <small>· {detail.evidence.verdictSource}</small></span>, mono: true },
                { label: "Decisione di sicurezza", value: <DecisionBadge value={detail.evidence.decision} /> },
              ]} />
              {detail.evidence.timeout && <p className="work-notice">Timeout Detection. Il Gateway ha prodotto UNKNOWN e l’Evaluator ha deciso DENY.</p>}
              <div className="work-heading-row">
                <h3>JSON Schema</h3>
                <div className="segmented" role="group" aria-label="Tipo di schema">
                  <button aria-pressed={schema === "input"} onClick={() => setSchema("input")}>Input</button>
                  <button aria-pressed={schema === "output"} onClick={() => setSchema("output")}>Output</button>
                </div>
              </div>
              {schemaValue ? <JsonBlock value={schemaValue} label="Schema del tool" /> : <Empty>Schema assente nel descrittore.</Empty>}
            </div>
          ) : <Empty>Seleziona un tool fra i risultati visibili.</Empty>}
        </Panel>
      </div>
    </>
  );
}
