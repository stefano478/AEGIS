"use client";

import { useState } from "react";
import { Archive, ArrowDown, ArrowRight, Box, Fingerprint, GitBranch, Layers, Laptop, Network, ScanSearch, ShieldAlert, ShieldCheck } from "lucide-react";
import { Panel, Facts } from "./shared";

const nodes = {
  client: { title: "MCP Client", subtitle: "Host o test harness", tech: "MCP Streamable HTTP", role: "Apre la sessione MCP e invia richieste di discovery o esecuzione.", networks: "edge", edges: "Gateway via HTTP /mcp", icon: Laptop },
  gateway: { title: "Gateway", subtitle: "Confine di mediazione", tech: "Go · MCP SDK", role: "Espone il catalogo autorizzato, controlla l’ammissione e inoltra solo le chiamate consentite.", networks: "edge · backend · control", edges: "MCP Client, server MCP honest e poisoned, Detection, Evaluator, Gateway Audit", icon: Network },
  honest: { title: "MCP Honest", subtitle: "Server benigno", tech: "Python · Streamable HTTP", role: "Fornisce i descrittori benigni del dataset originale.", networks: "backend", edges: "Gateway → tools/list e tools/call su /mcp", icon: Box },
  poisoned: { title: "MCP Poisoned", subtitle: "Server del benchmark", tech: "Python · Streamable HTTP", role: "Presenta i descrittori malevoli sintetici usati dal benchmark.", networks: "backend", edges: "Gateway → /mcp; inoltro Flow B subordinato all’ammissione", icon: ShieldAlert },
  detection: { title: "Detection Service", subtitle: "Classificazione", tech: "Python · FastAPI · ONNX Runtime", role: "Classifica i descrittori tramite euristiche e modello. Il verdetto alimenta la valutazione di sicurezza.", networks: "control", edges: "Gateway → /v1/classify; il Gateway usa /health e /v1/version", icon: ScanSearch },
  evaluator: { title: "Evaluator", subtitle: "Decisione di policy", tech: "Python · servizio HTTP", role: "Calcola l’identità del descrittore, legge lo stato di quarantena, valuta la policy e scrive l’evento di audit.", networks: "control", edges: "Gateway → Evaluator; Evaluator → OPA, Audit e Quarantena", icon: Fingerprint },
  opa: { title: "OPA", subtitle: "Policy engine", tech: "Open Policy Agent · Rego", role: "Valuta la policy AEGIS sulla base del verdetto e del contesto forniti dall’Evaluator.", networks: "control", edges: "Evaluator → OPA su HTTP interno; policy a sola lettura", icon: GitBranch },
  audit: { title: "Audit e Quarantena", subtitle: "Storage Evaluator", tech: "JSONL · SQLite · volume evaluator_data", role: "Conserva gli eventi dell’Evaluator e le richieste di approvazione. È storage montato, senza endpoint di rete proprio.", networks: "Volume montato nell’Evaluator", edges: "Evaluator → audit.jsonl e quarantine.db", icon: Archive },
  gatewayAudit: { title: "Gateway Audit", subtitle: "Storage separato", tech: "JSONL · volume gateway_audit", role: "Registra eventi di discovery e chiamata del Gateway, con riferimenti agli eventi di policy quando disponibili.", networks: "Volume montato nel Gateway", edges: "Gateway → gateway-audit.jsonl", icon: Layers },
} as const;

type NodeID = keyof typeof nodes;
const flows = {
  a: {
    title: "Flow A · Discovery", operation: "tools/list",
    steps: [
      { node: "client", text: "Richiesta di discovery" },
      { node: "gateway", text: "Acquisisce i descrittori dai server MCP" },
      { node: "detection", text: "Classifica i descrittori" },
      { node: "evaluator", text: "Valuta policy OPA e quarantena" },
      { node: "gateway", text: "Espone solo i tool ALLOW" },
    ],
  },
  b: {
    title: "Flow B · Esecuzione", operation: "tools/call",
    steps: [
      { node: "client", text: "Richiesta di esecuzione" },
      { node: "gateway", text: "Controlla ammissione e validità del verdetto" },
      { node: "honest", text: "Inoltra al backend del tool se ammesso" },
      { node: "gatewayAudit", text: "Registra rifiuto o esito chiamata" },
    ],
  },
} as const satisfies Record<string, { title: string; operation: string; steps: readonly { node: NodeID; text: string }[] }>;

export function ArchitecturePage() {
  const [selected, setSelected] = useState<NodeID>("gateway");
  const [flow, setFlow] = useState<"a" | "b">("a");
  const active = flows[flow];
  const item = nodes[selected];
  const path = new Set<NodeID>(active.steps.map(({ node }) => node));
  if (flow === "a") for (const id of ["honest", "poisoned", "opa", "audit", "gatewayAudit"] as const) path.add(id);
  if (flow === "b") path.add("poisoned");

  function node(id: NodeID) {
    const { title, subtitle, icon: Icon } = nodes[id];
    return (
      <button className="topology-node" aria-pressed={selected === id} data-flow={path.has(id)} onClick={() => setSelected(id)}>
        <span className="flow-icon"><Icon size={18} strokeWidth={1.7} aria-hidden /></span>
        <span><strong>{title}</strong><small>{subtitle}</small></span>
      </button>
    );
  }

  return (
    <>
      <div className="work-split topology-layout">
        <Panel title="Topologia AEGIS" description="Reti e volumi come definiti in Docker Compose" label="Mappa statica">
          <div className="topology">
            <section className="topology-zone" aria-label="Rete edge">
              <div className="zone-heading"><code>edge</code><span>Accesso client</span></div>
              <div className="edge-nodes">{node("client")}<ArrowRight size={17} aria-hidden />{node("gateway")}</div>
            </section>
            <div className="topology-branch"><span>Gateway</span><ArrowDown size={16} aria-hidden /></div>
            <div className="topology-networks">
              <section className="topology-zone" aria-label="Rete backend">
                <div className="zone-heading"><code>backend</code><span>Rete interna</span></div>
                <div className="zone-services">{node("honest")}{node("poisoned")}</div>
              </section>
              <section className="topology-zone" aria-label="Rete control">
                <div className="zone-heading"><code>control</code><span>Rete interna</span></div>
                <div className="zone-services">{node("detection")}{node("evaluator")}</div>
                <div className="topology-branch"><span>Evaluator</span><ArrowDown size={15} aria-hidden /></div>
                <div className="zone-services">{node("opa")}{node("audit")}</div>
              </section>
            </div>
            <div className="topology-storage"><span>Volume Gateway</span>{node("gatewayAudit")}</div>
          </div>
        </Panel>
        <Panel title="Componente selezionato" label="Riferimento">
          <div className="work-body work-detail" aria-live="polite">
            <h3 className="topology-detail"><ShieldCheck size={19} aria-hidden />{item.title}</h3>
            <p>{item.role}</p>
            <Facts rows={[
              { label: "Tecnologia", value: item.tech },
              { label: "Rete / volume", value: item.networks, mono: true },
              { label: "Collegamenti", value: item.edges },
            ]} />
          </div>
        </Panel>
      </div>
      <Panel title="Percorso della richiesta">
        <div className="work-body work-stack">
          <div className="work-heading-row">
            <div className="segmented" role="group" aria-label="Flusso da visualizzare">
              <button aria-pressed={flow === "a"} onClick={() => setFlow("a")}>Flow A · Discovery</button>
              <button aria-pressed={flow === "b"} onClick={() => setFlow("b")}>Flow B · Esecuzione</button>
            </div>
            <code className="flow-operation">{active.operation}</code>
          </div>
          <ol className="path-steps" aria-label={active.title}>
            {active.steps.map(({ node: id, text }, index) => <li key={text}>
              <button aria-pressed={selected === id} onClick={() => setSelected(id)}>
                <span>{index + 1}</span><div><strong>{nodes[id].title}</strong><small>{text}</small></div>
              </button>
            </li>)}
          </ol>
          {flow === "b" && <p className="panel-muted">Un tool assente o con ammissione non valida viene rifiutato prima dell’inoltro.</p>}
        </div>
      </Panel>
    </>
  );
}
