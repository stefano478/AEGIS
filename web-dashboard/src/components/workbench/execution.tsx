"use client";

import { useState } from "react";
import { Play, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { blockedTools, exposedTools, literal, type JsonObject } from "@/lib/catalog";
import { exampleArguments, validateArguments } from "@/lib/argument-validation";
import { decimal } from "@/lib/benchmark-report";
import { utcTime, useDemo, type DemoExecution } from "@/lib/demo-state";
import { Confirmation, DecisionBadge, Empty, Facts, JsonBlock, JsonEditor, Panel, SelectField } from "./shared";

const modes = { normal: exposedTools, security: blockedTools } as const;

export function ExecutionPage() {
  const { execute, history } = useDemo();
  const [mode, setMode] = useState<DemoExecution["mode"]>("normal");
  const [toolId, setToolId] = useState(exposedTools[0].id);
  const [input, setInput] = useState(() => exampleArguments(exposedTools[0]));
  const [errors, setErrors] = useState<string[]>([]);
  const [confirmation, setConfirmation] = useState<JsonObject | null>(null);
  const [selectedCall, setSelectedCall] = useState<string>();
  const available = modes[mode];
  const tool = available.find(({ id }) => id === toolId) ?? available[0];
  const call = history.find(({ id }) => id === selectedCall) ?? history[0];

  function select(nextMode: DemoExecution["mode"], id: string) {
    const next = modes[nextMode].find((item) => item.id === id) ?? modes[nextMode][0];
    setMode(nextMode); setToolId(next.id); setInput(exampleArguments(next)); setErrors([]);
  }

  function review() {
    const result = validateArguments(input, tool.descriptor.input_schema);
    if ("errors" in result) setErrors(result.errors);
    else { setErrors([]); setConfirmation(result.data); }
  }

  function confirm() {
    if (!confirmation) return;
    const run = execute(tool, mode, confirmation);
    setSelectedCall(run.id);
    setConfirmation(null);
  }

  return (
    <>
      <div className="work-split work-equal">
        <Panel title="Richiesta" description="Prepara gli argomenti per la simulazione locale." label="Flow B">
          <div className="work-body work-stack">
            <div className="segmented" role="group" aria-label="Modalità di esecuzione">
              <button aria-pressed={mode === "normal"} onClick={() => select("normal", exposedTools[0].id)}>Normale</button>
              <button aria-pressed={mode === "security"} onClick={() => select("security", blockedTools[0].id)}>Test di sicurezza</button>
            </div>
            <SelectField label="Tool" value={tool.id} onChange={(event) => select(mode, event.target.value)}>
              {available.map((item) => <option key={item.id} value={item.id}>{literal(item.descriptor.tool_id)}</option>)}
            </SelectField>
            <details className="work-details">
              <summary>Schema degli argomenti</summary>
              <JsonBlock value={tool.descriptor.input_schema} label="Schema argomenti" />
            </details>
            <label className="work-field" htmlFor="arguments"><span>Argomenti JSON</span></label>
            <JsonEditor id="arguments" value={input} errorId={errors.length ? "arguments-errors" : undefined}
              change={(value) => { setInput(value); setErrors([]); }} />
            {errors.length > 0 && <ul className="work-error" id="arguments-errors" role="alert">{errors.map((error) => <li key={error}>{error}</li>)}</ul>}
            <div className="work-actions">
              <Button variant="outline" onClick={() => { setInput(exampleArguments(tool)); setErrors([]); }}>Ripristina esempio</Button>
              <Button onClick={review}><Play size={16} /> Simula esecuzione</Button>
            </div>
          </div>
        </Panel>
        <Panel title="Risposta" description="Esito generato dalla simulazione, con latenza dimostrativa." label="Simulato">
          {call ? (
            <div className="work-body work-stack" aria-live="polite">
              <Facts rows={[
                { label: "Esito", value: <DecisionBadge value={call.decision} /> },
                { label: "Latenza simulata", value: `${decimal(call.latencyMs)} ms`, mono: true },
                { label: "Correlazione", value: call.id, mono: true },
              ]} />
              <JsonBlock value={call.response} label="Risposta JSON" />
              <details className="work-details"><summary>Argomenti della richiesta</summary><JsonBlock value={call.args} /></details>
            </div>
          ) : (
            <div className="work-placeholder"><Terminal size={24} aria-hidden /><Empty>Conferma una simulazione per vedere la risposta.</Empty></div>
          )}
        </Panel>
      </div>
      <Panel title="Cronologia della sessione" label={String(history.length)}>
        {!history.length ? <Empty>Nessuna simulazione confermata in questa sessione.</Empty> : (
          <Table aria-label="Cronologia esecuzioni" className="work-table">
            <TableHeader><TableRow><TableHead>Tool</TableHead><TableHead>Esito</TableHead><TableHead className="compact-column">Modalità</TableHead><TableHead className="text-right">Ora UTC</TableHead></TableRow></TableHeader>
            <TableBody>{history.map((item) => (
              <TableRow key={item.id} data-selected={call?.id === item.id}>
                <TableCell><button className="row-select font-mono" aria-pressed={call?.id === item.id} onClick={() => setSelectedCall(item.id)}>{item.tool.descriptor.tool_id}</button></TableCell>
                <TableCell><DecisionBadge value={item.decision} /></TableCell>
                <TableCell className="compact-column">{item.mode === "normal" ? "Normale" : "Test di sicurezza"}</TableCell>
                <TableCell className="text-right font-mono">{utcTime.format(new Date(item.timestamp))}</TableCell>
              </TableRow>
            ))}</TableBody>
          </Table>
        )}
      </Panel>
      <Confirmation open={confirmation !== null} onOpenChange={(open) => { if (!open) setConfirmation(null); }}
        title="Conferma esecuzione simulata" description={`La simulazione di ${tool.descriptor.tool_id} usa solo lo stato locale e genera eventi audit dimostrativi.`}
        confirm="Conferma simulazione" onConfirm={confirm} />
    </>
  );
}
