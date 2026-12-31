"use client";

import { Search } from "lucide-react";
import * as Dialog from "@radix-ui/react-dialog";
import { useId, useRef, type ComponentProps, type ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { formatJson, literal, type Decision } from "@/lib/catalog";

export function Panel({ title, description, label, action, className = "", id, children }: {
  title: string; description?: string; label?: string; action?: ReactNode; className?: string; id?: string; children: ReactNode;
}) {
  return (
    <Card id={id} className={`panel work-panel ${className}`}>
      <div className="panel-header">
        <div><h2>{title}</h2>{description && <p>{description}</p>}</div>
        {label && <Badge className="data-label" variant="outline">{label}</Badge>}
        {action}
      </div>
      {children}
    </Card>
  );
}

export function revealDetail(id: string) {
  if (window.matchMedia("(max-width: 860px)").matches) {
    requestAnimationFrame(() => document.getElementById(id)?.scrollIntoView({ block: "start" }));
  }
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="work-empty" role="status">{children}</p>;
}

export function DecisionBadge({ value }: { value: Decision | "BLOCK" }) {
  return <Badge className="decision-badge" data-decision={value === "BLOCK" ? "DENY" : value}>{value}</Badge>;
}

export function SearchField({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (value: string) => void; placeholder: string;
}) {
  return (
    <label className="work-field work-search">
      <span>{label}</span>
      <span className="input-icon"><Search size={16} aria-hidden />
        <input type="search" value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} />
      </span>
    </label>
  );
}

export function SelectField({ label, children, ...props }: ComponentProps<"select"> & { label: string }) {
  const generated = useId();
  const id = props.id ?? generated;
  return <div className="work-field"><label htmlFor={id}>{label}</label><select {...props} id={id}>{children}</select></div>;
}

export function Pager({ page, total, pageSize, onChange }: { page: number; total: number; pageSize: number; onChange: (page: number) => void }) {
  const pages = Math.ceil(total / pageSize);
  if (pages <= 1) return null;
  return (
    <div className="work-pager" aria-label="Paginazione">
      <span aria-live="polite">{page * pageSize + 1}–{Math.min((page + 1) * pageSize, total)} di {total}</span>
      <Button variant="outline" size="sm" disabled={page === 0} onClick={() => onChange(page - 1)}>Indietro</Button>
      <Button variant="outline" size="sm" disabled={page + 1 >= pages} onClick={() => onChange(page + 1)}>Avanti</Button>
    </div>
  );
}

const tokens = /"(?:[^"\\]|\\.)*"\s*(?=:)|"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g;

export function JsonTokens({ text }: { text: string }) {
  const safe = literal(text);
  let offset = 0;
  const parts: ReactNode[] = [];
  for (const match of safe.matchAll(tokens)) {
    const start = match.index;
    const value = match[0];
    const end = start + value.length;
    const tone = value.startsWith('"') ? safe[end] === ":" ? "key" : "string" : /^[\d-]/.test(value) ? "number" : "literal";
    parts.push(safe.slice(offset, start), <span key={start} data-json={tone}>{value}</span>);
    offset = end;
  }
  return <>{parts}{safe.slice(offset)}</>;
}

export function JsonBlock({ value, label = "JSON" }: { value: unknown; label?: string }) {
  return <pre className="json-block" tabIndex={0} aria-label={label}><code><JsonTokens text={formatJson(value)} /></code></pre>;
}

export function JsonEditor({ id, value, change, errorId }: {
  id: string; value: string; change: (value: string) => void; errorId?: string;
}) {
  const highlight = useRef<HTMLPreElement>(null);
  return (
    <div className="json-editor">
      <pre ref={highlight} aria-hidden="true"><JsonTokens text={value + "\n"} /></pre>
      <textarea id={id} wrap="off" spellCheck={false} autoCapitalize="off" autoCorrect="off"
        aria-invalid={Boolean(errorId)} aria-describedby={errorId} value={value}
        maxLength={20000} onChange={(event) => change(event.target.value)}
        onScroll={(event) => {
          if (!highlight.current) return;
          highlight.current.scrollTop = event.currentTarget.scrollTop;
          highlight.current.scrollLeft = event.currentTarget.scrollLeft;
        }} />
    </div>
  );
}

export function Facts({ rows }: { rows: { label: string; value: ReactNode; mono?: boolean }[] }) {
  return (
    <dl className="work-facts">
      {rows.map(({ label, value, mono }) => <div key={label}><dt>{label}</dt><dd className={mono ? "font-mono" : ""}>{value}</dd></div>)}
    </dl>
  );
}

export function Confirmation({ open, onOpenChange, title, description, confirm, onConfirm, source = "Modalità demo", children }: {
  open: boolean; onOpenChange: (value: boolean) => void; title: string; description: string;
  confirm: string; onConfirm: () => void; source?: string; children?: ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="work-overlay" />
        <Dialog.Content className="work-dialog">
          <Badge className="data-label mb-3" variant="outline">{source}</Badge>
          <Dialog.Title className="work-dialog-title">{title}</Dialog.Title>
          <Dialog.Description className="work-dialog-copy">{description}</Dialog.Description>
          {children && <div className="mb-3">{children}</div>}
          <div className="work-actions">
            <Dialog.Close asChild><Button variant="outline">Annulla</Button></Dialog.Close>
            <Button onClick={onConfirm}>{confirm}</Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
