import { randomBytes } from "node:crypto";
import type { JsonObject } from "@/lib/catalog";
import type { LiveCatalog } from "@/lib/live-types";
import { LiveError } from "./http";

const cookieName = "aegis_live";
const maxAge = 8 * 60 * 60;
const ticketAge = 90_000;
const sessions = new Map<string, Session>();
const random = () => randomBytes(24).toString("base64url");
type Action = { kind: "call"; name: string; args: JsonObject } | { kind: "approve"; id: string; actor: string };

export type Session = {
  csrf: string;
  expires: number;
  lifetime: AbortController;
  tickets: Map<string, { action: Action; expires: number }>;
  catalog?: LiveCatalog;
  busy?: boolean;
};

function key(request: Request) {
  return request.headers.get("cookie")?.split(";").map((part) => part.trim())
    .find((part) => part.startsWith(cookieName + "="))?.slice(cookieName.length + 1);
}

function revoke(id: string) {
  sessions.get(id)?.lifetime.abort();
  sessions.delete(id);
}

export function establish(request: Request) {
  if (request.headers.get("x-aegis-intent") !== "activate-live") throw new LiveError(403, "Attivazione live esplicita richiesta.");
  for (const [id, value] of sessions) if (value.expires <= performance.now()) revoke(id);
  const previous = key(request);
  if (previous) revoke(previous);
  if (sessions.size >= 64) throw new LiveError(429, "Troppe sessioni live aperte.");
  const id = random();
  const csrf = random();
  sessions.set(id, { csrf, expires: performance.now() + maxAge * 1000, lifetime: new AbortController(), tickets: new Map() });
  return { csrf, cookie: `${cookieName}=${id}; HttpOnly; SameSite=Strict; Path=/api/live; Max-Age=${maxAge}` };
}

export function requireSession(request: Request) {
  const id = key(request);
  const session = id ? sessions.get(id) : undefined;
  if (!session || session.expires <= performance.now() || request.headers.get("x-aegis-csrf") !== session.csrf) {
    throw new LiveError(403, "Sessione live assente o scaduta. Riseleziona la modalità live.");
  }
  return session;
}

export function deactivate(request: Request) {
  const id = key(request);
  if (id) revoke(id);
  return `${cookieName}=; HttpOnly; SameSite=Strict; Path=/api/live; Max-Age=0`;
}

export function issue(session: Session, action: Action) {
  if (session.lifetime.signal.aborted) throw new LiveError(403, "Sessione live terminata.");
  for (const [id, value] of session.tickets) if (value.expires <= performance.now()) session.tickets.delete(id);
  if (session.tickets.size >= 8) throw new LiveError(429, "Troppe conferme in attesa.");
  const ticket = random();
  session.tickets.set(ticket, { action, expires: performance.now() + ticketAge });
  return ticket;
}

export function take(session: Session, ticket: string, type: Action["kind"]) {
  const item = session.tickets.get(ticket);
  if (item?.action.kind === type) session.tickets.delete(ticket);
  if (!item || item.expires <= performance.now() || item.action.kind !== type) {
    throw new LiveError(409, "Conferma scaduta o già utilizzata. Prepara una nuova richiesta.");
  }
  return item.action;
}
