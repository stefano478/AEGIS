import { randomUUID } from "node:crypto";
import type { JsonObject } from "@/lib/catalog";
import type { GatewayHealth, LiveCall, LiveCatalog, LiveTool } from "@/lib/live-types";
import { boundedText, gatewayBase, LiveError, stopAfter } from "./http";

const preferred = "2025-11-25";
const protocols = new Set([preferred, "2025-06-18", "2025-03-26"]);
const maxBody = 8 << 20;
const maxPayload = () => new LiveError(502, "Risposta MCP oltre 8 MiB.");
const timeoutMs = 30_000;

export function object(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export const validToolName = (name: string) => /^[A-Za-z0-9_.-]{1,128}$/.test(name);

class RpcFailure extends Error {
  constructor(public readonly httpStatus: number, public readonly rpcCode?: number, message = "Richiesta MCP rifiutata.") {
    super(message);
  }
}

async function parseSse(response: Response, id: number) {
  if (!response.body) throw new LiveError(502, "Stream MCP vuoto.");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let pending = "";
  let data: string[] = [];
  let bytes = 0;
  function line(text: string): JsonObject | undefined {
    if (text.startsWith("data:")) data.push(text.slice(5).replace(/^ /, ""));
    if (text !== "" || data.length === 0) return;
    const value: unknown = JSON.parse(data.join("\n"));
    data = [];
    if (object(value) && value.id === id) return value;
  }
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) {
        const last = line(pending + decoder.decode()) ?? line("");
        if (last) return last;
        throw new LiveError(502, "Stream MCP chiuso prima della risposta.");
      }
      bytes += next.value.byteLength;
      if (bytes > maxBody) throw maxPayload();
      pending += decoder.decode(next.value, { stream: true });
      let newline: number;
      while ((newline = pending.indexOf("\n")) >= 0) {
        const result = line(pending.slice(0, newline).replace(/\r$/, ""));
        pending = pending.slice(newline + 1);
        if (result) return result;
      }
    }
  } finally { void reader.cancel().catch(() => undefined); }
}

class Session {
  readonly url: string;
  private sequence = 0;
  private sessionId?: string;
  protocol = preferred;
  lastStatus?: number;

  constructor(private readonly signal: AbortSignal) { this.url = gatewayBase() + "/mcp"; }

  private headers() {
    return {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": this.protocol,
      ...(this.sessionId ? { "Mcp-Session-Id": this.sessionId } : {}),
    };
  }

  private async send(method: string, params: JsonObject | undefined, notification = false) {
    const id = ++this.sequence;
    this.lastStatus = undefined;
    const reply = await fetch(this.url, { method: "POST", cache: "no-store", redirect: "error", signal: this.signal,
      headers: this.headers(), body: JSON.stringify({ jsonrpc: "2.0", ...(!notification && { id }), method, ...(params && { params }) }) });
    this.lastStatus = reply.status;
    if (method === "initialize" && reply.ok) {
      const token = reply.headers.get("mcp-session-id");
      if (token) {
        if (!/^[\x21-\x7e]{1,512}$/.test(token)) throw new LiveError(502, "ID di sessione MCP non valido.");
        this.sessionId = token;
      }
    }
    const media = reply.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (notification && reply.ok) { void reply.body?.cancel().catch(() => undefined); return; }
    if (!reply.ok) {
      let payload: unknown;
      try {
        if (media === "application/json") payload = JSON.parse(await boundedText(reply.body, maxBody, maxPayload()));
        else void reply.body?.cancel().catch(() => undefined);
      } catch (error) {
        if (this.signal.aborted) throw error;
      }
      const issue = object(payload) && object(payload.error) ? payload.error : undefined;
      throw new RpcFailure(reply.status, typeof issue?.code === "number" ? issue.code : undefined,
        typeof issue?.message === "string" ? issue.message.slice(0, 2048) : `Gateway HTTP ${reply.status}.`);
    }
    let payload: unknown;
    if (media === "text/event-stream") payload = await parseSse(reply, id);
    else if (media === "application/json") payload = JSON.parse(await boundedText(reply.body, maxBody, maxPayload()));
    else { void reply.body?.cancel().catch(() => undefined); throw new LiveError(502, "Content-Type MCP non supportato."); }
    if (!object(payload) || payload.jsonrpc !== "2.0" || payload.id !== id) {
      throw new LiveError(502, "Risposta JSON-RPC non correlabile.");
    }
    if (object(payload.error) && typeof payload.error.code === "number") {
      throw new RpcFailure(reply.status, payload.error.code,
        typeof payload.error.message === "string" ? payload.error.message.slice(0, 2048) : undefined);
    }
    if (!object(payload.result)) throw new LiveError(502, "Risultato MCP assente.");
    return payload.result;
  }

  async connect(version: string) {
    const hello = await this.send("initialize", {
      protocolVersion: preferred, capabilities: {}, clientInfo: { name: "aegis-web-dashboard", version },
    });
    const versionReceived = hello?.protocolVersion;
    if (typeof versionReceived !== "string" || !protocols.has(versionReceived)) {
      throw new LiveError(502, "Versione MCP non supportata dal client.");
    }
    this.protocol = versionReceived;
    await this.send("notifications/initialized", undefined, true);
  }

  list(cursor?: string) { return this.send("tools/list", cursor ? { cursor } : {}); }
  call(name: string, args: JsonObject) { return this.send("tools/call", { name, arguments: args }); }

  async close() {
    if (!this.sessionId) return;
    try {
      const reply = await fetch(this.url, { method: "DELETE", redirect: "error", cache: "no-store",
        signal: AbortSignal.timeout(600), headers: this.headers() });
      void reply.body?.cancel().catch(() => undefined);
    } catch { /* Cleanup is best effort even after the caller cancelled. */ }
  }
}

export async function health(signal: AbortSignal): Promise<GatewayHealth> {
  const url = gatewayBase() + "/health";
  try {
    const reply = await fetch(url, { signal: stopAfter(signal, 3000), cache: "no-store", redirect: "error" });
    const body = (await boundedText(reply.body, 4096, new LiveError(502, "Risposta health troppo grande.")).catch(() => "")).trim();
    const ready = reply.status === 200 && body === "ok";
    return { reachable: true, ready, status: reply.status, capturedAt: new Date().toISOString(),
      message: ready ? "Gateway pronto." : `Il Gateway ha risposto HTTP ${reply.status}, readiness non confermata.` };
  } catch {
    return { reachable: false, ready: false, status: null, capturedAt: new Date().toISOString(),
      message: "La sonda non ha ottenuto una risposta utilizzabile entro il limite." };
  }
}

function descriptor(value: unknown): LiveTool {
  if (!object(value) || typeof value.name !== "string" || !value.name || value.name.length > 256) {
    throw new LiveError(502, "Descrittore MCP senza identificativo valido.");
  }
  if (value.inputSchema !== undefined && !object(value.inputSchema)) {
    throw new LiveError(502, "Descrittore MCP con schema di input non valido.");
  }
  return { name: value.name, title: typeof value.title === "string" ? value.title : undefined,
    description: typeof value.description === "string" ? value.description : "",
    inputSchema: object(value.inputSchema) ? value.inputSchema : undefined,
    outputSchema: object(value.outputSchema) ? value.outputSchema : undefined };
}

export async function discover(requestSignal: AbortSignal): Promise<LiveCatalog> {
  const started = performance.now();
  const signal = stopAfter(requestSignal, timeoutMs);
  const session = new Session(signal);
  const seen = new Set<string>();
  const names = new Set<string>();
  const tools: LiveTool[] = [];
  let cursor: string | undefined;
  let bytes = 0;
  try {
    await session.connect("0.3.0-web");
    do {
      const page = await session.list(cursor);
      if (!Array.isArray(page?.tools)) throw new LiveError(502, "tools/list non ha restituito un catalogo.");
      for (const raw of page.tools) {
        const item = descriptor(raw);
        if (names.has(item.name)) throw new LiveError(502, "Identificativo duplicato nel catalogo MCP.");
        names.add(item.name);
        tools.push(item);
        bytes += Buffer.byteLength(JSON.stringify(item));
      }
      if (tools.length > 2000 || bytes > maxBody) throw new LiveError(502, "Catalogo oltre il limite locale.");
      if (page.nextCursor != null && typeof page.nextCursor !== "string") throw new LiveError(502, "Cursore MCP non valido.");
      cursor = typeof page.nextCursor === "string" && page.nextCursor ? page.nextCursor : undefined;
      if (cursor) {
        if (cursor.length > 2048 || seen.has(cursor) || seen.size >= 100) throw new LiveError(502, "Paginazione MCP non valida o oltre il limite.");
        seen.add(cursor);
      }
    } while (cursor);
    return { tools, protocol: session.protocol, durationMs: performance.now() - started, capturedAt: new Date().toISOString() };
  } catch (error) {
    if (requestSignal.aborted) throw new LiveError(499, "Attesa discovery annullata.");
    if (signal.aborted) throw new LiveError(504, "Timeout della discovery MCP.");
    if (error instanceof LiveError) throw error;
    throw new LiveError(502, error instanceof RpcFailure ? error.message : "Gateway non raggiungibile o risposta MCP non valida.");
  } finally { await session.close(); }
}

export async function invoke(name: string, args: JsonObject, requestSignal: AbortSignal): Promise<LiveCall> {
  const signal = stopAfter(requestSignal, timeoutMs);
  const session = new Session(signal);
  const version = "0.3.0-web+" + randomUUID();
  const timestamp = new Date().toISOString();
  let phase: LiveCall["phase"] = "initialize";
  let start = performance.now();
  try {
    await session.connect(version);
    phase = "tools/call";
    start = performance.now();
    const result = await session.call(name, args);
    if (!result || (!Array.isArray(result.content) && !object(result.structuredContent))) {
      throw new LiveError(502, "Risposta tools/call incompleta.");
    }
    return { name, phase, timestamp, status: result.isError === true ? "tool-error" : "success",
      durationMs: performance.now() - start, httpStatus: session.lastStatus, clientVersion: version, result };
  } catch (error) {
    const rpc = error instanceof RpcFailure ? error : undefined;
    const status = requestSignal.aborted ? "cancelled" : signal.aborted || [408, 504].includes(rpc?.httpStatus ?? 0)
      ? "timeout" : rpc && rpc.httpStatus < 500 && !(phase === "tools/call" && rpc.httpStatus === 404)
        ? "refused" : "transport-error";
    const message = status === "timeout" || status === "cancelled"
      ? "Attesa terminata. Se la chiamata è partita, l’esito remoto resta da verificare."
      : error instanceof LiveError || rpc ? (error as Error).message : "Gateway non raggiungibile o risposta MCP non valida.";
    return { name, phase, timestamp, status, durationMs: performance.now() - start, httpStatus: session.lastStatus,
      clientVersion: phase === "tools/call" ? version : undefined, rpcCode: rpc?.rpcCode, message };
  } finally { await session.close(); }
}
