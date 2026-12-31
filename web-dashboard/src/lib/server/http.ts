import { isAbsolute } from "node:path";

export class LiveError extends Error {
  constructor(public readonly status: number, message: string) { super(message); }
}

function loopbackOrigin(value: string) {
  return /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(value) &&
    Number(value.split(":")[2]) <= 65535 && new URL(value).origin === value;
}

export function endpointOrigin() {
  const value = process.env.AEGIS_WEB_ORIGIN ?? "http://127.0.0.1:3100";
  if (!loopbackOrigin(value)) throw new LiveError(503, "Configurazione dell’origine web non valida.");
  return value;
}

export function authorizeRequest(request: Request) {
  const origin = endpointOrigin();
  const host = request.headers.get("host");
  if (host !== new URL(origin).host ||
    (request.headers.has("origin") && request.headers.get("origin") !== origin) ||
    ["cross-site", "same-site"].includes(request.headers.get("sec-fetch-site") ?? "")) {
    throw new LiveError(403, "Host o origine non autorizzati.");
  }
  if (request.method === "POST") {
    if (request.headers.get("origin") !== origin) throw new LiveError(403, "Origine richiesta per questa operazione.");
    if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
      throw new LiveError(415, "È richiesto un corpo JSON.");
    }
  }
}

export function gatewayBase() {
  const value = process.env.AEGIS_LIVE_GATEWAY ?? "";
  if (!loopbackOrigin(value) || value === endpointOrigin()) {
    throw new LiveError(503, "Configura AEGIS_LIVE_GATEWAY con l’origine HTTP loopback del Gateway.");
  }
  return value;
}

export function composeProject() {
  const name = process.env.AEGIS_LIVE_PROJECT;
  if (name && !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(name)) {
    throw new LiveError(503, "Progetto Compose configurato non valido.");
  }
  return name || null;
}

export function approvalActor() {
  const actor = process.env.AEGIS_ADMIN_ACTOR;
  if (process.env.AEGIS_LIVE_APPROVALS !== "1" || !composeProject() ||
    !actor || !/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/.test(actor)) return null;
  return actor;
}

export function reportPath() {
  const value = process.env.AEGIS_BENCHMARK_REPORT;
  if (value && !isAbsolute(value)) throw new LiveError(503, "Il percorso del report deve essere assoluto.");
  return value;
}

export const stopAfter = (signal: AbortSignal, milliseconds: number) =>
  AbortSignal.any([signal, AbortSignal.timeout(milliseconds)]);

export async function boundedText(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  tooLarge: LiveError,
  signal?: AbortSignal,
) {
  if (!body) return "";
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let used = 0;
  const cancel = () => { void reader.cancel().catch(() => undefined); };
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    signal?.throwIfAborted();
    for (;;) {
      const { value, done } = await reader.read();
      signal?.throwIfAborted();
      if (done) return text + decoder.decode();
      used += value.byteLength;
      if (used > maxBytes) throw tooLarge;
      text += decoder.decode(value, { stream: true });
    }
  } finally { signal?.removeEventListener("abort", cancel); cancel(); }
}

export async function requestObject(request: Request, signal = request.signal): Promise<Record<string, unknown>> {
  const reading = stopAfter(signal, 5000);
  try {
    const body = await boundedText(request.body, 64 << 10, new LiveError(413, "Corpo oltre il limite di 64 KiB."), reading);
    const data: unknown = JSON.parse(body);
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error();
    return data as Record<string, unknown>;
  } catch (issue) {
    if (issue instanceof LiveError) throw issue;
    if (signal.aborted) throw new LiveError(499, "Richiesta interrotta o sessione terminata.");
    if (reading.aborted) throw new LiveError(408, "Tempo di lettura del corpo JSON scaduto.");
    throw new LiveError(400, "Corpo JSON non valido.");
  }
}

export function response(data: unknown, status = 200, cookie?: string) {
  return Response.json(data, { status, headers: {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...(cookie ? { "Set-Cookie": cookie } : {}),
  } });
}
