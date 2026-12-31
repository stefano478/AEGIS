import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { z } from "zod";
import { parseReport } from "@/lib/benchmark-report";
import { catalog, type JsonObject } from "@/lib/catalog";
import { approve, approvalId, auditSnapshot, quarantineSnapshot } from "@/lib/server/admin";
import {
  approvalActor, authorizeRequest, composeProject, gatewayBase,
  LiveError, reportPath, requestObject, response,
} from "@/lib/server/http";
import { discover, health, invoke, validToolName } from "@/lib/server/mcp";
import { deactivate, establish, issue, requireSession, take } from "@/lib/server/session";
import { argumentChecks } from "@/lib/server/validation";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
type Context = { params: Promise<{ action: string }> };
const prepareCall = z.strictObject({ name: z.string().refine(validToolName), mode: z.enum(["normal", "security"]), args: z.unknown() });
const prepareApproval = z.strictObject({ id: z.string().regex(approvalId) });
const confirm = z.strictObject({ confirmed: z.literal(true), ticket: z.string().regex(/^[A-Za-z0-9_-]{32}$/) });

function query(request: Request, forAudit = false) {
  const params = new URL(request.url).searchParams;
  const correlation = params.get("clientVersion") ?? undefined;
  if (params.size && (!forAudit || params.size !== 1 || !correlation || !/^0\.3\.0-web\+[a-f0-9-]{36}$/.test(correlation))) {
    throw new LiveError(400, "Parametri della richiesta non ammessi.");
  }
  return correlation;
}

async function readBenchmark(signal: AbortSignal) {
  const path = reportPath();
  if (!path) throw new LiveError(503, "Nessun report Evaluation Harness configurato lato server.");
  try {
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await file.stat();
      const limit = 2 << 20;
      if (!stat.isFile() || stat.size > limit) throw new LiveError(422, "Il report deve essere un file regolare entro 2 MiB.");
      const bytes = Buffer.alloc(limit + 1);
      let bytesRead = 0;
      while (bytesRead < bytes.length) {
        signal.throwIfAborted();
        const part = await file.read(bytes, bytesRead, bytes.length - bytesRead, bytesRead);
        if (!part.bytesRead) break;
        bytesRead += part.bytesRead;
      }
      if (bytesRead > limit) throw new LiveError(422, "Report oltre 2 MiB.");
      signal.throwIfAborted();
      return parseReport(JSON.parse(bytes.subarray(0, bytesRead).toString("utf8")));
    } finally { await file.close(); }
  } catch (error) {
    if (error instanceof LiveError) throw error;
    if (signal.aborted) throw new LiveError(499, "Lettura del report interrotta.");
    throw new LiveError(422, "Report Evaluation Harness indisponibile o non conforme.");
  }
}

function failure(error: unknown) {
  if (error instanceof LiveError) return response({ error: error.message }, error.status);
  if (error instanceof DOMException && error.name === "AbortError") return response({ error: "Richiesta interrotta." }, 499);
  if (error instanceof z.ZodError) return response({ error: "Campi della richiesta non validi." }, 400);
  return response({ error: "La fonte live ha restituito un errore non elaborabile." }, 502);
}

export async function GET(request: Request, { params }: Context) {
  try {
    authorizeRequest(request);
    if (request.method !== "GET") return response({ error: "Metodo non ammesso." }, 405);
    const { action } = await params;
    const correlation = query(request, action === "audit");
    if (action === "session") {
      gatewayBase();
      const project = composeProject();
      const actor = approvalActor();
      const benchmark = Boolean(reportPath());
      const session = establish(request);
      return response({ csrf: session.csrf, project, actor, benchmark }, 200, session.cookie);
    }
    const session = requireSession(request);
    const signal = AbortSignal.any([request.signal, session.lifetime.signal]);
    switch (action) {
      case "health": return response(await health(signal));
      case "catalog": {
        const snapshot = await discover(signal);
        signal.throwIfAborted();
        session.catalog = snapshot;
        return response(snapshot);
      }
      case "audit": return response(await auditSnapshot(signal, correlation));
      case "quarantine": return response(await quarantineSnapshot(signal));
      case "benchmark": return response(await readBenchmark(signal));
      default: return response({ error: "Operazione live sconosciuta." }, 404);
    }
  } catch (error) { return failure(error); }
}

export async function POST(request: Request, { params }: Context) {
  try {
    authorizeRequest(request);
    const session = requireSession(request);
    const { action } = await params;
    query(request);
    const signal = AbortSignal.any([request.signal, session.lifetime.signal]);
    const body = await requestObject(request, signal);
    signal.throwIfAborted();
    switch (action) {
      case "deactivate": return response({ ok: true }, 200, deactivate(request));
      case "review-call": {
        const { name, mode, args } = prepareCall.parse(body);
        const live = session.catalog?.tools.find((item) => item.name === name);
        const fixture = mode === "security" ? catalog.find((item) => item.descriptor.tool_id === name) : undefined;
        if ((mode === "normal" && !live) || (mode === "security" && !fixture)) {
          throw new LiveError(422, mode === "normal"
            ? "Seleziona un tool dal catalogo live acquisito in questa sessione."
            : "Il test di sicurezza accetta solo identificativi del dataset AEGIS.");
        }
        const schema = live?.inputSchema ?? fixture?.descriptor.input_schema as JsonObject | undefined;
        const validated = argumentChecks(args, schema);
        return response({ ticket: issue(session, { kind: "call", name, args: validated }),
          schemaSource: live?.inputSchema ? "Gateway" : schema ? "dataset AEGIS" : "oggetto JSON" });
      }
      case "call": {
        const { ticket } = confirm.parse(body);
        if (session.busy) throw new LiveError(409, "Un’altra chiamata è già in corso.");
        const reviewed = take(session, ticket, "call");
        if (reviewed.kind !== "call") throw new LiveError(409, "Conferma non valida.");
        session.busy = true;
        try { return response(await invoke(reviewed.name, reviewed.args, signal)); }
        finally { session.busy = false; }
      }
      case "review-approval": {
        const actor = approvalActor();
        if (!actor) throw new LiveError(403, "Quarantena live in sola lettura.");
        const { id } = prepareApproval.parse(body);
        const snapshot = await quarantineSnapshot(signal);
        const pending = snapshot.rows.find((row) => row.id === id && row.status === "pending");
        if (!pending) throw new LiveError(409, "La richiesta non è più in stato pending.");
        return response({ actor, row: pending, project: snapshot.project,
          ticket: issue(session, { kind: "approve", id, actor }) });
      }
      case "approve": {
        if (!approvalActor()) throw new LiveError(403, "Quarantena live in sola lettura.");
        const { ticket } = confirm.parse(body);
        const reviewed = take(session, ticket, "approve");
        if (reviewed.kind !== "approve") throw new LiveError(409, "Conferma non valida.");
        return response(await approve(reviewed.id, reviewed.actor, signal));
      }
      default: return response({ error: "Operazione live sconosciuta." }, 404);
    }
  } catch (error) { return failure(error); }
}
