import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import type { JsonObject } from "@/lib/catalog";
import type { AuditSnapshot, LiveAuditRow, QuarantineRecord, QuarantineSnapshot, Source } from "@/lib/live-types";
import { adminHelper } from "./admin-helper";
import { approvalActor, composeProject, gatewayBase, LiveError, stopAfter } from "./http";
import { object } from "./mcp";

const maxArchive = 32 << 20;
export const approvalId = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;
type Service = "gateway" | "evaluator";

function docker(args: string[], signal: AbortSignal, input?: Buffer): Promise<{ stdout: Buffer; stderr: string; code: number }> {
  return new Promise((resolve, reject) => {
    const desktopSocket = join(homedir(), ".docker/run/docker.sock");
    const socket = process.env.AEGIS_DOCKER_SOCKET ?? (existsSync(desktopSocket) ? desktopSocket : "/var/run/docker.sock");
    if (!isAbsolute(socket) || /[\r\n]/.test(socket)) {
      reject(new LiveError(503, "Socket Docker locale non valido."));
      return;
    }
    const env = { ...process.env };
    delete env.DOCKER_CONTEXT;
    delete env.DOCKER_HOST;
    const child = spawn("docker", ["--host", "unix://" + socket, ...args], { stdio: ["pipe", "pipe", "pipe"], signal, env });
    const data: Buffer[] = [];
    let size = 0;
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxArchive + 1) {
        child.kill();
        reject(new LiveError(502, "Output Docker oltre il limite."));
      } else data.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => { if (stderr.length < 8192) stderr += chunk.toString("utf8").slice(0, 8192 - stderr.length); });
    child.stdin.on("error", () => { /* The process exit supplies the result. */ });
    child.stdin.end(input);
    child.on("error", () => reject(new LiveError(502, "Docker CLI non accessibile o richiesta interrotta.")));
    child.on("close", (code) => {
      if (code === null) reject(new LiveError(502, "Operazione Docker interrotta."));
      else resolve({ stdout: Buffer.concat(data), stderr, code });
    });
  });
}

function projectRequired() {
  const name = composeProject();
  if (!name) throw new LiveError(503, "Fonte amministrativa assente. Configura il progetto Compose autorizzato.");
  return name;
}

async function container(project: string, service: Service, signal: AbortSignal, includeStopped = false) {
  const result = await docker(["ps", ...(includeStopped ? ["-a"] : []), "--no-trunc", "--filter", `label=com.docker.compose.project=${project}`,
    "--filter", `label=com.docker.compose.service=${service}`, "--format", "{{.ID}}"], signal);
  const id = result.stdout.toString("utf8").trim();
  if (result.code !== 0 || !/^[a-f0-9]{64}$/.test(id)) {
    throw new LiveError(502, `Atteso un solo container ${includeStopped ? "configurato" : "attivo"} per ${project}/${service}.`);
  }
  return id;
}

async function authorizedGateway(project: string, signal: AbortSignal) {
  const id = await container(project, "gateway", signal, true);
  const binding = await docker(["inspect", "--format", "{{json .HostConfig.PortBindings}}", id], signal);
  const expected = new URL(gatewayBase());
  let map: unknown;
  try { map = JSON.parse(binding.stdout.toString("utf8")); } catch { map = null; }
  const ports = object(map) ? map["8080/tcp"] : undefined;
  const entry = Array.isArray(ports) && ports.length === 1 ? ports[0] : undefined;
  if (binding.code !== 0 || !object(entry) || entry.HostIp !== expected.hostname || entry.HostPort !== expected.port) {
    throw new LiveError(403, "Il Gateway configurato non coincide con la porta loopback del progetto Compose.");
  }
  return id;
}

async function archive(id: string, file: "gateway-audit.jsonl" | "audit.jsonl", signal: AbortSignal) {
  const result = await docker(["exec", id, "head", "-c", String(maxArchive + 1), "/data/" + file], signal);
  if (result.code !== 0 || result.stdout.length > maxArchive) {
    throw new LiveError(502, `${file} non disponibile o oltre 32 MiB.`);
  }
  return result.stdout;
}

const text = (value: unknown) => typeof value === "string" ? value : "";

function parseAudit(bytes: Buffer, source: LiveAuditRow["source"]): LiveAuditRow[] {
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes).split(/\r?\n/).filter((line) => line.trim()).map((line, index) => {
    const raw: unknown = JSON.parse(line);
    if (!object(raw)) throw new LiveError(502, "Record audit non valido.");
    const event = source === "Evaluator" ? raw.event : raw;
    if (!object(event)) throw new LiveError(502, "Evento Evaluator non valido.");
    const verdict: JsonObject = object(event.verdict) ? event.verdict : {};
    return {
      key: `${source}-${index}`, source, timestamp: text(event.timestamp), kind: text(event.event_type),
      tool: text(event.tool_id) || text(event.tool), server: text(event.server_id) || text(event.backend),
      decision: text(event.decision), fingerprint: text(event.fingerprint) || text(event.observed_fingerprint),
      eventId: text(event.event_id) || text(event.request_id) || (typeof event.request_id === "number" ? String(event.request_id) : ""),
      policyAuditId: text(event.policy_audit_event_id), clientVersion: text(event.client_version),
      verdict: text(verdict.label), reasonCodes: Array.isArray(verdict.reason_codes)
        ? verdict.reason_codes.filter((reason): reason is string => typeof reason === "string")
        : [],
      raw,
    };
  });
}

async function resultOf<T>(work: Promise<T>, label: string): Promise<Source<T>> {
  try { return { data: await work }; }
  catch (error) { return { error: error instanceof LiveError ? error.message : `${label}: formato o acquisizione non validi.` }; }
}

export async function auditSnapshot(requestSignal: AbortSignal, clientVersion?: string): Promise<AuditSnapshot> {
  const project = projectRequired();
  const signal = stopAfter(requestSignal, 25_000);
  const gatewayId = await authorizedGateway(project, signal);
  async function getGateway() {
    const id = gatewayId;
    const rows = parseAudit(await archive(id, "gateway-audit.jsonl", signal), "Gateway");
    return (clientVersion ? rows.filter((event) => event.clientVersion === clientVersion) : rows).slice(-600).reverse();
  }
  async function getEvaluator() {
    const id = await container(project, "evaluator", signal);
    const bytes = await archive(id, "audit.jsonl", signal);
    const rows = await resultOf(Promise.resolve().then(() => parseAudit(bytes, "Evaluator")), "Audit Evaluator");
    const verify = await resultOf(docker(["exec", "-i", id, "python", "-c", adminHelper, "verify"], signal, bytes), "Verificatore Evaluator");
    let integrity: AuditSnapshot["integrity"] = { status: "unavailable", message: "Verificatore Evaluator indisponibile." };
    if ("data" in verify) {
      const stdout = verify.data.stdout.toString("utf8").trim();
      const invalid = verify.data.stderr.split("\n").find((line) => line.startsWith("invalid:"));
      if (verify.data.code === 0 && /^valid: \d+ records; last sequence /i.test(stdout)) {
        integrity = { status: "valid", message: stdout.slice(0, 600) };
      } else if (invalid) {
        integrity = { status: "invalid", message: invalid.slice(0, 600) };
      }
    }
    return { rows, integrity };
  }

  const [gateway, evaluator] = await Promise.all([resultOf(getGateway(), "Audit Gateway"), resultOf(getEvaluator(), "Audit Evaluator")]);
  let evaluatorRows: Source<LiveAuditRow[]> = "data" in evaluator ? evaluator.data.rows : { error: evaluator.error };
  if ("data" in evaluatorRows) {
    const ids = new Set("data" in gateway ? gateway.data.map((event) => event.policyAuditId).filter(Boolean) : []);
    const linked = evaluatorRows.data.filter((event) => ids.has(event.eventId));
    if (clientVersion) evaluatorRows = { data: linked.slice(-600).reverse() };
    else {
      const present = new Set(evaluatorRows.data.slice(-600).map(({ key }) => key));
      evaluatorRows = { data: [...evaluatorRows.data.slice(-600).reverse(), ...linked.filter(({ key }) => !present.has(key))] };
    }
  }
  return { project, capturedAt: new Date().toISOString(), gateway, evaluator: evaluatorRows,
    integrity: "data" in evaluator ? evaluator.data.integrity : { status: "unavailable", message: evaluator.error } };
}

export async function quarantineSnapshot(requestSignal: AbortSignal): Promise<QuarantineSnapshot> {
  const project = projectRequired();
  const signal = stopAfter(requestSignal, 25_000);
  await authorizedGateway(project, signal);
  const id = await container(project, "evaluator", signal);
  const result = await docker(["exec", id, "python", "-c", adminHelper, "quarantine"], signal);
  if (result.code !== 0) throw new LiveError(502, "La CLI non ha potuto acquisire lo snapshot SQLite in sola lettura.");
  const output: unknown = JSON.parse(result.stdout.toString("utf8"));
  if (!object(output) || typeof output.listing !== "string" || !object(output.details)) {
    throw new LiveError(502, "Output della CLI di quarantena non valido.");
  }
  const details = output.details;
  const lines = output.listing.trim() === "no approval requests" ? [] : output.listing.split(/\r?\n/).filter(Boolean);
  const rows: QuarantineRecord[] = lines.map((line) => {
    const [id, status, server, tool, fingerprint] = line.split("\t");
    if (!approvalId.test(id) || (status !== "pending" && status !== "active") || !server || !tool || !fingerprint) {
      throw new LiveError(502, "Richiesta di quarantena non valida.");
    }
    const show = details[id];
    if (typeof show !== "string") throw new LiveError(502, "Dettaglio della richiesta assente nello snapshot.");
    const fields = Object.fromEntries(show.split("\n").flatMap((item) => {
      const colon = item.indexOf(": ");
      return colon > 0 ? [[item.slice(0, colon), item.slice(colon + 2)]] : [];
    }));
    return { id, status, server, tool, fingerprint, detail: fields };
  });
  return { project, capturedAt: new Date().toISOString(), rows };
}

export async function approve(requestId: string, actor: string, requestSignal: AbortSignal) {
  if (!approvalId.test(requestId) || actor !== approvalActor()) throw new LiveError(403, "Approvazione live non abilitata.");
  const project = projectRequired();
  const signal = stopAfter(requestSignal, 25_000);
  await authorizedGateway(project, signal);
  const id = await container(project, "evaluator", signal);
  const result = await docker(["exec", id, "quarantine-admin", "--database", "/data/quarantine.db",
    "--audit-log", "/data/audit.jsonl", "approve", requestId, `--actor=${actor}`], signal);
  if (result.code !== 0) throw new LiveError(502, "La CLI non ha confermato l’approvazione. Rileggi quarantena e audit prima di procedere.");
  return { id: requestId, message: result.stdout.toString("utf8").trim().slice(0, 600) };
}
