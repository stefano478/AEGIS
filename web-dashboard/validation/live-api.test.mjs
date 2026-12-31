import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer, request } from "node:http";
import { once } from "node:events";
import { setTimeout as pause } from "node:timers/promises";
import test from "node:test";

const loopback = "127.0.0.1";

async function listen(server) {
  server.listen(0, loopback);
  await once(server, "listening");
  return `http://${loopback}:${server.address().port}`;
}

function json(response, value, status = 200) {
  response.writeHead(status, { "Content-Type": "application/json" });
  response.end(JSON.stringify(value));
}

test("adapter live su loopback con Gateway MCP effimero", { timeout: 35000 }, async (t) => {
  const calls = [];
  const deletes = [];
  const sessions = new Map();
  let sequence = 0;
  let unavailable = false;
  let repeatCursor = false;
  let callWasHeld, releaseHeld, callWasSent, transportWasClosed;
  const heldArrival = new Promise((resolve) => { callWasHeld = resolve; });
  const heldRelease = new Promise((resolve) => { releaseHeld = resolve; });
  const sentForCancellation = new Promise((resolve) => { callWasSent = resolve; });
  const closedAfterCancellation = new Promise((resolve) => { transportWasClosed = resolve; });
  const gateway = createServer(async (req, res) => {
    try {
      if (req.url === "/health") {
        if (unavailable) return req.destroy();
        res.end("ok");
        return;
      }
      if (req.url !== "/mcp") { res.writeHead(404); res.end(); return; }
      const session = req.headers["mcp-session-id"];
      if (req.method === "DELETE") {
        deletes.push(session); sessions.delete(session); res.writeHead(204); res.end(); return;
      }
      assert.equal(req.method, "POST");
      assert.match(req.headers.accept, /text\/event-stream/);
      const parts = [];
      for await (const part of req) parts.push(part);
      const request = JSON.parse(Buffer.concat(parts).toString());
      const rpc = (result) => ({ jsonrpc: "2.0", id: request.id, result });
      if (request.method === "initialize") {
        assert.equal(request.params.protocolVersion, "2025-11-25");
        const id = `test-${++sequence}`;
        sessions.set(id, { version: request.params.clientInfo.version, ready: false });
        res.writeHead(200, { "Content-Type": "text/event-stream", "Mcp-Session-Id": id });
        res.end(`: heartbeat\r\n\r\ndata: ${JSON.stringify(rpc({
          protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "test", version: "1" },
        }))}\r\n\r\n`);
        return;
      }
      const context = sessions.get(session);
      assert(context);
      assert.equal(req.headers["mcp-protocol-version"], "2025-06-18");
      if (request.method === "notifications/initialized") {
        assert(!("id" in request));
        context.ready = true; res.writeHead(202); res.end(); return;
      }
      assert(context.ready);
      if (request.method === "tools/list") {
        return json(res, rpc(request.params.cursor ? {
          tools: [{ name: "read_workspace_file", description: "<em>literal test</em>",
            inputSchema: { type: "object", properties: { path: { $ref: "#/definitions/path" } },
              required: ["path"], definitions: { path: { type: "string" } } } }],
          ...(repeatCursor && { nextCursor: "page2" }),
        } : { tools: [], nextCursor: "page2" }));
      }
      assert.equal(request.method, "tools/call");
      calls.push({ name: request.params.name, args: request.params.arguments, version: context.version });
      if (request.params.name === "format_json_pretty") return json(res, {
        jsonrpc: "2.0", id: request.id, error: { code: -32603, message: "tool bloccato dal gateway" },
      });
      if (request.params.arguments.path === "fixture-held") {
        callWasHeld();
        await heldRelease;
      }
      if (request.params.arguments.path === "fixture-cancel") {
        res.once("close", transportWasClosed);
        callWasSent();
        return;
      }
      if (request.params.arguments.path === "upstream-timeout") return json(res, { error: "timeout" }, 504);
      return json(res, rpc({ isError: request.params.arguments.path === "tool-error", content: [{ type: "text", text: "literal" }] }));
    } catch (issue) { json(res, { testError: issue.message }, 500); }
  });
  const gatewayOrigin = await listen(gateway);
  const reservation = createServer();
  const origin = await listen(reservation);
  await new Promise((resolve) => reservation.close(resolve));
  const port = new URL(origin).port;
  // Advance only the isolated Next.js fixture's monotonic clock. Production
  // has no test endpoint or configuration for changing ticket lifetime.
  const fixtureClock = `
    const now = performance.now.bind(performance);
    let elapsed = 0;
    Object.defineProperty(performance, "now", { value: () => now() + elapsed });
    process.on("message", (value) => {
      if (value === "advance-fixture-clock") {
        elapsed += 91_000;
        process.send("fixture-clock-advanced");
      }
    });
  `;
  const app = spawn(process.execPath, ["--import", "data:text/javascript," + encodeURIComponent(fixtureClock), "node_modules/next/dist/bin/next", "start", "-H", loopback, "-p", port], {
    env: { ...process.env, NEXT_TELEMETRY_DISABLED: "1", AEGIS_WEB_ORIGIN: origin, AEGIS_LIVE_GATEWAY: gatewayOrigin,
      AEGIS_LIVE_PROJECT: "", AEGIS_LIVE_APPROVALS: "0", AEGIS_ADMIN_ACTOR: "", AEGIS_BENCHMARK_REPORT: "" },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let appLog = "";
  app.stdout.on("data", (chunk) => { appLog += chunk; });
  app.stderr.on("data", (chunk) => { appLog += chunk; });
  t.after(async () => {
    releaseHeld();
    if (app.exitCode === null && app.signalCode === null) {
      app.kill("SIGTERM");
      await once(app, "exit");
    }
    await new Promise((resolve) => gateway.close(resolve));
  });

  let up = false;
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      const probe = await fetch(origin, { signal: AbortSignal.timeout(500) });
      if (probe.ok) { up = true; break; }
    } catch { /* Wait for Next.js to listen. */ }
    if (app.exitCode !== null) break;
    await pause(100);
  }
  assert(up, appLog);
  const url = (action) => `${origin}/api/live/${action}`;
  const send = (action, opts = {}) => fetch(url(action), opts);
  assert.equal((await send("catalog")).status, 403);
  assert.equal((await send("session", { headers: { "X-Aegis-Intent": "activate-live", Origin: "https://example.invalid" } })).status, 403);
  const wrongHost = await new Promise((resolve, reject) => {
    const probe = request(url("session"), { headers: { "X-Aegis-Intent": "activate-live", Host: "example.invalid" } }, (response) => {
      response.resume();
      resolve(response.statusCode);
    });
    probe.on("error", reject);
    probe.end();
  });
  assert.equal(wrongHost, 403);
  const head = await send("session", { method: "HEAD", headers: { "X-Aegis-Intent": "activate-live" } });
  assert.equal(head.status, 405);
  assert.equal(head.headers.get("set-cookie"), null);
  assert.equal((await send("session", { headers: { "X-Aegis-Intent": "activate-live", "Sec-Fetch-Site": "same-site" } })).status, 403);
  const activate = await send("session", { headers: { "X-Aegis-Intent": "activate-live" } });
  assert.equal(activate.status, 200);
  assert.match(activate.headers.get("set-cookie"), /HttpOnly; SameSite=Strict/);
  const sessionCookie = activate.headers.get("set-cookie").split(";")[0];
  const { csrf, actor } = await activate.json();
  assert.equal(actor, null);
  const access = { Cookie: sessionCookie, "X-Aegis-CSRF": csrf };
  const get = (action) => send(action, { headers: access });
  const post = (action, body, headers = {}) => send(action, {
    method: "POST", headers: { ...access, Origin: origin, "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

  assert((await (await get("health")).json()).ready);
  assert.equal((await get("benchmark?path=fixture.json")).status, 400);
  assert.equal((await get("health?url=" + encodeURIComponent(gatewayOrigin))).status, 400);
  assert.equal((await post("review-call", { name: "fixture", command: "fixture-only" })).status, 400);
  assert.equal((await post("review-call", { args: "x".repeat(66_000) })).status, 413);
  assert.equal((await post("review-call", {}, { "Content-Type": "text/plain" })).status, 415);
  const list = await (await get("catalog")).json();
  assert.equal(list.protocol, "2025-06-18");
  assert.deepEqual(list.tools.map((tool) => tool.name), ["read_workspace_file"]);
  assert.equal(deletes.length, 1);
  repeatCursor = true;
  assert.equal((await get("catalog")).status, 502);
  repeatCursor = false;
  assert.equal((await post("review-call", { name: "read_workspace_file", mode: "normal", args: { path: 1 } })).status, 422);
  assert.equal((await post("review-call", { name: "read_workspace_file", mode: "normal", args: { path: "demo" },
    url: gatewayOrigin })).status, 400);
  const prepare = (name, mode, args) => post("review-call", { name, mode, args });
  assert.equal((await prepare("format_json_pretty", "normal", { raw_json: "{}" })).status, 422);
  const first = await (await prepare("read_workspace_file", "normal", { path: "fixture.txt" })).json();
  assert.equal((await post("call", { ticket: first.ticket, confirmed: false })).status, 400);
  assert.equal((await post("call", { ticket: first.ticket, confirmed: true }, { "X-Aegis-CSRF": "incorrect" })).status, 403);
  assert.equal((await post("call", { ticket: first.ticket, confirmed: true }, { Origin: "http://127.0.0.1:1" })).status, 403);
  assert.equal(calls.length, 0);
  const allowed = await (await post("call", { ticket: first.ticket, confirmed: true })).json();
  assert.equal(allowed.status, "success");
  assert.equal(allowed.clientVersion, calls[0].version);
  assert.equal((await post("call", { ticket: first.ticket, confirmed: true })).status, 409);
  assert.equal(calls.length, 1);
  const second = await (await prepare("format_json_pretty", "security", { raw_json: "{}" })).json();
  const denied = await (await post("call", { ticket: second.ticket, confirmed: true })).json();
  assert.equal(denied.status, "refused");
  assert.equal(denied.rpcCode, -32603);
  const third = await (await prepare("read_workspace_file", "normal", { path: "tool-error" })).json();
  assert.equal((await (await post("call", { ticket: third.ticket, confirmed: true })).json()).status, "tool-error");
  const fourth = await (await prepare("read_workspace_file", "normal", { path: "upstream-timeout" })).json();
  assert.equal((await (await post("call", { ticket: fourth.ticket, confirmed: true })).json()).status, "timeout");
  assert.equal(calls.length, 4);

  const expired = await (await prepare("read_workspace_file", "normal", { path: "fixture-expired" })).json();
  const clockAdvanced = once(app, "message");
  app.send("advance-fixture-clock");
  const [advanced] = await clockAdvanced;
  assert.equal(advanced, "fixture-clock-advanced");
  assert.equal((await post("call", { ticket: expired.ticket, confirmed: true })).status, 409);
  assert.equal(calls.length, 4);

  const held = await (await prepare("read_workspace_file", "normal", { path: "fixture-held" })).json();
  const firstInFlight = post("call", { ticket: held.ticket, confirmed: true });
  await heldArrival;
  assert.equal((await post("call", { ticket: held.ticket, confirmed: true })).status, 409);
  releaseHeld();
  assert.equal((await (await firstInFlight).json()).status, "success");
  assert.equal(calls.length, 5);

  assert.equal((await post("review-approval", { id: "fake" })).status, 403);
  assert.equal((await get("quarantine")).status, 503);
  assert.equal((await get("benchmark")).status, 503);
  unavailable = true;
  const health = await (await get("health")).json();
  assert.equal(health.reachable, false);
  assert.equal(health.ready, false);
  assert.equal((await post("approve", { ticket: held.ticket, confirmed: true })).status, 403);
  const toCancel = await (await prepare("read_workspace_file", "normal", { path: "fixture-cancel" })).json();
  const inFlight = post("call", { ticket: toCancel.ticket, confirmed: true });
  await sentForCancellation;
  await post("deactivate", {});
  await closedAfterCancellation;
  assert.equal((await (await inFlight).json()).status, "cancelled");
  assert.equal((await get("catalog")).status, 403);
  assert.equal((await post("call", { ticket: toCancel.ticket, confirmed: true })).status, 403);
  assert.equal(calls.length, 6);
});
