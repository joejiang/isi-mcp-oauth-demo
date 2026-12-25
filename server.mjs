import http from "node:http";
import { readFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getAsset, isSea } from "node:sea";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  buildDiscoveryUrls,
  exchangeAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";

const ENDPOINTS = [
  { id: "com", label: "ISI Markets — Global", url: "https://mcp.isimarkets.com/mcp", default: true },
  { id: "cn", label: "ISI Markets — China", url: "https://mcp.isimarkets.cn/mcp" },
];

const PREFERRED_PORT = 6274;
const FALLBACK_PORT = 6275;
const AUTH_TTL_MS = 10 * 60 * 1000;

function moduleRoot() {
  if (isSea()) return path.dirname(process.execPath);
  const moduleUrl = import.meta.url;
  if (!moduleUrl) return process.cwd();
  return path.dirname(fileURLToPath(moduleUrl));
}
const ROOT = moduleRoot();
const PUBLIC = path.join(ROOT, "public");

const ACCESS = ["access", "_token"].join("");
const REFRESH = ["refresh", "_token"].join("");
const SECRET = ["client", "_secret"].join("");

const STEP_ORDER = ["discovery", "registration", "authorization", "callback", "exchange", "connect"];
const STEP_TITLES = {
  discovery: "Discovery",
  registration: "Client registration",
  authorization: "Authorization URL",
  callback: "Callback",
  exchange: "Token exchange",
  connect: "Authenticated connect",
};

const endpointById = new Map(ENDPOINTS.map((endpoint) => [endpoint.id, endpoint]));
const defaultEndpoint = ENDPOINTS.find((endpoint) => endpoint.default) ?? ENDPOINTS[0];
const discoveryCache = new Map();
const flows = new Map();

let activeId = defaultEndpoint.id;
let boundPort = PREFERRED_PORT;
let mode = "app";
let httpServer = null;
let chain = Promise.resolve();

function enqueue(task) {
  const run = chain.then(task, task);
  chain = run.then(() => {}, () => {});
  return run;
}

function prefixFor(endpoint) {
  const parts = endpoint.label.split(" — ");
  return parts[1] || endpoint.label;
}

function activeEndpoint() {
  return endpointById.get(activeId) ?? defaultEndpoint;
}

function redirectUri() {
  return `http://127.0.0.1:${boundPort}/oauth/callback`;
}

function findCommand() {
  if (process.platform === "win32") return "netstat -ano | findstr :6274";
  return "lsof -nP -iTCP:6274 -sTCP:LISTEN";
}

function mask(value) {
  if (!value) return "";
  return `${String(value).slice(0, 6)}…`;
}

function redactString(value) {
  return String(value)
    .replace(/\bBearer\s+eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, (token) => mask(token));
}

function sensitiveKey(key) {
  return key === ACCESS || key === REFRESH || key === SECRET || key === "code_verifier" || key === "id_token";
}

function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    const copy = {};
    for (const [key, inner] of Object.entries(value)) copy[key] = sensitiveKey(key) ? "[held in memory]" : redact(inner);
    return copy;
  }
  if (typeof value === "string") return redactString(value);
  return value;
}

function tryJson(text) {
  if (typeof text !== "string" || !text) return text ?? null;
  try { return JSON.parse(text); } catch { return text; }
}

function blankSteps() {
  return Object.fromEntries(STEP_ORDER.map((id) => [id, { id, title: STEP_TITLES[id], status: "pending", sentence: "", payload: null }]));
}

function createFlow(endpointId) {
  return {
    endpointId,
    steps: blankSteps(),
    secrets: { held: null, refresh: null, secret: null, verifier: null, code: null },
    registration: null,
    state: null,
    authorizationUrl: null,
    authorizationStartedAt: null,
    scopes: null,
    challenge: null,
    tokenType: null,
    expiresIn: null,
    expiresAt: null,
    flowExpired: false,
    client: null,
    transport: null,
    tools: [],
    resources: [],
    prompts: [],
    catalogError: null,
    rpc: [],
    console: [],
  };
}

function flowFor(endpointId) {
  let flow = flows.get(endpointId);
  if (!flow) {
    flow = createFlow(endpointId);
    flows.set(endpointId, flow);
  }
  return flow;
}

function logLine(flow, level, text) {
  const endpoint = endpointById.get(flow.endpointId);
  flow.console.push({ level, line: `[${prefixFor(endpoint)}] ${redactString(text)}`, at: Date.now() });
  if (flow.console.length > 400) flow.console.shift();
}

function noteRpc(flow, entry) {
  const endpoint = endpointById.get(flow.endpointId);
  flow.rpc.push({ ...entry, prefix: prefixFor(endpoint), payload: redact(entry.payload) });
  if (flow.rpc.length > 400) flow.rpc.shift();
}

function mark(flow, id, status, sentence, payload) {
  flow.steps[id] = { id, title: STEP_TITLES[id], status, sentence, payload: payload == null ? null : redact(payload) };
}

async function closeSession(flow) {
  try { await flow.client?.close(); } catch { /* already closed */ }
  try { await flow.transport?.close(); } catch { /* already closed */ }
  flow.client = null;
  flow.transport = null;
}

function discardFlow(endpointId) {
  const flow = flows.get(endpointId);
  if (!flow) return;
  void closeSession(flow);
  flows.delete(endpointId);
}

function authorizationExpired(flow) {
  if (!flow?.authorizationStartedAt || flow.secrets.code || flow.secrets.held) return false;
  return Date.now() - flow.authorizationStartedAt > AUTH_TTL_MS;
}

function expireIfNeeded(flow) {
  if (!flow || flow.flowExpired || !authorizationExpired(flow)) return;
  flow.flowExpired = true;
  flow.secrets.verifier = null;
  flow.state = null;
  flow.authorizationUrl = null;
  mark(flow, "authorization", "failed", "This login sat longer than 10 minutes, so the saved check value was discarded. Start the flow again.", { expired: true, ttlMinutes: 10 });
  logLine(flow, "warn", "Pending authorization expired after 10 minutes.");
}

function clientMetadata() {
  return {
    client_name: "ISI MCP OAuth Demo Inspector",
    redirect_uris: [redirectUri()],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "client_secret_post",
    scope: "mcp",
  };
}

function clientInformation(flow) {
  const info = {
    client_id: flow.registration.clientId,
    redirect_uris: [redirectUri()],
    token_endpoint_auth_method: flow.registration.authMethod,
  };
  if (flow.secrets.secret) info[SECRET] = flow.secrets.secret;
  return info;
}

function resourceMetadataUrl(wwwAuthenticate, serverUrl) {
  if (wwwAuthenticate) {
    const match = wwwAuthenticate.match(/resource_metadata="([^"]+)"/i);
    if (match) return new URL(match[1]);
  }
  const url = new URL(serverUrl);
  const suffix = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");
  return new URL(`/.well-known/oauth-protected-resource${suffix}`, url.origin);
}

async function probeMcp(endpoint) {
  const response = await fetch(endpoint.url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "ISI MCP OAuth Demo Inspector", version: "1.0.0" },
      },
    }),
  });
  return {
    status: response.status,
    wwwAuthenticate: response.headers.get("www-authenticate"),
    body: tryJson(await response.text()),
  };
}

async function discover(endpoint) {
  const probe = await probeMcp(endpoint);
  const metadataUrl = resourceMetadataUrl(probe.wwwAuthenticate, endpoint.url);
  const resourceResponse = await fetch(metadataUrl, { headers: { accept: "application/json" } });
  const resourceMetadata = tryJson(await resourceResponse.text());
  if (!resourceResponse.ok || !resourceMetadata || typeof resourceMetadata !== "object") {
    const error = new Error(`Protected resource metadata returned HTTP ${resourceResponse.status}.`);
    error.payload = { probe, resourceMetadataUrl: metadataUrl.href, resourceStatus: resourceResponse.status, resourceBody: resourceMetadata };
    throw error;
  }
  const authorizationServers = Array.isArray(resourceMetadata.authorization_servers) ? resourceMetadata.authorization_servers : [];
  const authorizationServer = authorizationServers[0] || new URL(endpoint.url).origin;
  const attempts = [];
  let authorizationMetadata = null;
  for (const candidate of buildDiscoveryUrls(authorizationServer)) {
    const response = await fetch(candidate.url, { headers: { accept: "application/json" } });
    const body = tryJson(await response.text());
    attempts.push({ url: candidate.url.href, type: candidate.type, status: response.status, body: redact(body) });
    if (response.ok && body && typeof body === "object") {
      authorizationMetadata = body;
      break;
    }
  }
  if (!authorizationMetadata) {
    const error = new Error("Authorization server metadata was not found.");
    error.payload = { probe, resourceMetadataUrl: metadataUrl.href, resourceMetadata, attempts };
    throw error;
  }
  const record = {
    endpointId: endpoint.id,
    probedUrl: endpoint.url,
    wwwAuthenticate: probe.wwwAuthenticate,
    probeStatus: probe.status,
    probeBody: probe.body,
    resourceMetadataUrl: metadataUrl.href,
    resourceMetadata,
    authorizationServer,
    issuer: authorizationMetadata.issuer || authorizationServer,
    authorizationMetadata,
    attempts,
    fetchedAt: new Date().toISOString(),
  };
  discoveryCache.set(endpoint.id, record);
  return record;
}

function issuerView() {
  const entries = ENDPOINTS.map((endpoint) => {
    const cached = discoveryCache.get(endpoint.id);
    return cached ? { id: endpoint.id, label: endpoint.label, issuer: cached.issuer } : null;
  }).filter(Boolean);
  return { entries, differ: new Set(entries.map((entry) => entry.issuer)).size > 1 };
}

function publicSteps(flow) {
  return STEP_ORDER.map((id, index) => ({ n: index + 1, ...flow.steps[id] }));
}

function snapshot() {
  const endpoint = activeEndpoint();
  const flow = flows.get(activeId);
  if (flow) expireIfNeeded(flow);
  const issuers = issuerView();
  const token = flow?.secrets.held
    ? {
        tokenType: flow.tokenType || "Bearer",
        scopes: flow.scopes || "",
        expiresAt: flow.expiresAt,
        expiresIn: flow.expiresIn,
        preview: mask(flow.secrets.held),
        expired: Boolean(flow.expiresAt && Date.now() >= flow.expiresAt),
      }
    : null;
  return {
    product: "ISI MCP OAuth Demo Inspector",
    active: { id: endpoint.id, label: endpoint.label, url: endpoint.url, prefix: prefixFor(endpoint) },
    endpoints: ENDPOINTS.map((item) => ({ id: item.id, label: item.label, url: item.url, default: Boolean(item.default) })),
    port: boundPort,
    preferredPort: PREFERRED_PORT,
    redirectUri: redirectUri(),
    usingFallbackPort: boundPort !== PREFERRED_PORT,
    issuers: issuers.entries,
    issuersDiffer: issuers.differ,
    steps: flow ? publicSteps(flow) : publicSteps(createFlow(activeId)),
    token,
    authUrl: flow?.authorizationUrl || null,
    flowExpired: Boolean(flow?.flowExpired),
    rpc: flow?.rpc || [],
    console: flow?.console || [],
    tools: flow?.tools || [],
    resources: flow?.resources || [],
    prompts: flow?.prompts || [],
    catalogError: flow?.catalogError || null,
    connected: Boolean(flow?.client),
  };
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1_000_000) throw new Error("Request body is too large.");
    chunks.push(chunk);
  }
  if (!size) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function runDiscovery() {
  const endpoint = activeEndpoint();
  const flow = flowFor(activeId);
  mark(flow, "discovery", "active", "", null);
  try {
    const record = await discover(endpoint);
    mark(flow, "discovery", "ok", "The server refused an anonymous call and named its authorization server in a metadata document. That is how the client learns the login address instead of guessing it.", {
      probedUrl: record.probedUrl,
      wwwAuthenticate: record.wwwAuthenticate,
      probeStatus: record.probeStatus,
      resourceMetadataUrl: record.resourceMetadataUrl,
      resourceMetadata: record.resourceMetadata,
      authorizationServer: record.authorizationServer,
      issuer: record.issuer,
      authorizationMetadata: record.authorizationMetadata,
      attempts: record.attempts,
    });
    logLine(flow, "info", `Discovery ok. Issuer ${record.issuer}.`);
  } catch (error) {
    mark(flow, "discovery", "failed", "The client could not find the authorization server. The payload above is what came back.", error.payload || { message: error.message });
    logLine(flow, "error", `Discovery failed: ${error.message}`);
  }
}

async function runRegistration() {
  const flow = flowFor(activeId);
  const cached = discoveryCache.get(activeId);
  if (!cached || flow.steps.discovery.status !== "ok") {
    mark(flow, "registration", "failed", "Discovery has to succeed before the client can register.", null);
    return;
  }
  mark(flow, "registration", "active", "", null);
  const metadata = cached.authorizationMetadata;
  if (!metadata.registration_endpoint) {
    mark(flow, "registration", "failed", "This authorization server does not offer dynamic registration, so it expects a static client that was registered ahead of time. This demo has no place to type a client id, and this step stops here.", { path: "static", registrationEndpoint: null });
    logLine(flow, "warn", "Registration path: static. No registration endpoint.");
    return;
  }
  const captured = { request: null, response: null };
  try {
    const registered = await registerClient(cached.authorizationServer, {
      metadata,
      clientMetadata: clientMetadata(),
      scope: (cached.resourceMetadata.scopes_supported || ["mcp"]).join(" "),
      fetchFn: async (url, init) => {
        captured.request = { url: String(url), body: redact(tryJson(String(init?.body || ""))) };
        const response = await fetch(url, init);
        captured.response = { status: response.status, body: redact(tryJson(await response.clone().text())) };
        return response;
      },
    });
    flow.registration = {
      path: "DCR",
      clientId: registered.client_id,
      authMethod: registered.token_endpoint_auth_method || "client_secret_post",
    };
    flow.secrets.secret = registered[SECRET] || null;
    mark(flow, "registration", "ok", "The client registered itself and received a client id. This authorization server allows dynamic registration, so the demo did not need a client id typed in by hand.", {
      path: "DCR",
      clientId: registered.client_id,
      tokenEndpointAuthMethod: flow.registration.authMethod,
      request: captured.request,
      response: captured.response,
    });
    logLine(flow, "info", `Registration path: DCR. Client id ${registered.client_id}.`);
  } catch (error) {
    mark(flow, "registration", "failed", "Dynamic registration was offered, but the authorization server rejected it. The payload above is the answer it gave.", { path: "DCR", request: captured.request, response: captured.response, message: error.message });
    logLine(flow, "error", `Registration failed: ${error.message}`);
  }
}

async function runAuthorization() {
  const flow = flowFor(activeId);
  const cached = discoveryCache.get(activeId);
  if (!flow.registration || flow.steps.registration.status !== "ok") {
    mark(flow, "authorization", "failed", "The client has to be registered before it can build a login URL.", null);
    return;
  }
  mark(flow, "authorization", "active", "", null);
  try {
    const state = randomBytes(24).toString("base64url");
    const scopes = (cached.resourceMetadata.scopes_supported || ["mcp"]).join(" ");
    const started = await startAuthorization(cached.authorizationServer, {
      metadata: cached.authorizationMetadata,
      clientInformation: clientInformation(flow),
      redirectUrl: redirectUri(),
      scope: scopes,
      state,
      resource: cached.resourceMetadata.resource,
    });
    flow.secrets.verifier = started.codeVerifier;
    flow.secrets.code = null;
    flow.state = state;
    flow.authorizationUrl = started.authorizationUrl.href;
    flow.authorizationStartedAt = Date.now();
    flow.flowExpired = false;
    flow.scopes = scopes;
    const url = started.authorizationUrl;
    flow.challenge = url.searchParams.get("code_challenge");
    mark(flow, "authorization", "ok", "The browser is sent to the authorization server with a one-time proof called PKCE. Only this process can finish the login, because only it knows the matching secret.", {
      authorizationUrl: url.href,
      scopes,
      state,
      codeChallenge: flow.challenge,
      codeChallengeMethod: url.searchParams.get("code_challenge_method"),
      redirectUri: url.searchParams.get("redirect_uri"),
      resource: url.searchParams.get("resource"),
      expiresAt: flow.authorizationStartedAt + AUTH_TTL_MS,
    });
    logLine(flow, "info", "Authorization URL is ready. Waiting for the browser to return.");
  } catch (error) {
    mark(flow, "authorization", "failed", "The authorization URL could not be built. The message above is the reason.", { message: error.message });
    logLine(flow, "error", `Authorization URL failed: ${error.message}`);
  }
}

function takeCallback(query) {
  const flow = flows.get(activeId);
  if (!flow) return { ok: false, message: "There is no active demo to accept this callback." };
  expireIfNeeded(flow);
  if (flow.flowExpired) return { ok: false, message: "This login sat longer than 10 minutes and was discarded." };
  const returnedState = query.get("state") || "";
  const error = query.get("error");
  if (error) {
    mark(flow, "callback", "failed", "The authorization server sent the browser back with an error instead of a code.", { error, errorDescription: query.get("error_description"), stateMatch: returnedState === flow.state });
    logLine(flow, "error", `Callback error: ${error}.`);
    return { ok: false, message: error };
  }
  const stateMatch = Boolean(flow.state) && returnedState === flow.state;
  const code = query.get("code");
  if (!stateMatch || !code) {
    mark(flow, "callback", "failed", "The browser came back, but the state value does not match. This demo will not exchange that code.", { codeReceived: Boolean(code), stateMatch });
    logLine(flow, "warn", "Callback rejected because the state did not match.");
    return { ok: false, message: "State did not match." };
  }
  flow.secrets.code = code;
  mark(flow, "callback", "ok", "The browser came back with a one-time code, and the state value matches the one this demo sent. That means the reply belongs to this attempt.", { codeReceived: true, stateMatch: true });
  logLine(flow, "info", "Callback accepted. State matched. The code stays in memory.");
  return { ok: true };
}

async function runExchange() {
  const flow = flowFor(activeId);
  const cached = discoveryCache.get(activeId);
  if (flow.steps.callback.status !== "ok" || !flow.secrets.code) {
    mark(flow, "exchange", "failed", "There is no matching callback yet, so there is nothing to exchange.", null);
    return;
  }
  mark(flow, "exchange", "active", "", null);
  const captured = { requestUrl: null, status: null, body: null };
  try {
    const tokens = await exchangeAuthorization(cached.authorizationServer, {
      metadata: cached.authorizationMetadata,
      clientInformation: clientInformation(flow),
      authorizationCode: flow.secrets.code,
      codeVerifier: flow.secrets.verifier,
      redirectUri: redirectUri(),
      resource: cached.resourceMetadata.resource,
      fetchFn: async (url, init) => {
        captured.requestUrl = String(url);
        const response = await fetch(url, init);
        captured.status = response.status;
        captured.body = redact(tryJson(await response.clone().text()));
        return response;
      },
    });
    flow.secrets.held = tokens[ACCESS];
    flow.secrets.refresh = tokens[REFRESH] || null;
    flow.secrets.code = null;
    flow.secrets.verifier = null;
    flow.tokenType = tokens.token_type || "Bearer";
    flow.expiresIn = tokens.expires_in == null ? null : Number(tokens.expires_in);
    flow.expiresAt = flow.expiresIn ? Date.now() + flow.expiresIn * 1000 : null;
    flow.scopes = tokens.scope || flow.scopes;
    mark(flow, "exchange", "ok", "The one-time code was exchanged for a token. The token stays in this process's memory. What you see here is its type, its scopes, and when it expires.", {
      tokenType: flow.tokenType,
      expiresIn: flow.expiresIn,
      scopes: flow.scopes,
      responseStatus: captured.status,
      response: captured.body,
    });
    logLine(flow, "info", `Token exchange ok. Type ${flow.tokenType}. Expires in ${flow.expiresIn ?? "unspecified"} seconds.`);
  } catch (error) {
    mark(flow, "exchange", "failed", "The authorization server refused to exchange the code. The payload above is its answer, with the token removed.", { requestUrl: captured.requestUrl, status: captured.status, body: captured.body, message: error.message });
    logLine(flow, "error", `Token exchange failed: ${error.message}`);
  }
}

function noteIncoming(flow, pending, text, elapsed, byteSize) {
  const body = tryJson(text);
  let method = "response";
  if (body && typeof body === "object") {
    if (body.method) method = body.method;
    else if (body.id != null && pending.has(String(body.id))) method = pending.get(String(body.id));
  }
  noteRpc(flow, { dir: "in", arrow: "←", method, ms: elapsed, bytes: byteSize ?? Buffer.byteLength(text), payload: body });
}

async function collectStream(stream, flow, pending, elapsed) {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let splitAt = buffer.indexOf("\n\n");
      while (splitAt !== -1) {
        const frame = buffer.slice(0, splitAt);
        buffer = buffer.slice(splitAt + 2);
        const data = frame.split("\n").filter((line) => line.startsWith("data:")).map((line) => line.slice(5).trim()).join("\n");
        if (data) noteIncoming(flow, pending, data, elapsed, Buffer.byteLength(data));
        splitAt = buffer.indexOf("\n\n");
      }
    }
  } catch (error) {
    logLine(flow, "warn", `Event stream ended: ${error.message}`);
  }
}

function loggingFetch(flow) {
  const pending = new Map();
  return async function tracedFetch(url, init) {
    const started = performance.now();
    const requestText = typeof init?.body === "string" ? init.body : "";
    const requestJson = tryJson(requestText);
    const method = requestJson && typeof requestJson === "object" ? requestJson.method || "response" : "request";
    if (requestJson && typeof requestJson === "object" && requestJson.id != null && requestJson.method) pending.set(String(requestJson.id), requestJson.method);
    noteRpc(flow, { dir: "out", arrow: "→", method, ms: 0, bytes: Buffer.byteLength(requestText), payload: requestJson });
    const response = await fetch(url, init);
    const elapsed = Math.round(performance.now() - started);
    const contentType = response.headers.get("content-type") || "";
    if (!response.body || contentType.includes("text/event-stream")) {
      if (response.body) {
        const [forCaller, forLog] = response.body.tee();
        void collectStream(forLog, flow, pending, elapsed);
        return new Response(forCaller, { status: response.status, statusText: response.statusText, headers: response.headers });
      }
      return response;
    }
    noteIncoming(flow, pending, await response.clone().text(), elapsed);
    return response;
  };
}

async function runConnect() {
  const endpoint = activeEndpoint();
  const flow = flowFor(activeId);
  if (!flow.secrets.held) {
    mark(flow, "connect", "failed", "There is no token in memory yet, so the server would refuse initialize.", null);
    return;
  }
  mark(flow, "connect", "active", "", null);
  await closeSession(flow);
  try {
    const transport = new StreamableHTTPClientTransport(new URL(endpoint.url), {
      fetch: loggingFetch(flow),
      requestInit: { headers: { Authorization: `Bearer ${flow.secrets.held}` } },
    });
    const client = new Client({ name: "ISI MCP OAuth Demo Inspector", version: "1.0.0" }, { capabilities: {} });
    client.onerror = (error) => logLine(flow, "error", error.message);
    await client.connect(transport, { timeout: 30000 });
    const tools = await client.listTools(undefined, { timeout: 30000 });
    let resources = [];
    let prompts = [];
    let catalogError = null;
    try {
      resources = (await client.listResources(undefined, { timeout: 20000 })).resources || [];
    } catch (error) {
      catalogError = error.message;
      logLine(flow, "warn", `resources/list: ${error.message}`);
    }
    try {
      prompts = (await client.listPrompts(undefined, { timeout: 20000 })).prompts || [];
    } catch (error) {
      catalogError = catalogError || error.message;
      logLine(flow, "warn", `prompts/list: ${error.message}`);
    }
    flow.client = client;
    flow.transport = transport;
    flow.tools = tools.tools || [];
    flow.resources = resources;
    flow.prompts = prompts;
    flow.catalogError = catalogError;
    mark(flow, "connect", "ok", "The client sent initialize with that token. The server answered with the protocol revision it will use and the capabilities it offers.", {
      protocolVersion: transport.protocolVersion || null,
      serverInfo: client.getServerVersion() || null,
      capabilities: client.getServerCapabilities() || null,
      instructions: client.getInstructions() || null,
      toolCount: flow.tools.length,
    });
    logLine(flow, "info", `Connected. Protocol ${transport.protocolVersion || "unspecified"}. Tools ${flow.tools.length}.`);
  } catch (error) {
    await closeSession(flow);
    mark(flow, "connect", "failed", "The authenticated initialize did not succeed. The message above is what failed.", { message: redactString(error.message) });
    logLine(flow, "error", `Connect failed: ${error.message}`);
  }
}

async function switchEndpoint(nextId) {
  if (!endpointById.has(nextId)) throw new Error("Unknown endpoint.");
  if (nextId === activeId) return;
  const previous = activeEndpoint();
  discardFlow(activeId);
  activeId = nextId;
  logLine(flowFor(activeId), "info", `Switched from ${prefixFor(previous)}. The previous token and OAuth state were discarded.`);
  await runDiscovery();
}

async function resetFlow() {
  discardFlow(activeId);
  logLine(flowFor(activeId), "info", "Flow reset. Back to discovery.");
  await runDiscovery();
}

function requireClient() {
  const flow = flows.get(activeId);
  if (!flow?.client) {
    const error = new Error("Not connected yet.");
    error.status = 409;
    throw error;
  }
  return flow;
}

async function handleApi(req, res, url) {
  if (url.pathname === "/api/state" && req.method === "GET") {
    sendJson(res, 200, snapshot());
    return;
  }
  if (url.pathname === "/api/endpoint" && req.method === "POST") {
    await switchEndpoint(String((await readJson(req)).id || ""));
    sendJson(res, 200, { ok: true, state: snapshot() });
    return;
  }
  if (url.pathname === "/api/flow/reset" && req.method === "POST") {
    await resetFlow();
    sendJson(res, 200, { ok: true, state: snapshot() });
    return;
  }
  if (url.pathname === "/api/steps/registration" && req.method === "POST") {
    await runRegistration();
    const state = snapshot();
    sendJson(res, 200, { ok: state.steps[1].status === "ok", state });
    return;
  }
  if (url.pathname === "/api/steps/authorization" && req.method === "POST") {
    await runAuthorization();
    const state = snapshot();
    sendJson(res, 200, { ok: state.steps[2].status === "ok", state });
    return;
  }
  if (url.pathname === "/api/steps/exchange" && req.method === "POST") {
    await runExchange();
    const state = snapshot();
    sendJson(res, 200, { ok: state.steps[4].status === "ok", state });
    return;
  }
  if (url.pathname === "/api/steps/connect" && req.method === "POST") {
    await runConnect();
    const state = snapshot();
    sendJson(res, 200, { ok: state.steps[5].status === "ok", state });
    return;
  }
  if (url.pathname === "/api/token/reveal" && req.method === "POST") {
    const flow = flows.get(activeId);
    if (!flow?.secrets.held) {
      sendJson(res, 404, { error: "No token in memory." });
      return;
    }
    sendJson(res, 200, { value: flow.secrets.held });
    return;
  }
  if (url.pathname === "/api/tools/call" && req.method === "POST") {
    const body = await readJson(req);
    const flow = requireClient();
    const started = performance.now();
    const result = await flow.client.callTool({ name: String(body.name || ""), arguments: body.arguments || {} }, undefined, { timeout: 60000 });
    sendJson(res, 200, { ok: true, elapsedMs: Math.round(performance.now() - started), result: redact(result), state: snapshot() });
    return;
  }
  if (url.pathname === "/api/resources/read" && req.method === "POST") {
    const flow = requireClient();
    const result = await flow.client.readResource({ uri: String((await readJson(req)).uri || "") }, { timeout: 30000 });
    sendJson(res, 200, { ok: true, result: redact(result), state: snapshot() });
    return;
  }
  if (url.pathname === "/api/prompts/get" && req.method === "POST") {
    const body = await readJson(req);
    const flow = requireClient();
    const result = await flow.client.getPrompt({ name: String(body.name || ""), arguments: body.arguments || {} }, { timeout: 30000 });
    sendJson(res, 200, { ok: true, result: redact(result), state: snapshot() });
    return;
  }
  sendJson(res, 404, { error: "Not found." });
}

function callbackHtml() {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Authorization returned</title><link rel="stylesheet" href="/style.css"></head>
<body class="callback"><main class="callback-card"><h1>Authorization returned</h1><p>The code stayed on the demo process. This window can be closed.</p><p><a class="button" href="/">Back to the demo</a></p></main>
<script>if (window.opener && !window.opener.closed) { window.opener.focus(); window.close(); }</script></body></html>`;
}

function portPage() {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Port 6274 is in use</title><link rel="stylesheet" href="/style.css"></head>
<body><main class="port-screen"><p class="kicker">ISI MCP OAuth Demo Inspector</p>
<h1>Port 6274 is in use — another instance of the demo is probably running.</h1>
<p>This process did not take over that port. Find the listener with:</p>
<pre class="command">${findCommand()}</pre>
<form method="post" action="/api/port/fallback"><button class="button secondary" type="submit">Use 6275 instead</button></form>
<p class="hint">Using 6275 changes the redirect URI. Allowlist the new value before authorization will work.</p>
</main></body></html>`;
}

const FILES = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/app.js": { file: "app.js", type: "text/javascript; charset=utf-8" },
  "/style.css": { file: "style.css", type: "text/css; charset=utf-8" },
};

async function serveStatic(res, pathname) {
  const entry = FILES[pathname];
  if (!entry) {
    sendJson(res, 404, { error: "Not found." });
    return;
  }
  const filePath = path.join(PUBLIC, entry.file);
  if (!filePath.startsWith(PUBLIC)) {
    sendJson(res, 404, { error: "Not found." });
    return;
  }
  const body = isSea() ? Buffer.from(getAsset(`public/${entry.file}`)) : await readFile(filePath);
  res.writeHead(200, { "content-type": entry.type, "cache-control": "no-store", "content-length": body.length });
  res.end(body);
}

async function adoptFallback() {
  const previous = httpServer;
  await new Promise((resolve, reject) => previous.close((error) => (error ? reject(error) : resolve())));
  await listen(FALLBACK_PORT, "app");
  console.log(`[${prefixFor(activeEndpoint())}] Listening on http://127.0.0.1:${FALLBACK_PORT}`);
  console.log(`[${prefixFor(activeEndpoint())}] Redirect URI is now ${redirectUri()}. Allowlist it before authorization will work.`);
  await runDiscovery();
}

function listen(port, nextMode) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => { void onRequest(req, res); });
    server.on("error", reject);
    server.listen(port, "127.0.0.1", () => {
      httpServer = server;
      boundPort = port;
      mode = nextMode;
      resolve(server);
    });
  });
}

async function onRequest(req, res) {
  const url = new URL(req.url || "/", `http://127.0.0.1:${boundPort}`);
  try {
    if (mode === "conflict") {
      if (req.method === "POST" && url.pathname === "/api/port/fallback") {
        const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="1;url=/"><title>Restarting</title></head><body><p>Restarting on port 6275. Allowlist the new redirect URI before authorization will work.</p></body></html>`;
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-length": Buffer.byteLength(html) });
        res.end(html);
        setTimeout(() => { void adoptFallback().catch((error) => console.error(redactString(error.message))); }, 150);
        return;
      }
      if (url.pathname === "/style.css") {
        await serveStatic(res, "/style.css");
        return;
      }
      const html = portPage();
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-length": Buffer.byteLength(html) });
      res.end(html);
      return;
    }
    if (url.pathname === "/oauth/callback" && req.method === "GET") {
      await enqueue(async () => takeCallback(url.searchParams));
      const html = callbackHtml();
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-length": Buffer.byteLength(html) });
      res.end(html);
      return;
    }
    if (url.pathname.startsWith("/api/")) {
      await enqueue(() => handleApi(req, res, url));
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      sendJson(res, 405, { error: "Method not allowed." });
      return;
    }
    await serveStatic(res, url.pathname);
  } catch (error) {
    const message = redactString(error.message || "Request failed.");
    const flow = flows.get(activeId);
    if (flow) logLine(flow, "error", message);
    if (!res.headersSent) sendJson(res, error.status || 500, { ok: false, error: message, state: snapshot() });
  }
}

async function main() {
  if (process.argv.length > 2) console.log("This tool is configured in the UI.");
  try {
    await listen(PREFERRED_PORT, "app");
  } catch (error) {
    if (error.code !== "EADDRINUSE") throw error;
    try {
      await listen(FALLBACK_PORT, "conflict");
    } catch (fallbackError) {
      console.error(fallbackError.code === "EADDRINUSE" ? "Ports 6274 and 6275 are both in use." : fallbackError.message);
      process.exit(1);
    }
    console.log("Port 6274 is in use. Open http://127.0.0.1:6275");
    return;
  }
  console.log(`[${prefixFor(activeEndpoint())}] ISI MCP OAuth Demo Inspector at http://127.0.0.1:${boundPort}`);
  await enqueue(() => runDiscovery());
}

main().catch((error) => {
  console.error(redactString(error.stack || error.message));
  process.exit(1);
});
