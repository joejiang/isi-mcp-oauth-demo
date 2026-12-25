const $ = (id) => document.getElementById(id);

const STATUS_LABEL = {
  pending: "Pending",
  active: "In progress",
  ok: "OK",
  failed: "Failed",
};

let state = null;
let demoGeneration = 0;
let catalogKey = "";
let revealTimer = 0;
let expiryTimer = 0;
let callbackTimer = 0;

function text(node, value) {
  node.textContent = value == null ? "" : String(value);
}

async function api(pathname, options) {
  const response = await fetch(pathname, {
    method: options?.method || "GET",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: options?.body == null ? undefined : JSON.stringify(options.body),
  });
  const payload = await response.json();
  if (!response.ok && !payload.state) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

function applyState(next) {
  state = next;
  document.title = `${next.active.label} · ISI MCP OAuth Demo Inspector`;
  text($("endpoint-badge"), next.active.label);
  text($("timeline-badge"), next.active.label);
  $("redirect-uri").value = next.redirectUri;
  const warning = $("port-warning");
  if (next.usingFallbackPort) {
    warning.hidden = false;
    text(warning, `Listening on ${next.port}. Allowlist ${next.redirectUri} before authorization will work.`);
  } else {
    warning.hidden = true;
  }
  renderIssuers(next);
  renderBanner(next);
  renderSwitch(next);
  renderSteps(next);
  renderToken(next);
  renderRpc(next);
  renderConsole(next);
  const key = JSON.stringify({
    tools: (next.tools || []).map((tool) => tool.name),
    resources: (next.resources || []).map((item) => item.uri),
    prompts: (next.prompts || []).map((item) => item.name),
    connected: next.connected,
    error: next.catalogError,
  });
  if (key !== catalogKey) {
    catalogKey = key;
    renderTools(next);
    renderResources(next);
    renderPrompts(next);
  }
}

function renderIssuers(next) {
  const node = $("issuers");
  if (!next.issuers.length) {
    text(node, "Issuer: not discovered yet.");
    return;
  }
  if (next.issuersDiffer) {
    text(node, next.issuers.map((entry) => `${entry.label}: ${entry.issuer}`).join("   ·   "));
    return;
  }
  const both = next.issuers.length > 1 ? " Both endpoints were discovered separately and do not share a token." : "";
  text(node, `Issuer: ${next.issuers[0].issuer}.${both}`);
}

function renderBanner(next) {
  const banner = $("banner");
  if (next.flowExpired) {
    banner.hidden = false;
    text(banner, "The pending authorization expired after 10 minutes. Reset the flow to start again.");
    return;
  }
  banner.hidden = true;
}

function renderSwitch(next) {
  const host = $("endpoint-switch");
  host.replaceChildren();
  for (const endpoint of next.endpoints) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "segment";
    button.textContent = endpoint.label;
    button.setAttribute("aria-pressed", endpoint.id === next.active.id ? "true" : "false");
    button.addEventListener("click", () => changeEndpoint(endpoint.id));
    host.appendChild(button);
  }
}

function renderSteps(next) {
  const list = $("timeline");
  list.replaceChildren();
  for (const step of next.steps) {
    const item = document.createElement("li");
    item.className = `step ${step.status}`;
    const header = document.createElement("header");
    const title = document.createElement("h3");
    title.textContent = `${step.n}. ${step.title}`;
    const status = document.createElement("span");
    status.className = `status ${step.status}`;
    status.textContent = STATUS_LABEL[step.status] || step.status;
    header.append(title, status);
    item.appendChild(header);
    if (step.sentence) {
      const sentence = document.createElement("p");
      sentence.textContent = step.sentence;
      item.appendChild(sentence);
    }
    if (step.payload) {
      const details = document.createElement("details");
      details.className = "raw";
      details.open = step.status === "failed" || step.status === "ok";
      const summary = document.createElement("summary");
      summary.textContent = "Raw payload";
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(step.payload, null, 2);
      details.append(summary, pre);
      item.appendChild(details);
    }
    if (step.id === "authorization" && step.status === "ok" && next.authUrl) {
      const link = document.createElement("a");
      link.className = "button";
      link.href = next.authUrl;
      link.target = "_blank";
      link.rel = "noopener";
      link.textContent = "Open authorization page";
      item.appendChild(link);
    }
    list.appendChild(item);
  }
}

function renderToken(next) {
  const panel = $("token-panel");
  if (!next.token) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  text($("token-type"), next.token.tokenType || "");
  text($("token-scopes"), next.token.scopes || "(none reported)");
  text($("token-preview"), next.token.preview || "");
  tickExpiry();
}

function tickExpiry() {
  clearInterval(expiryTimer);
  const node = $("token-expiry");
  const paint = () => {
    if (!state?.token) return;
    if (!state.token.expiresAt) {
      text(node, "no expiry reported");
      return;
    }
    const remain = state.token.expiresAt - Date.now();
    if (remain <= 0) {
      text(node, "expired");
      return;
    }
    const total = Math.floor(remain / 1000);
    text(node, `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`);
  };
  paint();
  expiryTimer = setInterval(paint, 1000);
}

function renderRpc(next) {
  const panel = $("panel-rpc");
  panel.replaceChildren();
  if (!next.rpc.length) {
    const empty = document.createElement("p");
    empty.textContent = "No JSON-RPC messages yet. They appear after the authenticated connect.";
    panel.appendChild(empty);
    return;
  }
  for (const entry of next.rpc) {
    const row = document.createElement("div");
    row.className = "rpc-line";
    const head = document.createElement("div");
    head.className = "tool-head";
    const title = document.createElement("strong");
    title.textContent = `[${entry.prefix}] ${entry.arrow} ${entry.dir === "out" ? "to server" : "from server"} ${entry.method}`;
    const meta = document.createElement("span");
    meta.className = "meta";
    meta.textContent = `${entry.ms} ms · ${entry.bytes} bytes`;
    head.append(title, meta);
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(entry.payload, null, 2);
    row.append(head, pre);
    panel.appendChild(row);
  }
}

function renderConsole(next) {
  const log = $("console-log");
  log.textContent = next.console.map((entry) => entry.line).join("\n");
  if ($("autoscroll").checked) log.scrollTop = log.scrollHeight;
}

function schemaFields(schema) {
  const properties = schema?.properties || {};
  const required = new Set(schema?.required || []);
  return Object.entries(properties).map(([name, field]) => ({ name, field, required: required.has(name) }));
}

function controlFor(name, field, required) {
  const label = document.createElement("label");
  label.className = "field";
  const title = document.createElement("span");
  title.textContent = required ? `${name} (required)` : name;
  label.appendChild(title);
  if (field.description) {
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = field.description;
    label.appendChild(hint);
  }
  let input;
  if (Array.isArray(field.enum)) {
    input = document.createElement("select");
    if (!required) {
      const empty = document.createElement("option");
      empty.value = "";
      empty.textContent = "(leave unset)";
      input.appendChild(empty);
    }
    for (const option of field.enum) {
      const node = document.createElement("option");
      node.value = String(option);
      node.textContent = String(option);
      input.appendChild(node);
    }
  } else if (field.type === "boolean") {
    input = document.createElement("input");
    input.type = "checkbox";
  } else if (field.type === "number" || field.type === "integer") {
    input = document.createElement("input");
    input.type = "number";
    if (field.type === "integer") input.step = "1";
  } else if (field.type === "object" || field.type === "array") {
    input = document.createElement("textarea");
    input.dataset.json = "1";
  } else {
    input = document.createElement("input");
    input.type = "text";
  }
  input.name = name;
  input.dataset.type = field.type || "string";
  label.appendChild(input);
  return label;
}

function readArguments(form) {
  if (form.dataset.raw === "1") {
    const raw = form.querySelector(".raw-json").value.trim();
    return raw ? JSON.parse(raw) : {};
  }
  const args = {};
  for (const input of form.querySelectorAll("[name]")) {
    if (input.type === "checkbox") {
      args[input.name] = input.checked;
      continue;
    }
    if (input.value === "") continue;
    if (input.dataset.json) args[input.name] = JSON.parse(input.value);
    else if (input.dataset.type === "number" || input.dataset.type === "integer") args[input.name] = Number(input.value);
    else args[input.name] = input.value;
  }
  return args;
}

function resultBlock(value) {
  const details = document.createElement("details");
  details.className = "raw";
  details.open = true;
  const summary = document.createElement("summary");
  summary.textContent = "Result";
  const pre = document.createElement("pre");
  pre.textContent = JSON.stringify(value, null, 2);
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "button secondary";
  copy.textContent = "Copy result";
  copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(pre.textContent);
    copy.textContent = "Copied";
  });
  details.append(summary, pre, copy);
  return details;
}

function renderTools(next) {
  const panel = $("panel-tools");
  panel.replaceChildren();
  if (!next.connected) {
    const empty = document.createElement("p");
    empty.textContent = "Tools appear after step 6 connects.";
    panel.appendChild(empty);
    return;
  }
  if (!next.tools.length) {
    const empty = document.createElement("p");
    empty.textContent = "This server returned no tools.";
    panel.appendChild(empty);
    return;
  }
  for (const tool of next.tools) {
    const card = document.createElement("article");
    card.className = "tool";
    const title = document.createElement("h3");
    title.textContent = tool.name;
    card.appendChild(title);
    if (tool.description) {
      const description = document.createElement("p");
      description.textContent = tool.description;
      card.appendChild(description);
    }
    const form = document.createElement("form");
    const fields = document.createElement("div");
    for (const field of schemaFields(tool.inputSchema)) fields.appendChild(controlFor(field.name, field.field, field.required));
    const rawWrap = document.createElement("label");
    rawWrap.className = "check";
    const rawToggle = document.createElement("input");
    rawToggle.type = "checkbox";
    rawWrap.append(rawToggle, document.createTextNode("Edit raw JSON"));
    const raw = document.createElement("textarea");
    raw.className = "raw-json";
    raw.hidden = true;
    raw.value = "{}";
    rawToggle.addEventListener("change", () => {
      form.dataset.raw = rawToggle.checked ? "1" : "0";
      fields.hidden = rawToggle.checked;
      raw.hidden = !rawToggle.checked;
    });
    const row = document.createElement("div");
    row.className = "row";
    const call = document.createElement("button");
    call.type = "submit";
    call.className = "button";
    call.textContent = "Call tool";
    const spinner = document.createElement("span");
    spinner.className = "spinner";
    row.append(call, spinner);
    const output = document.createElement("div");
    form.append(fields, rawWrap, raw, row);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      call.disabled = true;
      const started = performance.now();
      spinner.textContent = "Working…";
      const tick = setInterval(() => {
        spinner.textContent = `Working… ${Math.round(performance.now() - started)} ms`;
      }, 100);
      try {
        const payload = await api("/api/tools/call", { method: "POST", body: { name: tool.name, arguments: readArguments(form) } });
        if (payload.state) applyState(payload.state);
        output.replaceChildren(resultBlock(payload.result));
        spinner.textContent = `${payload.elapsedMs} ms`;
      } catch (error) {
        spinner.textContent = error.message;
      } finally {
        clearInterval(tick);
        call.disabled = false;
      }
    });
    card.append(form, output);
    panel.appendChild(card);
  }
}

function renderResources(next) {
  const panel = $("panel-resources");
  panel.replaceChildren();
  if (!next.resources.length) {
    const empty = document.createElement("p");
    empty.textContent = next.connected ? "This server returned no resources." : "Resources appear after step 6 connects.";
    panel.appendChild(empty);
    return;
  }
  for (const resource of next.resources) {
    const card = document.createElement("article");
    card.className = "stack-item";
    const title = document.createElement("h3");
    title.textContent = resource.name || resource.uri;
    const uri = document.createElement("p");
    uri.textContent = resource.uri;
    const output = document.createElement("div");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "button";
    button.textContent = "Read resource";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const payload = await api("/api/resources/read", { method: "POST", body: { uri: resource.uri } });
        if (payload.state) applyState(payload.state);
        output.replaceChildren(resultBlock(payload.result));
      } catch (error) {
        output.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
    card.append(title, uri, button, output);
    panel.appendChild(card);
  }
}

function renderPrompts(next) {
  const panel = $("panel-prompts");
  panel.replaceChildren();
  if (!next.prompts.length) {
    const empty = document.createElement("p");
    empty.textContent = next.connected ? "This server returned no prompts." : "Prompts appear after step 6 connects.";
    panel.appendChild(empty);
    return;
  }
  for (const prompt of next.prompts) {
    const card = document.createElement("article");
    card.className = "stack-item";
    const title = document.createElement("h3");
    title.textContent = prompt.name;
    card.appendChild(title);
    if (prompt.description) {
      const description = document.createElement("p");
      description.textContent = prompt.description;
      card.appendChild(description);
    }
    const form = document.createElement("form");
    for (const argument of prompt.arguments || []) {
      form.appendChild(controlFor(argument.name, { type: "string", description: argument.description }, argument.required));
    }
    const button = document.createElement("button");
    button.type = "submit";
    button.className = "button";
    button.textContent = "Get prompt";
    const output = document.createElement("div");
    form.appendChild(button);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      button.disabled = true;
      try {
        const payload = await api("/api/prompts/get", {
          method: "POST",
          body: { name: prompt.name, arguments: readArguments(form) },
        });
        if (payload.state) applyState(payload.state);
        output.replaceChildren(resultBlock(payload.result));
      } catch (error) {
        output.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
    card.append(form, output);
    panel.appendChild(card);
  }
}

function stepStatus(id) {
  return state?.steps?.find((step) => step.id === id)?.status;
}

async function refresh() {
  applyState(await api("/api/state"));
}

function stopDemo() {
  demoGeneration += 1;
  $("run-demo").disabled = false;
}

async function changeEndpoint(id) {
  if (!state || id === state.active.id) return;
  stopDemo();
  catalogKey = "";
  const payload = await api("/api/endpoint", { method: "POST", body: { id } });
  applyState(payload.state);
}

async function resetFlow() {
  stopDemo();
  catalogKey = "";
  const payload = await api("/api/flow/reset", { method: "POST", body: {} });
  applyState(payload.state);
  return payload.state;
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function waitForCallback(generation) {
  clearInterval(callbackTimer);
  return new Promise((resolve) => {
    const check = () => {
      if (generation !== demoGeneration) {
        clearInterval(callbackTimer);
        resolve("stopped");
        return;
      }
      const status = stepStatus("callback");
      if (status === "ok") {
        clearInterval(callbackTimer);
        resolve("ok");
      } else if (status === "failed" || state?.flowExpired) {
        clearInterval(callbackTimer);
        resolve("failed");
      }
    };
    callbackTimer = setInterval(async () => {
      try {
        applyState(await api("/api/state"));
      } catch {
        /* keep waiting */
      }
      check();
    }, 400);
  });
}

async function runDemo() {
  const generation = ++demoGeneration;
  const button = $("run-demo");
  button.disabled = true;
  const alive = () => generation === demoGeneration;
  try {
    let payload = await api("/api/flow/reset", { method: "POST", body: {} });
    if (!alive()) return;
    applyState(payload.state);
    if (stepStatus("discovery") !== "ok") return;
    await wait(700);
    if (!alive()) return;
    payload = await api("/api/steps/registration", { method: "POST", body: {} });
    applyState(payload.state);
    if (!payload.ok || !alive()) return;
    await wait(700);
    if (!alive()) return;
    payload = await api("/api/steps/authorization", { method: "POST", body: {} });
    applyState(payload.state);
    if (!payload.ok || !alive()) return;
    if (payload.state.authUrl) window.open(payload.state.authUrl, "isi-oauth-demo");
    const callback = await waitForCallback(generation);
    if (callback !== "ok" || !alive()) return;
    await wait(700);
    if (!alive()) return;
    payload = await api("/api/steps/exchange", { method: "POST", body: {} });
    applyState(payload.state);
    if (!payload.ok || !alive()) return;
    await wait(700);
    if (!alive()) return;
    payload = await api("/api/steps/connect", { method: "POST", body: {} });
    catalogKey = "";
    applyState(payload.state);
  } catch (error) {
    const banner = $("banner");
    banner.hidden = false;
    text(banner, error.message);
  } finally {
    if (generation === demoGeneration) button.disabled = false;
  }
}

$("copy-redirect").addEventListener("click", async () => {
  const value = $("redirect-uri").value;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    $("redirect-uri").select();
    document.execCommand("copy");
  }
  $("copy-redirect").textContent = "Copied";
  setTimeout(() => {
    $("copy-redirect").textContent = "Copy redirect URI";
  }, 1500);
});

$("reset-flow").addEventListener("click", () => {
  resetFlow().catch((error) => {
    const banner = $("banner");
    banner.hidden = false;
    text(banner, error.message);
  });
});

$("run-demo").addEventListener("click", () => {
  runDemo();
});

$("show-token").addEventListener("click", async () => {
  const preview = $("token-preview");
  const payload = await api("/api/token/reveal", { method: "POST", body: {} });
  let value = payload.value || "";
  text(preview, value);
  clearTimeout(revealTimer);
  revealTimer = setTimeout(() => {
    value = "";
    if (state?.token?.preview) text(preview, state.token.preview);
  }, 10000);
});

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => {
    for (const other of document.querySelectorAll(".tab")) {
      other.setAttribute("aria-selected", other === tab ? "true" : "false");
    }
    for (const panel of document.querySelectorAll(".panel")) panel.hidden = true;
    $(`panel-${tab.dataset.tab}`).hidden = false;
  });
}

refresh().catch((error) => {
  const banner = $("banner");
  banner.hidden = false;
  text(banner, error.message);
});
