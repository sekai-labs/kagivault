import init, { WasmClient } from "/app/assets/kagivault_web_wasm.js";

const $ = (id) => document.getElementById(id);
const qs = (sel) => document.querySelector(sel);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

const ERROR_TEXT = {
  invalid_request: "The request was malformed or failed validation.",
  unauthorized: "Sign-in failed or your session has expired.",
  forbidden: "That action is not allowed.",
  not_found: "The requested resource was not found.",
  conflict: "That action conflicts with the current state.",
  rate_limited: "Too many attempts. Please wait and try again.",
  unavailable: "The service is temporarily unavailable.",
  internal: "An internal server error occurred.",
};

let wasm = null;
let wasmReady = false;
let csrfToken = "";
let sessionEmail = "";
let currentSaltHex = "";
let pendingSessionId = null;
let activeMode = "login";
let inviteOnly = false;
let publicOrigin = "";
let registrationCompleted = false;
let needsFreshRegistration = false;
let onboardingEmail = "";
let onboardingSecret = "";
let personalVaultId = null;
let vaultKeyLoaded = false;
let vaultItems = [];
let lockedItemCount = 0;
let selectedItemId = null;
let editingItemId = null;
let showDetailPassword = false;
let vaultPager = null;

class ApiError extends Error {
  constructor(status, code, correlationId) {
    super(code || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.code = code || "";
    this.correlationId = correlationId || "";
  }
}

function errorMessage(err, fallback) {
  if (err instanceof ApiError) {
    const base = ERROR_TEXT[err.code] || fallback || `Request failed (HTTP ${err.status}).`;
    return err.correlationId ? `${base} Reference: ${err.correlationId}` : base;
  }
  return fallback || "Network error. Please try again.";
}

function setHidden(el, hide) {
  if (el) el.classList.toggle("hidden", hide);
}

const FIELD_ERROR_CLASS = "kv-error field-error";
const BTN_PRIMARY = "inline-flex items-center justify-center gap-2 rounded-md bg-[#175ddc] px-3.5 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-[#1a41ac] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#175ddc] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50";
const BTN_SECONDARY = "inline-flex items-center justify-center gap-2 rounded-md border border-[#b4c2d4] bg-white px-3.5 py-2 text-sm font-semibold text-[#1b2029] shadow-sm transition hover:bg-[#f3f6f9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#175ddc] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50";
const BTN_DANGER = "inline-flex items-center justify-center gap-2 rounded-md bg-[#cb263a] px-3.5 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-[#951b2a] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#cb263a] focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50";
const BTN_SMALL = "px-2.5 py-1.5 text-xs";

function showBanner(el, text, kind = "error") {
  if (!el) return;
  el.textContent = text;
  el.className = "kv-alert mb-4 " + (kind === "error" ? "kv-alert-error" : "kv-alert-success");
  el.setAttribute("role", kind === "error" ? "alert" : "status");
}

function clearBanner(el) {
  if (!el) return;
  el.textContent = "";
  el.className = "kv-alert mb-4 hidden";
}

function clearFieldErrors(form) {
  if (!form) return;
  form.querySelectorAll(".field-error").forEach((el) => {
    el.textContent = "";
    el.classList.add("hidden");
  });
  form.querySelectorAll("[aria-invalid]").forEach((el) => el.removeAttribute("aria-invalid"));
}

function setFieldError(input, errorEl, message) {
  if (input) input.setAttribute("aria-invalid", "true");
  if (errorEl) {
    errorEl.textContent = message;
    errorEl.className = FIELD_ERROR_CLASS;
    errorEl.classList.remove("hidden");
  }
}

function setBusy(button, busy, label) {
  if (!button) return;
  if (busy) {
    if (button.getAttribute("aria-busy") !== "true") {
      button.dataset.busyHtml = button.innerHTML;
    }
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    const spinner = document.createElement("span");
    spinner.className = "kv-spinner";
    spinner.setAttribute("aria-hidden", "true");
    const text = document.createElement("span");
    text.textContent = label || "";
    button.replaceChildren(spinner, text);
  } else {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (button.dataset.busyHtml !== undefined) {
      button.innerHTML = button.dataset.busyHtml;
      delete button.dataset.busyHtml;
    }
  }
}

function setButtonLabel(button, label) {
  if (!button) return;
  const target = button.querySelector("[data-button-label]");
  if (target) target.textContent = label;
  else button.textContent = label;
}

function accountHandle(email) {
  const value = (email || "").trim();
  const at = value.indexOf("@");
  return at > 0 ? value.slice(0, at) : value;
}

async function apiRequest(method, path, body, extraHeaders = {}) {
  const headers = { ...extraHeaders };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let resp;
  try {
    resp = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "");
  }
  const text = await resp.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (!resp.ok) {
    const code = json?.error?.code || "";
    const correlationId = json?.error?.correlationId || "";
    throw new ApiError(resp.status, code, correlationId);
  }
  return json;
}

const apiGet = (path) => apiRequest("GET", path);
const apiPost = (path, body, extra) => apiRequest("POST", path, body, extra);
const apiDelete = (path) => apiRequest("DELETE", path);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function badge(text, variant) {
  return el("span", "kv-badge " + (variant || "kv-badge-neutral"), text);
}

function buildRow({ title, meta, metaClass, actions = [] }) {
  const li = el("li", "flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm");
  const info = el("div", "min-w-0 flex-1");
  const heading = el("div", "flex flex-wrap items-center gap-2 break-words font-semibold text-ink");
  if (Array.isArray(title)) title.forEach((node) => heading.append(node));
  else if (title instanceof Node) heading.appendChild(title);
  else heading.textContent = title || "";
  info.appendChild(heading);
  if (meta !== undefined && meta !== null && meta !== "") {
    const metaEl = el("div", metaClass || "mt-1 break-all font-mono text-xs text-ink-muted");
    metaEl.textContent = meta;
    info.appendChild(metaEl);
  }
  li.appendChild(info);
  if (actions.length > 0) {
    const group = el("div", "flex flex-wrap items-center gap-2");
    actions.forEach((node) => group.appendChild(node));
    li.appendChild(group);
  }
  return li;
}

function rowButton(label, variant, onClick) {
  const button = el("button", "kv-btn " + (variant || "kv-btn-secondary") + " kv-btn-sm", label);
  button.type = "button";
  if (onClick) button.addEventListener("click", onClick);
  return button;
}

function buildListQuery(params) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    query.set(key, String(value));
  }
  return query.toString();
}

// Builds a page loader for a keyset-paginated list endpoint.
function pageFetcher(path, key) {
  return async ({ limit, cursor, q, sort, order }) => {
    const query = buildListQuery({ limit, cursor, q, sort, order });
    const separator = path.includes("?") ? "&" : "?";
    const data = await apiGet(query ? `${path}${separator}${query}` : path);
    return {
      items: (data && data[key]) || [],
      nextCursor: data && data.nextCursor !== undefined ? data.nextCursor : null,
    };
  };
}

// Loads every page of a list endpoint for pickers that need the full set.
async function fetchAllPages(path, params = {}) {
  const items = [];
  let cursor = null;
  for (let guard = 0; guard < 50; guard += 1) {
    const query = buildListQuery({ ...params, limit: 100, cursor });
    const data = await apiGet(`${path}${path.includes("?") ? "&" : "?"}${query}`);
    const page = Object.values(data || {}).find((value) => Array.isArray(value)) || [];
    items.push(...page);
    cursor = data && data.nextCursor ? data.nextCursor : null;
    if (!cursor) break;
  }
  return items;
}

let pagedListCount = 0;

// Renders a toolbar (search, sort, order, page size), a paged list, and pager
// controls inside `mount`. `fetchPage` resolves `{ items, nextCursor }`.
function createPagedList(config) {
  const mount = typeof config.mount === "string" ? $(config.mount) : config.mount;
  if (!mount) return null;
  const name = config.label || "List";
  const sorts = config.sorts || [];
  const state = {
    q: "",
    sort: config.defaultSort || (sorts[0] ? sorts[0].value : ""),
    order: config.defaultOrder || "asc",
    limit: config.pageSize || 25,
    cursor: "",
    stack: [],
    nextCursor: null,
    page: 0,
    seq: 0,
    loading: false,
  };
  const uid = `paged-${(pagedListCount += 1)}`;

  const toolbar = el("div", "flex flex-col gap-2.5 lg:flex-row lg:flex-wrap lg:items-end");
  const searchWrap = el("div", "min-w-0 flex-1 sm:min-w-[12rem]");
  const searchLabel = el("label", "sr-only", `${name}: search`);
  const search = document.createElement("input");
  search.id = `${uid}-search`;
  search.type = "search";
  search.className = "kv-input";
  search.placeholder = config.searchPlaceholder || `Search ${name.toLowerCase()}`;
  search.setAttribute("aria-label", `${name}: search`);
  searchLabel.htmlFor = search.id;
  searchWrap.append(searchLabel, search);

  const controls = el("div", "grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-end");

  function selectField(labelText, options, value, onChange) {
    const wrap = el("div", "min-w-0");
    const select = document.createElement("select");
    select.id = `${uid}-${labelText.toLowerCase().replace(/[^a-z]+/g, "-")}`;
    select.className = "kv-select";
    select.setAttribute("aria-label", `${name}: ${labelText.toLowerCase()}`);
    for (const option of options) {
      const opt = document.createElement("option");
      opt.value = option.value;
      opt.textContent = option.label;
      select.appendChild(opt);
    }
    select.value = value;
    select.addEventListener("change", onChange);
    const label = el("label", "kv-label text-xs", labelText);
    label.htmlFor = select.id;
    wrap.append(label, select);
    return { wrap, select };
  }

  const sortField = selectField(
    "Sort by",
    sorts.length > 0 ? sorts : [{ value: "", label: "Default" }],
    state.sort,
    () => {
      state.sort = sortField.select.value;
      firstPage();
      load();
    }
  );
  const orderField = selectField(
    "Order",
    [
      { value: "asc", label: "Ascending" },
      { value: "desc", label: "Descending" },
    ],
    state.order,
    () => {
      state.order = orderField.select.value;
      firstPage();
      load();
    }
  );
  const sizeField = selectField(
    "Per page",
    [
      { value: "10", label: "10" },
      { value: "25", label: "25" },
      { value: "50", label: "50" },
    ],
    String(state.limit),
    () => {
      state.limit = Number(sizeField.select.value) || 25;
      firstPage();
      load();
    }
  );
  controls.append(sortField.wrap, orderField.wrap, sizeField.wrap);
  toolbar.append(searchWrap, controls);

  const list = document.createElement("ul");
  list.className = config.listClass || "mt-2.5 max-h-64 overflow-y-auto divide-y divide-line rounded-xl border border-line bg-surface";
  list.setAttribute("aria-label", name);

  const footer = el("div", "mt-2 flex flex-wrap items-center justify-between gap-2 px-1 py-1.5");
  const status = el("p", "text-xs text-ink-muted tabular-nums", "Page 1");
  status.setAttribute("aria-live", "polite");
  const nav = el("div", "flex flex-wrap gap-2");
  const prev = rowButton("Previous", "kv-btn-secondary");
  const next = rowButton("Next", "kv-btn-secondary");
  nav.append(prev, next);
  footer.append(status, nav);
  mount.replaceChildren(toolbar, list, footer);

  function firstPage() {
    state.cursor = "";
    state.stack = [];
    state.nextCursor = null;
    state.page = 0;
  }

  function setLoading(loading) {
    state.loading = loading;
    prev.disabled = loading || state.stack.length === 0;
    next.disabled = loading || !state.nextCursor;
    if (loading) {
      status.textContent = "Loading";
      return;
    }
    const shown = list.querySelectorAll("[data-paged-row]").length;
    status.textContent = `Page ${state.page + 1}, ${shown} shown`;
  }

  function messageRow(text, retry) {
    const li = el("li", "kv-vault-list-empty");
    li.appendChild(el("p", "", text));
    if (retry) {
      const button = rowButton("Retry", "kv-btn-secondary", () => load());
      button.classList.add("mt-3");
      li.appendChild(button);
    }
    return li;
  }

  async function load() {
    const seq = (state.seq += 1);
    list.setAttribute("aria-busy", "true");
    setLoading(true);
    try {
      const result =
        (await config.fetchPage({
          limit: state.limit,
          cursor: state.cursor,
          q: state.q,
          sort: state.sort,
          order: state.order,
        })) || {};
      if (seq !== state.seq) return;
      const items = result.items || [];
      state.nextCursor =
        result.nextCursor === null || result.nextCursor === undefined ? null : String(result.nextCursor);
      list.replaceChildren();
      if (items.length === 0) {
        list.appendChild(
          messageRow(
            state.q ? config.noResultsText || "No results match this search." : config.emptyText || "Nothing here yet.",
            false
          )
        );
      } else {
        const fragment = document.createDocumentFragment();
        items.forEach((item, index) => {
          const node = config.renderItem(item, index);
          if (!node) return;
          let row = node;
          if (row.tagName !== "LI") {
            row = document.createElement("li");
            row.appendChild(node);
          }
          row.setAttribute("data-paged-row", "");
          fragment.appendChild(row);
        });
        list.appendChild(fragment);
      }
      if (config.onRender) config.onRender(items);
    } catch (err) {
      if (seq !== state.seq) return;
      state.nextCursor = null;
      list.replaceChildren(messageRow(errorMessage(err, "Could not load this list."), true));
      if (config.onError) config.onError(err);
    } finally {
      if (seq === state.seq) {
        list.removeAttribute("aria-busy");
        setLoading(false);
      }
    }
  }

  let searchTimer = null;
  search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      const value = search.value.trim();
      if (value === state.q) return;
      state.q = value;
      firstPage();
      load();
    }, 250);
  });

  prev.addEventListener("click", () => {
    if (state.loading || state.stack.length === 0) return;
    state.cursor = state.stack.pop();
    state.page -= 1;
    load();
  });

  next.addEventListener("click", () => {
    if (state.loading || !state.nextCursor) return;
    state.stack.push(state.cursor);
    state.cursor = state.nextCursor;
    state.page += 1;
    load();
  });

  return {
    reload: load,
    reset() {
      firstPage();
      return load();
    },
    destroy() {
      state.seq += 1;
      mount.replaceChildren();
    },
  };
}

function b64ToHex(b64) {
  const bin = atob(b64);
  let out = "";
  for (let i = 0; i < bin.length; i += 1) {
    out += bin.charCodeAt(i).toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToB64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function b64ToBytes(text) {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function hexToB64(hex) {
  let bin = "";
  for (let i = 0; i < hex.length; i += 2) {
    bin += String.fromCharCode(Number.parseInt(hex.slice(i, i + 2), 16));
  }
  return btoa(bin);
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to execCommand below.
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

async function copyWithFeedback(button, text, banner = null) {
  const ok = await copyText(text);
  if (button) {
    const feedback = ok ? "Copied" : "Copy failed";
    const label = button.querySelector("[data-button-label]");
    const setText = (value) => {
      const target = button.querySelector("[data-button-label]");
      if (target) target.textContent = value;
      else button.textContent = value;
    };
    if (!button.dataset.copyLabel) {
      button.dataset.copyLabel = label ? label.textContent : button.textContent;
    }
    if (button.dataset.copyTimer) clearTimeout(Number(button.dataset.copyTimer));
    setText(feedback);
    const timer = setTimeout(() => {
      if (button.isConnected) setText(button.dataset.copyLabel);
      delete button.dataset.copyTimer;
    }, 1200);
    button.dataset.copyTimer = String(timer);
  }
  const status = $("copy-status");
  if (status) {
    status.textContent = ok ? "Copied to clipboard." : "Could not copy to clipboard.";
  }
  if (!ok && banner) showBanner(banner, "Could not copy to clipboard.", "error");
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function emergencyKitText(email, secretKey) {
  return [
    "Kagivault Emergency Kit",
    "======================",
    "",
    `Deployment: ${publicOrigin || window.location.origin}`,
    `Email: ${email}`,
    `Secret Key: ${secretKey}`,
    "",
    "Keep this file somewhere safe and offline. Anyone with your master",
    "password and Secret Key can decrypt your vault. The Secret Key is",
    "never sent to the server and cannot be recovered if you lose it.",
    "",
  ].join("\n");
}

async function initWasm() {
  await init("/app/assets/kagivault_web_wasm_bg.wasm");
  wasm = new WasmClient();
  wasmReady = true;
}

async function getSessionInfo() {
  try {
    return await apiGet("/api/v1/auth/session");
  } catch (err) {
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) return null;
    throw err;
  }
}

function setPasswordReveal(input, button, show) {
  if (!input || !button) return;
  input.type = show ? "text" : "password";
  const text = show ? "Hide" : "Show";
  const target = button.querySelector("[data-reveal-label]");
  if (target) target.textContent = text;
  else button.textContent = text;
  button.setAttribute("aria-pressed", show ? "true" : "false");
  const label = show ? button.dataset.labelHide : button.dataset.labelShow;
  if (label) button.setAttribute("aria-label", label);
}

function resetReveal(inputId, buttonId) {
  setPasswordReveal($(inputId), $(buttonId), false);
}

function showAuthShell() {
  setHidden($("auth-shell"), false);
  setHidden($("unlock-shell"), true);
  setHidden($("workspace-shell"), true);
  setHidden($("auth-view"), false);
  setHidden($("twofactor-panel"), true);
  setHidden($("onboarding-panel"), true);
}

function showUnlockPanel() {
  setHidden($("auth-shell"), true);
  setHidden($("unlock-shell"), false);
  setHidden($("workspace-shell"), true);
  if ($("unlock-email")) $("unlock-email").textContent = sessionEmail;
  if ($("kv-unlock-password")) $("kv-unlock-password").value = "";
  if ($("kv-unlock-secret-key")) $("kv-unlock-secret-key").value = "";
  clearFieldErrors($("kv-unlock-form"));
  resetReveal("kv-unlock-password", "kv-unlock-reveal-password");
  resetReveal("kv-unlock-secret-key", "kv-unlock-reveal-secret");
  clearBanner($("unlock-banner"));
  setTimeout(() => $("kv-unlock-password")?.focus(), 0);
}

function showOnboarding(email, secretKey) {
  onboardingEmail = email;
  onboardingSecret = secretKey;
  setHidden($("auth-view"), true);
  setHidden($("twofactor-panel"), true);
  setHidden($("onboarding-panel"), false);
  $("onboarding-email").textContent = email;
  $("onboarding-secret").textContent = secretKey;
  $("onboarding-confirm").checked = false;
  $("onboarding-continue").disabled = true;
  $("onboarding-title")?.focus();
}

function setAuthMode(mode, opts = {}) {
  activeMode = mode;
  const register = mode === "register";
  clearBanner($("auth-banner"));
  clearFieldErrors($("kv-auth-form"));
  $("kv-password").value = "";
  resetReveal("kv-password", "kv-reveal-password");
  resetReveal("kv-secret-key", "kv-reveal-secret");
  setHidden($("register-fields"), !register);
  setHidden($("register-confirm-field"), !register);
  setHidden($("secret-key-actions"), !register);
  setHidden($("kv-gen-key"), !register);
  setHidden($("invite-field"), !register || !inviteOnly);
  setHidden($("kv-resend-verification"), register);
  for (const [tabId, active] of [
    ["tab-login", !register],
    ["tab-register", register],
  ]) {
    const tab = $(tabId);
    tab.setAttribute("aria-selected", active ? "true" : "false");
    tab.setAttribute("tabindex", active ? "0" : "-1");
  }
  $("kv-auth-form").setAttribute("aria-labelledby", register ? "tab-register" : "tab-login");
  $("auth-heading").textContent = register ? "Create your vault" : "Sign in to your vault";
  $("auth-subtitle").textContent = register
    ? "Pick a master password and generate a Secret Key. You need both to unlock your vault."
    : "Enter your email, master password, and Secret Key.";
  setButtonLabel($("kv-submit"), register ? "Create account" : "Log in");
  $("kv-password").setAttribute("autocomplete", register ? "new-password" : "current-password");
  $("kv-invite").required = register && inviteOnly;
  if (register && wasmReady) {
    if (opts.regenerate === true || needsFreshRegistration || !$("kv-salt").value) {
      $("kv-salt").value = WasmClient.generate_salt();
      needsFreshRegistration = false;
    }
    if (opts.regenerate === true || !$("kv-secret-key").value.trim()) {
      $("kv-secret-key").value = WasmClient.generate_secret_key();
    }
  }
  if (register) $("kv-secret-saved").checked = false;
}

async function handleEmailVerification() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("verify");
  if (!token) return false;
  const banner = $("auth-banner");
  let ok = false;
  try {
    await apiPost("/api/v1/auth/verify-email", { token });
    showBanner(banner, "Email verified. Sign in to open your vault.", "ok");
    ok = true;
  } catch (err) {
    showBanner(
      banner,
      errorMessage(err, "Verification failed. The link may have expired or already been used."),
      "error"
    );
  } finally {
    params.delete("verify");
    const qs = params.toString();
    window.history.replaceState(null, "", window.location.pathname + (qs ? `?${qs}` : ""));
  }
  return ok;
}

async function handleResendVerification() {
  const banner = $("auth-banner");
  clearBanner(banner);
  clearFieldErrors($("kv-auth-form"));
  const email = $("kv-email").value.trim();
  if (!EMAIL_RE.test(email)) {
    setFieldError($("kv-email"), $("kv-email-error"), "Enter your email address first.");
    $("kv-email").focus();
    return;
  }
  const button = $("kv-resend-verification");
  setBusy(button, true, "Sending");
  try {
    await apiPost("/api/v1/auth/resend-verification", { email });
    showBanner(
      banner,
      "If an unverified account exists for that address, a new verification email has been sent.",
      "ok"
    );
  } catch (err) {
    showBanner(banner, errorMessage(err, "Could not resend the verification email."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  const banner = $("auth-banner");
  clearBanner(banner);
  if (!wasm) {
    showBanner(banner, "The vault runtime failed to load. Reload the page to try again.", "error");
    return;
  }
  if (activeMode === "register" && wasmReady) {
    if (!/^[0-9a-f]{32}$/i.test($("kv-salt").value.trim())) {
      $("kv-salt").value = WasmClient.generate_salt();
    }
    if (!$("kv-secret-key").value.trim()) {
      $("kv-secret-key").value = WasmClient.generate_secret_key();
    }
  }
  const form = $("kv-auth-form");
  clearFieldErrors(form);
  const email = $("kv-email").value.trim();
  const password = $("kv-password").value;
  const secretKey = $("kv-secret-key").value.trim();
  const invite = $("kv-invite").value.trim();
  let valid = true;
  if (!EMAIL_RE.test(email)) {
    setFieldError($("kv-email"), $("kv-email-error"), "Enter a valid email address.");
    valid = false;
  }
  if (!password) {
    setFieldError($("kv-password"), $("kv-password-error"), "Enter your master password.");
    valid = false;
  }
  if (!HEX64_RE.test(secretKey)) {
    setFieldError(
      $("kv-secret-key"),
      $("kv-secret-key-error"),
      "Enter or generate a 64-character hex Secret Key."
    );
    valid = false;
  }
  if (activeMode === "register") {
    if (inviteOnly && !invite) {
      setFieldError($("kv-invite"), $("kv-invite-error"), "An invitation token is required.");
      valid = false;
    }
    if (!$("kv-secret-saved").checked) {
      setFieldError(
        $("kv-secret-saved"),
        $("kv-secret-saved-error"),
        "Confirm that you saved your Secret Key."
      );
      valid = false;
    }
  }
  if (!valid) {
    form.querySelector("[aria-invalid='true']")?.focus();
    return;
  }
  const submit = $("kv-submit");
  const registering = activeMode === "register";
  setBusy(submit, true, registering ? "Creating account" : "Signing in");
  try {
    let saltHex;
    if (registering) {
      saltHex = $("kv-salt").value.trim();
      if (!/^[0-9a-f]{32}$/i.test(saltHex)) {
        saltHex = WasmClient.generate_salt();
        $("kv-salt").value = saltHex;
      }
    } else {
      const saltResp = await apiPost("/api/v1/auth/kdf-salt", { email });
      saltHex = b64ToHex(saltResp.accountSalt);
    }
    if (registering) {
      const displayName = $("kv-display-name").value.trim() || "User";
      const startReq = JSON.parse(wasm.start_registration(password, saltHex, secretKey, invite));
      const startResp = await apiPost("/api/v1/auth/register/start", startReq, {
        "X-Kagivault-Email": email,
      });
      const finishReq = JSON.parse(wasm.finish_registration(startResp.credentialResponse));
      const finishHeaders = {
        "X-Kagivault-Email": email,
        "X-Kagivault-Display-Name": displayName,
      };
      if (invite) finishHeaders["X-Kagivault-Invite-Token"] = invite;
      await apiPost("/api/v1/auth/register/finish", finishReq, finishHeaders);
      wasm.lock();
      needsFreshRegistration = true;
      $("kv-password").value = "";
      $("kv-secret-key").value = "";
      resetReveal("kv-password", "kv-reveal-password");
      resetReveal("kv-secret-key", "kv-reveal-secret");
      showOnboarding(email, secretKey);
      return;
    }
    const startReq = JSON.parse(wasm.start_login(email, password, saltHex, secretKey));
    const startResp = await apiPost("/api/v1/auth/opaque/start", startReq, {
      "X-Kagivault-Email": email,
    });
    const finishReq = JSON.parse(
      wasm.finish_login(startResp.credentialResponse, "Kagivault Web")
    );
    const sessionResp = await apiPost("/api/v1/auth/opaque/finish", finishReq, {
      "X-Kagivault-Email": email,
    });
    csrfToken = sessionResp.csrfToken || "";
    sessionEmail = email;
    currentSaltHex = saltHex;
    $("kv-password").value = "";
    if (sessionResp.requiresTwoFactor) {
      showTwoFactorChallenge(sessionResp.sessionId);
      return;
    }
    await ensurePersonalVault();
    await enterVault();
  } catch (err) {
    if (registering) {
      showBanner(banner, errorMessage(err, "Registration failed. Check your details."), "error");
    } else {
      showBanner(
        banner,
        errorMessage(err, "Sign-in failed. Check your email, master password, and Secret Key."),
        "error"
      );
    }
  } finally {
    setBusy(submit, false);
  }
}

function showTwoFactorChallenge(sessionId) {
  pendingSessionId = sessionId;
  clearBanner($("auth-banner"));
  clearFieldErrors($("kv-2fa-form"));
  setHidden($("auth-view"), true);
  setHidden($("onboarding-panel"), true);
  setHidden($("twofactor-panel"), false);
  setHidden($("auth-shell"), false);
  setHidden($("workspace-shell"), true);
  $("kv-2fa-proof").value = "";
  $("kv-2fa-method").value = "totp";
  $("kv-2fa-proof")?.focus();
}

async function handleTwoFactorSubmit(event) {
  event.preventDefault();
  const banner = $("auth-banner");
  clearBanner(banner);
  clearFieldErrors($("kv-2fa-form"));
  const proof = $("kv-2fa-proof").value.trim();
  if (!proof) {
    setFieldError($("kv-2fa-proof"), $("kv-2fa-proof-error"), "Enter your verification code.");
    $("kv-2fa-proof").focus();
    return;
  }
  const button = $("kv-2fa-verify");
  setBusy(button, true, "Verifying");
  try {
    await apiPost("/api/v1/auth/2fa/verify", {
      sessionId: pendingSessionId,
      method: $("kv-2fa-method").value,
      proof,
    });
    pendingSessionId = null;
    setHidden($("twofactor-panel"), true);
    setHidden($("auth-view"), false);
    await ensurePersonalVault();
    await enterVault();
  } catch (err) {
    showBanner(banner, errorMessage(err, "Verification failed."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function logoutServer() {
  if (!csrfToken) return;
  try {
    await apiPost("/api/v1/auth/logout", {});
  } catch {
    // Best-effort server logout; clear local state regardless.
  }
}

function clearSensitiveInputs() {
  for (const id of [
    "kv-password",
    "kv-secret-key",
    "kv-2fa-proof",
    "item-password",
    "kv-unlock-password",
    "kv-unlock-secret-key",
  ]) {
    const el = $(id);
    if (el) el.value = "";
  }
  if ($("onboarding-secret")) $("onboarding-secret").textContent = "";
}

function clearVaultDom() {
  for (const id of [
    "detail-title",
    "detail-username",
    "detail-password",
    "detail-url",
    "detail-totp",
    "detail-notes",
  ]) {
    const el = $(id);
    if (!el) continue;
    el.textContent = "";
    if (el === $("detail-url")) el.removeAttribute("href");
  }
  const form = $("kv-item-form");
  if (form) form.reset();
  vaultPager = null;
  $("vault-list")?.replaceChildren();
}

function resetLocalState() {
  if (wasm) wasm.lock();
  csrfToken = "";
  sessionEmail = "";
  currentSaltHex = "";
  pendingSessionId = null;
  onboardingEmail = "";
  onboardingSecret = "";
  personalVaultId = null;
  vaultKeyLoaded = false;
  vaultItems = [];
  lockedItemCount = 0;
  selectedItemId = null;
  editingItemId = null;
  showDetailPassword = false;
  clearSensitiveInputs();
  clearVaultDom();
  clearBanner($("workspace-banner"));
  clearBanner($("unlock-banner"));
}

async function handleSignOut() {
  await logoutServer();
  resetLocalState();
  setAuthMode("login");
  showAuthShell();
  clearBanner($("auth-banner"));
  $("kv-email")?.focus();
}

function lockVault() {
  if (wasm) wasm.lock();
  personalVaultId = null;
  vaultKeyLoaded = false;
  vaultItems = [];
  lockedItemCount = 0;
  selectedItemId = null;
  editingItemId = null;
  showDetailPassword = false;
  clearSensitiveInputs();
  clearVaultDom();
  showUnlockPanel();
}

async function handleUnlockSubmit(event) {
  event.preventDefault();
  const banner = $("unlock-banner");
  clearBanner(banner);
  if (!wasm) {
    showBanner(banner, "The vault runtime failed to load. Reload the page to try again.", "error");
    return;
  }
  const form = $("kv-unlock-form");
  clearFieldErrors(form);
  const password = $("kv-unlock-password").value;
  const secretKey = $("kv-unlock-secret-key").value.trim();
  let valid = true;
  if (!password) {
    setFieldError($("kv-unlock-password"), $("kv-unlock-password-error"), "Enter your master password.");
    valid = false;
  }
  if (!HEX64_RE.test(secretKey)) {
    setFieldError(
      $("kv-unlock-secret-key"),
      $("kv-unlock-secret-key-error"),
      "Enter your 64-character Secret Key."
    );
    valid = false;
  }
  if (!valid) {
    form.querySelector("[aria-invalid='true']")?.focus();
    return;
  }
  const button = $("kv-unlock-submit");
  setBusy(button, true, "Unlocking");
  try {
    const saltResp = await apiPost("/api/v1/auth/kdf-salt", { email: sessionEmail });
    const saltHex = b64ToHex(saltResp.accountSalt);
    wasm.unlock_account(password, saltHex, secretKey);
    const sync = await apiGet("/api/v1/sync");
    const vault = (sync.vaults || [])[0];
    if (!vault) {
      throw new Error("No personal vault exists yet. Sign out and sign in to initialize it.");
    }
    wasm.set_vault_key_from_wrapped(vault.wrappedVaultKey);
    personalVaultId = vault.vaultId;
    vaultKeyLoaded = true;
    currentSaltHex = saltHex;
    $("kv-unlock-password").value = "";
    $("kv-unlock-secret-key").value = "";
    await enterVault();
  } catch (err) {
    showBanner(banner, errorMessage(err, "Unlock failed. Check your password and Secret Key."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function enterVault() {
  setHidden($("auth-shell"), true);
  setHidden($("unlock-shell"), true);
  setHidden($("workspace-shell"), false);
  setHidden($("onboarding-panel"), true);
  setHidden($("twofactor-panel"), true);
  const handle = accountHandle(sessionEmail);
  if ($("session-email")) {
    $("session-email").textContent = handle;
    $("session-email").title = sessionEmail;
  }
  if ($("session-initial")) {
    $("session-initial").textContent = handle ? handle.slice(0, 1).toUpperCase() : "";
  }
  selectedItemId = null;
  editingItemId = null;
  showEmptyState();
  try {
    await refreshVault();
  } catch (err) {
    showBanner($("workspace-banner"), errorMessage(err, "Sync failed."), "error");
  }
}

function showEmptyState() {
  setHidden($("item-detail"), true);
  setHidden($("item-editor"), true);
  setHidden($("item-empty"), false);
}

function vaultPage({ q, sort, order, limit, cursor }) {
  const term = (q || "").toLowerCase();
  const keyOf =
    {
      title: (item) => item.data.title || "",
      username: (item) => item.data.username || "",
      website: (item) => item.data.url || "",
    }[sort] || ((item) => item.data.title || "");
  const filtered = vaultItems.filter((item) => {
    if (!term) return true;
    return [item.data.title, item.data.username, item.data.url].some((value) =>
      (value || "").toLowerCase().includes(term)
    );
  });
  const direction = order === "desc" ? -1 : 1;
  filtered.sort((a, b) => {
    const cmp = keyOf(a).localeCompare(keyOf(b), undefined, { sensitivity: "base" });
    return cmp !== 0 ? cmp * direction : a.itemId.localeCompare(b.itemId);
  });
  const offset = Number.parseInt(cursor || "0", 10) || 0;
  const items = filtered.slice(offset, offset + limit);
  const next = offset + items.length;
  return { items, nextCursor: next < filtered.length ? String(next) : null };
}

function vaultRow(item) {
  const li = document.createElement("li");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "kv-vault-row";
  button.dataset.vaultItem = item.itemId;
  button.setAttribute("aria-pressed", item.itemId === selectedItemId ? "true" : "false");
  const avatar = document.createElement("span");
  avatar.className = "kv-vault-avatar";
  avatar.textContent = (item.data.title || "?").slice(0, 1);
  const text = document.createElement("span");
  text.className = "flex min-w-0 flex-col";
  const title = document.createElement("div");
  title.className = "kv-vault-row-title";
  title.textContent = item.data.title || "(untitled)";
  const meta = document.createElement("div");
  meta.className = "kv-vault-row-meta";
  meta.textContent = item.data.username || item.data.url || "No username";
  text.append(title, meta);
  button.append(avatar, text);
  button.addEventListener("click", () => {
    selectedItemId = item.itemId;
    editingItemId = null;
    showDetailPassword = false;
    syncVaultSelection();
    renderSelectedItem();
  });
  li.appendChild(button);
  return li;
}

function syncVaultSelection() {
  document.querySelectorAll("[data-vault-item]").forEach((row) => {
    row.setAttribute("aria-pressed", row.dataset.vaultItem === selectedItemId ? "true" : "false");
  });
}

function ensureVaultPager() {
  if (vaultPager) return vaultPager;
  vaultPager = createPagedList({
    mount: "vault-list",
    label: "Vault items",
    searchPlaceholder: "Search your vault",
    sorts: [
      { value: "title", label: "Title" },
      { value: "username", label: "Username" },
      { value: "website", label: "Website" },
    ],
    defaultSort: "title",
    defaultOrder: "asc",
    pageSize: 25,
    listClass: "mt-3 divide-y divide-line",
    emptyText: "No items yet. Select New item to create one.",
    noResultsText: "No items match your search.",
    fetchPage: vaultPage,
    renderItem: vaultRow,
    onRender: () => {
      const note = $("vault-items-note");
      if (!note) return;
      if (lockedItemCount > 0) {
        note.textContent = `${lockedItemCount} organization item(s) require a collection key and are not shown here.`;
        note.classList.remove("hidden");
      } else {
        note.textContent = "";
        note.classList.add("hidden");
      }
    },
  });
  return vaultPager;
}

function renderItemList({ reset = false } = {}) {
  const pager = ensureVaultPager();
  if (!pager) return;
  return reset ? pager.reset() : pager.reload();
}

function renderSelectedItem() {
  const item = vaultItems.find((entry) => entry.itemId === selectedItemId);
  if (!item) {
    showEmptyState();
    return;
  }
  setHidden($("item-empty"), true);
  setHidden($("item-editor"), true);
  setHidden($("item-detail"), false);
  $("detail-title").textContent = item.data.title || "(untitled)";
  $("detail-username").textContent = item.data.username || "Not set";
  const password = item.data.password || "";
  $("detail-password").textContent = password
    ? showDetailPassword
      ? password
      : "•".repeat(Math.min(password.length, 24))
    : "Not set";
  $("detail-toggle-password").textContent = showDetailPassword ? "Hide" : "Show";
  $("detail-toggle-password").setAttribute("aria-pressed", showDetailPassword ? "true" : "false");
  $("detail-toggle-password").disabled = !password;
  const url = item.data.url || "";
  const link = $("detail-url");
  if (/^https?:\/\//i.test(url)) {
    link.href = url;
    link.textContent = url;
    link.removeAttribute("aria-disabled");
  } else {
    link.removeAttribute("href");
    link.textContent = url || "Not set";
  }
  if (window.__kvTotpTimer) {
    clearInterval(window.__kvTotpTimer);
    window.__kvTotpTimer = null;
  }
  const rawTotp = item.data.totp || "";
  $("detail-totp").textContent = rawTotp || "Not set";
  const codeEl = $("detail-totp-code");
  const ttlEl = $("detail-totp-ttl");
  if (codeEl && ttlEl) {
    codeEl.classList.add("hidden");
    ttlEl.classList.add("hidden");
    if (rawTotp) {
      const decodeBase32 = (input) => {
        const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
        if (!clean) return null;
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let bits = 0;
        let value = 0;
        const out = [];
        for (const ch of clean) {
          const idx = alphabet.indexOf(ch);
          if (idx === -1) return null;
          value = (value << 5) | idx;
          bits += 5;
          if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
          }
        }
        return new Uint8Array(out);
      };
      const updateTotp = async () => {
        const keyBytes = decodeBase32(rawTotp);
        if (!keyBytes || keyBytes.length === 0) return;
        const nowSec = Math.floor(Date.now() / 1000);
        const counter = Math.floor(nowSec / 30);
        const remaining = 30 - (nowSec % 30);
        const buf = new ArrayBuffer(8);
        new DataView(buf).setUint32(4, counter >>> 0, false);
        const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
        const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf));
        const offset = sig[sig.length - 1] & 0x0f;
        const codeInt =
          ((sig[offset] & 0x7f) << 24) |
          ((sig[offset + 1] & 0xff) << 16) |
          ((sig[offset + 2] & 0xff) << 8) |
          (sig[offset + 3] & 0xff);
        const code = String(codeInt % 1_000_000).padStart(6, "0");
        codeEl.textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
        ttlEl.textContent = `${remaining}s`;
        codeEl.classList.remove("hidden");
        ttlEl.classList.remove("hidden");
      };
      updateTotp().catch(() => {});
      window.__kvTotpTimer = setInterval(() => updateTotp().catch(() => {}), 1000);
    }
  }
  $("detail-notes").textContent = item.data.notes || "Not set";
}

function openNewItem() {
  editingItemId = null;
  selectedItemId = null;
  showDetailPassword = false;
  const form = $("kv-item-form");
  clearFieldErrors(form);
  form.reset();
  resetReveal("item-password", "item-toggle-password");
  $("item-editor-title").textContent = "New item";
  $("kv-save-item").textContent = "Save item";
  setHidden($("item-empty"), true);
  setHidden($("item-detail"), true);
  setHidden($("item-editor"), false);
  renderItemList();
  $("item-title").focus();
}

function openEditItem() {
  const item = vaultItems.find((entry) => entry.itemId === selectedItemId);
  if (!item) return;
  editingItemId = item.itemId;
  showDetailPassword = false;
  const form = $("kv-item-form");
  clearFieldErrors(form);
  $("item-title").value = item.data.title || "";
  $("item-username").value = item.data.username || "";
  $("item-password").value = item.data.password || "";
  $("item-url").value = item.data.url || "";
  $("item-totp").value = item.data.totp || "";
  $("item-notes").value = item.data.notes || "";
  resetReveal("item-password", "item-toggle-password");
  $("item-editor-title").textContent = "Edit item";
  $("kv-save-item").textContent = "Save changes";
  setHidden($("item-empty"), true);
  setHidden($("item-detail"), true);
  setHidden($("item-editor"), false);
  $("item-title").focus();
}

function cancelItemEditor() {
  if (selectedItemId) {
    renderSelectedItem();
  } else {
    showEmptyState();
  }
}

async function ensurePersonalVault() {
  if (personalVaultId) return personalVaultId;
  const sync = await apiGet("/api/v1/sync");
  const vault = (sync.vaults || [])[0];
  if (vault) {
    wasm.set_vault_key_from_wrapped(vault.wrappedVaultKey);
    personalVaultId = vault.vaultId;
    vaultKeyLoaded = true;
    return personalVaultId;
  }
  const wrapped = wasm.create_wrapped_vault_key();
  const id = await apiPost("/api/v1/vaults", {
    wrappedVaultKey: wrapped,
    keyVersion: 1,
    travelSafe: false,
  });
  personalVaultId = id;
  vaultKeyLoaded = true;
  return id;
}

async function refreshVault() {
  const sync = await apiGet("/api/v1/sync");
  const vault = (sync.vaults || [])[0] || null;
  if (!vault) {
    personalVaultId = null;
    vaultKeyLoaded = false;
    vaultItems = [];
    lockedItemCount = 0;
    selectedItemId = null;
    renderItemList({ reset: true });
    if ($("item-editor")?.classList.contains("hidden")) showEmptyState();
    return;
  }
  if (personalVaultId !== vault.vaultId || !vaultKeyLoaded) {
    wasm.set_vault_key_from_wrapped(vault.wrappedVaultKey);
    personalVaultId = vault.vaultId;
    vaultKeyLoaded = true;
  }
  const nextItems = [];
  let locked = 0;
  for (const record of sync.items || []) {
    try {
      const payload = JSON.parse(wasm.decrypt_vault_item(record.envelope, record.wrappedItemKey));
      nextItems.push({
        itemId: record.itemId,
        revision: record.revision,
        keyVersion: record.keyVersion,
        envelope: record.envelope,
        wrappedItemKey: record.wrappedItemKey,
        data: {
          title: payload.title || "",
          username: payload.username || "",
          password: payload.password || "",
          url: payload.url || "",
          totp: payload.totp || "",
          notes: payload.notes || "",
        },
      });
    } catch {
      locked += 1;
    }
  }
  vaultItems = nextItems;
  lockedItemCount = locked;
  if (selectedItemId && !vaultItems.some((item) => item.itemId === selectedItemId)) {
    selectedItemId = null;
  }
  renderItemList({ reset: true });
  if (!$("item-editor")?.classList.contains("hidden")) return;
  if (selectedItemId) renderSelectedItem();
  else showEmptyState();
}

async function handleItemSubmit(event) {
  event.preventDefault();
  const banner = $("workspace-banner");
  clearBanner(banner);
  if (!wasm || !wasm.is_unlocked()) {
    showBanner(banner, "Unlock the vault before saving items.", "error");
    return;
  }
  const form = $("kv-item-form");
  clearFieldErrors(form);
  const titleValue = $("item-title").value.trim();
  if (!titleValue) {
    setFieldError($("item-title"), $("item-title-error"), "Enter a title.");
    $("item-title").focus();
    return;
  }
  const urlValue = $("item-url").value.trim();
  if (urlValue && !/^https?:\/\//i.test(urlValue)) {
    showBanner(banner, "URL must start with http:// or https://.", "error");
    $("item-url").focus();
    return;
  }
  const button = $("kv-save-item");
  setBusy(button, true, "Saving");
  try {
    if (!editingItemId) await ensurePersonalVault();
    const encrypted = JSON.parse(
      wasm.encrypt_vault_item(
        titleValue,
        $("item-username").value.trim(),
        $("item-password").value,
        urlValue,
        $("item-totp").value.trim(),
        $("item-notes").value
      )
    );
    if (editingItemId) {
      const existing = vaultItems.find((item) => item.itemId === editingItemId);
      if (!existing) throw new Error("Item no longer exists.");
      await apiPost(`/api/v1/items/${existing.itemId}`, {
        expectedRevision: existing.revision,
        envelope: encrypted.envelopeB64,
        wrappedItemKey: encrypted.wrappedItemKeyB64,
        keyVersion: 1,
      });
      selectedItemId = existing.itemId;
    } else {
      const newId = await apiPost("/api/v1/items", {
        vaultId: personalVaultId,
        envelope: encrypted.envelopeB64,
        wrappedItemKey: encrypted.wrappedItemKeyB64,
        keyVersion: 1,
      });
      selectedItemId = newId;
      editingItemId = null;
    }
    showDetailPassword = false;
    await refreshVault();
    renderSelectedItem();
    showBanner(banner, "Item saved.", "ok");
  } catch (err) {
    showBanner(banner, errorMessage(err, "Failed to save the item."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function handleDeleteItem() {
  if (!selectedItemId) return;
  const item = vaultItems.find((entry) => entry.itemId === selectedItemId);
  const label = item?.data?.title || "this item";
  if (!window.confirm(`Delete "${label}"? This cannot be undone.`)) return;
  const banner = $("workspace-banner");
  clearBanner(banner);
  const button = $("detail-delete");
  setBusy(button, true, "Deleting");
  try {
    await apiDelete(`/api/v1/items/${selectedItemId}`);
    selectedItemId = null;
    editingItemId = null;
    await refreshVault();
    showEmptyState();
    showBanner(banner, "Item deleted.", "ok");
  } catch (err) {
    showBanner(banner, errorMessage(err, "Failed to delete the item."), "error");
  } finally {
    setBusy(button, false);
  }
}

function currentSelectedItem() {
  return vaultItems.find((entry) => entry.itemId === selectedItemId) || null;
}

function bindAuthEvents() {
  $("tab-login").addEventListener("click", () => setAuthMode("login"));
  $("tab-register").addEventListener("click", () => setAuthMode("register"));
  $("auth-tabs").addEventListener("keydown", (event) => {
    const modes = ["login", "register"];
    const current = modes.indexOf(activeMode === "register" ? "register" : "login");
    let next = null;
    switch (event.key) {
      case "ArrowRight":
        next = (current + 1) % modes.length;
        break;
      case "ArrowLeft":
        next = (current - 1 + modes.length) % modes.length;
        break;
      case "Home":
        next = 0;
        break;
      case "End":
        next = modes.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    const mode = modes[next];
    setAuthMode(mode);
    $(mode === "register" ? "tab-register" : "tab-login").focus();
  });
  $("kv-auth-form").addEventListener("submit", handleAuthSubmit);
  $("kv-resend-verification").addEventListener("click", handleResendVerification);
  $("kv-reveal-password").addEventListener("click", () => {
    const input = $("kv-password");
    setPasswordReveal(input, $("kv-reveal-password"), input.type === "password");
  });
  $("kv-reveal-secret").addEventListener("click", () => {
    const input = $("kv-secret-key");
    setPasswordReveal(input, $("kv-reveal-secret"), input.type === "password");
  });
  $("kv-gen-key").addEventListener("click", () => {
    if (activeMode !== "register") return;
    $("kv-secret-key").value = WasmClient.generate_secret_key();
    $("kv-secret-saved").checked = false;
  });
  $("kv-copy-secret").addEventListener("click", () => {
    const secret = $("kv-secret-key").value.trim();
    if (secret) copyWithFeedback($("kv-copy-secret"), secret, $("auth-banner"));
  });
  $("kv-download-secret").addEventListener("click", () => {
    const email = $("kv-email").value.trim();
    const secret = $("kv-secret-key").value.trim();
    if (!secret) return;
    downloadText("kagivault-emergency-kit.txt", emergencyKitText(email, secret));
  });
  $("kv-secret-saved").addEventListener("change", () => {
    if ($("kv-secret-saved").checked) {
      $("kv-secret-saved-error").textContent = "";
      $("kv-secret-saved-error").classList.add("hidden");
    }
  });
  $("onboarding-copy").addEventListener("click", () => {
    copyWithFeedback($("onboarding-copy"), onboardingSecret, $("auth-banner"));
  });
  $("onboarding-download").addEventListener("click", () => {
    downloadText("kagivault-emergency-kit.txt", emergencyKitText(onboardingEmail, onboardingSecret));
  });
  $("onboarding-confirm").addEventListener("change", () => {
    $("onboarding-continue").disabled = !$("onboarding-confirm").checked;
  });
  $("onboarding-continue").addEventListener("click", () => {
    if (!$("onboarding-confirm").checked) return;
    const email = onboardingEmail;
    onboardingSecret = "";
    $("onboarding-secret").textContent = "";
    $("onboarding-email").textContent = "";
    setHidden($("onboarding-panel"), true);
    setHidden($("auth-view"), false);
    needsFreshRegistration = true;
    registrationCompleted = true;
    setAuthMode("login");
    $("kv-email").value = email;
    $("kv-secret-key").value = "";
    $("kv-secret-key").focus();
    showBanner(
      $("auth-banner"),
      "Account created. Check your email to verify your address, then sign in with your saved Secret Key.",
      "ok"
    );
  });
  $("kv-2fa-form").addEventListener("submit", handleTwoFactorSubmit);
  $("kv-2fa-cancel").addEventListener("click", handleSignOut);
  $("kv-2fa-method")?.addEventListener("change", () => {
    setHidden($("kv-2fa-send-email"), $("kv-2fa-method").value !== "email");
  });
  $("kv-2fa-send-email")?.addEventListener("click", async () => {
    clearBanner($("auth-banner"));
    try {
      await apiPost("/api/v1/auth/2fa/email/send", { sessionId: pendingSessionId });
      showBanner($("auth-banner"), "If email two-step login is enrolled, a code has been sent.", "ok");
    } catch (err) {
      showBanner($("auth-banner"), errorMessage(err, "Could not send the email code."), "error");
    }
  });
  $("kv-unlock-form").addEventListener("submit", handleUnlockSubmit);
  $("kv-unlock-signout").addEventListener("click", handleSignOut);
  $("kv-unlock-reveal-password").addEventListener("click", () => {
    const input = $("kv-unlock-password");
    setPasswordReveal(input, $("kv-unlock-reveal-password"), input.type === "password");
  });
  $("kv-unlock-reveal-secret").addEventListener("click", () => {
    const input = $("kv-unlock-secret-key");
    setPasswordReveal(input, $("kv-unlock-reveal-secret"), input.type === "password");
  });
}

function bindWorkspaceEvents() {
  $("kv-refresh-sync").addEventListener("click", async () => {
    const button = $("kv-refresh-sync");
    clearBanner($("workspace-banner"));
    setBusy(button, true, "Syncing");
    try {
      await refreshVault();
      showBanner($("workspace-banner"), "Vault synced.", "ok");
    } catch (err) {
      showBanner($("workspace-banner"), errorMessage(err, "Sync failed."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("kv-lock").addEventListener("click", lockVault);
  $("kv-sign-out").addEventListener("click", handleSignOut);
  $("item-new").addEventListener("click", openNewItem);
  $("kv-item-form").addEventListener("submit", handleItemSubmit);
  $("item-cancel").addEventListener("click", cancelItemEditor);
  $("item-toggle-password").addEventListener("click", () => {
    const input = $("item-password");
    setPasswordReveal(input, $("item-toggle-password"), input.type === "password");
  });
  $("item-gen-password").addEventListener("click", () => {
    if (!wasm) return;
    $("item-password").value = wasm.generate_password(24, true);
    setPasswordReveal($("item-password"), $("item-toggle-password"), true);
  });
  $("detail-toggle-password").addEventListener("click", () => {
    showDetailPassword = !showDetailPassword;
    renderSelectedItem();
  });
  $("detail-edit").addEventListener("click", openEditItem);
  $("detail-delete").addEventListener("click", handleDeleteItem);
  $("copy-username").addEventListener("click", () => {
    copyWithFeedback($("copy-username"), currentSelectedItem()?.data.username || "", $("workspace-banner"));
  });
  $("copy-password").addEventListener("click", () => {
    copyWithFeedback($("copy-password"), currentSelectedItem()?.data.password || "", $("workspace-banner"));
  });
  $("copy-url").addEventListener("click", () => {
    copyWithFeedback($("copy-url"), currentSelectedItem()?.data.url || "", $("workspace-banner"));
  });
  $("copy-totp").addEventListener("click", () => {
    copyWithFeedback($("copy-totp"), currentSelectedItem()?.data.totp || "", $("workspace-banner"));
  });
}

async function initVaultPage() {
  const pageEl = qs("[data-page]");
  inviteOnly = pageEl?.dataset.inviteOnly === "true";
  publicOrigin = pageEl?.dataset.publicOrigin || window.location.origin;
  setAuthMode("login");
  bindAuthEvents();
  bindWorkspaceEvents();
  await handleEmailVerification();
  try {
    await initWasm();
  } catch {
    showBanner($("auth-banner"), "The vault runtime failed to load. Reload the page to try again.", "error");
  }
  let session = null;
  try {
    session = await getSessionInfo();
  } catch (err) {
    showBanner($("auth-banner"), errorMessage(err, "Could not check your session."), "error");
  }
  if (session) {
    csrfToken = session.csrfToken || "";
    sessionEmail = session.email;
    showUnlockPanel();
  } else {
    showAuthShell();
  }
}

function formatTimestamp(seconds) {
  try {
    return new Date(seconds * 1000).toLocaleString();
  } catch {
    return String(seconds);
  }
}

function redirectUnauthorized(err) {
  if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
    window.location.href = "/app/vault";
    return true;
  }
  return false;
}

function appendCopyAction(container, text, label) {
  const actions = document.createElement("div");
  actions.className = "mt-3 flex flex-wrap gap-2";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "kv-btn kv-btn-secondary kv-btn-sm";
  button.textContent = label;
  button.addEventListener("click", () => copyWithFeedback(button, text, $("acct-banner")));
  actions.appendChild(button);
  container.appendChild(actions);
}

let sessionsPager = null;

function renderSessionRow(session) {
  const banner = $("acct-banner");
  const title = session.current ? "Current session" : `Session ${session.sessionId.slice(0, 8)}`;
  const state = badge(session.state, session.state === "active" ? "kv-badge-success" : "kv-badge-neutral");
  const revoke = rowButton(session.state === "active" ? "Revoke" : "Revoked", "kv-btn-secondary", async () => {
    clearBanner(banner);
    setBusy(revoke, true, "Revoking");
    try {
      await apiPost("/api/v1/auth/session/revoke", { sessionId: session.sessionId });
      showBanner(banner, "Session revoked.", "ok");
      if (session.current) {
        window.location.href = "/app/vault";
        return;
      }
      await loadAccountSessions();
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Failed to revoke the session."), "error");
    } finally {
      setBusy(revoke, false);
    }
  });
  revoke.disabled = session.state !== "active";
  return buildRow({
    title: [el("span", "break-words", title), state, session.current ? badge("This device", "kv-badge-accent") : null].filter(
      Boolean
    ),
    meta: `Issued ${formatTimestamp(session.createdAt)}, last seen ${formatTimestamp(session.lastSeenAt)}`,
    metaClass: "mt-1 text-xs text-ink-muted",
    actions: [revoke],
  });
}

async function loadAccountSessions() {
  if (!sessionsPager) {
    sessionsPager = createPagedList({
      mount: "acct-sessions",
      label: "Sessions",
      searchPlaceholder: "Search sessions",
      sorts: [
        { value: "issued_at", label: "Date issued" },
        { value: "last_seen_at", label: "Last seen" },
        { value: "state", label: "State" },
      ],
      defaultSort: "issued_at",
      defaultOrder: "desc",
      pageSize: 10,
      emptyText: "No sessions yet.",
      noResultsText: "No sessions match this search.",
      fetchPage: pageFetcher("/api/v1/auth/sessions", "sessions"),
      renderItem: renderSessionRow,
    });
  }
  return sessionsPager.reload();
}

async function loadTwoFactorStatus() {
  const status = await apiGet("/api/v1/auth/2fa/status");
  const methods = (status.activeMethods || []).map((entry) =>
    typeof entry === "string" ? entry : entry.method
  );
  $("acct-2fa-status").textContent = methods.length > 0 ? methods.join(", ") : "None";
  const list = $("acct-2fa-list");
  if (!list) return;
  list.replaceChildren();
  if (methods.length === 0) {
    const li = document.createElement("li");
    li.className = "text-xs text-ink-muted";
    li.textContent = "No two-step login methods enrolled yet.";
    list.appendChild(li);
    return;
  }
  for (const method of methods) {
    const li = document.createElement("li");
    li.className = "flex items-center gap-2 rounded-lg border border-line bg-sunken/50 px-2.5 py-1.5";
    const name = document.createElement("span");
    name.className = "text-xs font-semibold text-ink";
    name.textContent = method;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "kv-link-button";
    remove.textContent = "Remove";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`Remove ${method} from your account? Existing sessions will be signed out.`)) return;
      clearBanner($("acct-banner"));
      try {
        await apiPost("/api/v1/auth/2fa/remove", { method });
        showBanner($("acct-banner"), "Second factor removed. Please sign in again.", "ok");
        setTimeout(() => { window.location.href = "/app/vault"; }, 900);
      } catch (err) {
        if (redirectUnauthorized(err)) return;
        showBanner($("acct-banner"), errorMessage(err, "Could not remove the factor."), "error");
      }
    });
    li.append(name, remove);
    list.appendChild(li);
  }
}

function clearEnrollmentResults() {
  const result = $("acct-enroll-result");
  if (result) {
    result.replaceChildren();
    result.classList.add("hidden");
  }
  const recovery = $("acct-recovery-codes");
  if (recovery) {
    recovery.replaceChildren();
    recovery.classList.add("hidden");
  }
  setHidden($("acct-enroll-verify-form"), true);
  $("acct-enroll-code").value = "";
}

let pendingEnrollMethod = "totp";

async function handleEnrollStart() {
  const banner = $("acct-banner");
  clearBanner(banner);
  clearEnrollmentResults();
  const method = $("acct-enroll-method").value;
  pendingEnrollMethod = method;
  const button = $("acct-enroll-start");
  setBusy(button, true, "Starting");
  try {
    const data = await apiPost("/api/v1/auth/2fa/enroll", { method });
    if (method === "email") {
      const result = $("acct-enroll-result");
      const pre = document.createElement("pre");
      pre.textContent = "A six-digit code was sent to your email. Enter it below to confirm enrollment.";
      result.appendChild(pre);
      result.classList.remove("hidden");
      setHidden($("acct-enroll-verify-form"), false);
      $("acct-enroll-code").focus();
    } else if (method === "totp") {
      const result = $("acct-enroll-result");
      const pre = document.createElement("pre");
      pre.textContent = `Secret: ${data.secret}\n\nProvisioning URI:\n${data.otpauthUri}`;
      result.appendChild(pre);
      appendCopyAction(result, data.secret, "Copy secret");
      appendCopyAction(result, data.otpauthUri, "Copy URI");
      result.classList.remove("hidden");
      setHidden($("acct-enroll-verify-form"), false);
      $("acct-enroll-code").focus();
    } else if (method === "recovery_code") {
      const codes = data.recoveryCodes || [];
      const container = $("acct-recovery-codes");
      const pre = document.createElement("pre");
      pre.textContent = codes.join("\n");
      container.appendChild(pre);
      appendCopyAction(container, codes.join("\n"), "Copy codes");
      container.classList.remove("hidden");
      showBanner(banner, "Recovery codes generated. Store them somewhere safe.", "ok");
      await loadTwoFactorStatus();
    }
  } catch (err) {
    if (redirectUnauthorized(err)) return;
    showBanner(banner, errorMessage(err, "Could not start enrollment."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function handleEnrollVerify(event) {
  event.preventDefault();
  const banner = $("acct-banner");
  clearBanner(banner);
  const proof = $("acct-enroll-code").value.trim();
  if (!proof) {
    showBanner(banner, "Enter the authenticator code.", "error");
    $("acct-enroll-code").focus();
    return;
  }
  const button = $("acct-enroll-verify");
  setBusy(button, true, "Confirming");
  try {
    const session = await apiGet("/api/v1/auth/session");
    csrfToken = session.csrfToken || csrfToken;
    await apiPost("/api/v1/auth/2fa/enroll/verify", {
      sessionId: session.sessionId,
      method: pendingEnrollMethod,
      proof,
    });
    showBanner(banner, "Two-factor enrollment confirmed.", "ok");
    setHidden($("acct-enroll-verify-form"), true);
    $("acct-enroll-code").value = "";
    await loadTwoFactorStatus();
  } catch (err) {
    if (redirectUnauthorized(err)) return;
    showBanner(banner, errorMessage(err, "Verification failed."), "error");
  } finally {
    setBusy(button, false);
  }
}

async function initAccountPage() {
  const banner = $("acct-banner");
  try {
    const session = await apiGet("/api/v1/auth/session");
    csrfToken = session.csrfToken || "";
    sessionEmail = session.email;
    await Promise.all([loadAccountSessions(), loadTwoFactorStatus(), loadTravelMode()]);
  } catch (err) {
    if (redirectUnauthorized(err)) return;
    showBanner(banner, errorMessage(err, "Could not load the account."), "error");
  }
  $("acct-travel-enable")?.addEventListener("click", async () => {
    clearBanner(banner);
    // Purge decrypted data in this browser before acknowledging activation.
    clearVaultDom();
    clearSensitiveInputs();
    if (wasm) wasm.lock();
    try {
      localStorage.removeItem("kv-collection-key");
    } catch {
      // Storage may be unavailable.
    }
    try {
      await apiPost("/api/v1/travel-mode", { enabled: true, clientPurgeAcknowledged: true });
      await loadTravelMode();
      showBanner(banner, "Travel Mode enabled. Local decrypted data cleared.", "ok");
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not enable Travel Mode."), "error");
    }
  });
  $("acct-travel-disable")?.addEventListener("click", async () => {
    clearBanner(banner);
    try {
      await apiPost("/api/v1/travel-mode", { enabled: false, clientPurgeAcknowledged: false });
      await loadTravelMode();
      showBanner(banner, "Travel Mode disabled.", "ok");
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not disable Travel Mode."), "error");
    }
  });
  $("acct-enroll-start").addEventListener("click", handleEnrollStart);
  $("acct-enroll-verify-form").addEventListener("submit", handleEnrollVerify);
  const signOut = async () => {
    if (!csrfToken) {
      try {
        const session = await apiGet("/api/v1/auth/session");
        csrfToken = session.csrfToken || "";
      } catch {
        // Continue local logout.
      }
    }
    await logoutServer();
    resetLocalState();
    window.location.href = "/app/vault";
  };
  $("acct-sign-out")?.addEventListener("click", signOut);
  $("kv-sign-out")?.addEventListener("click", signOut);
  $("kv-lock")?.addEventListener("click", () => {
    window.location.href = "/app/vault";
  });
}

async function loadTravelMode() {
  const status = await apiGet("/api/v1/travel-mode");
  const badge = $("acct-travel-badge");
  if (badge) {
    badge.textContent = status.enabled ? "Enabled" : "Off";
    badge.className = "kv-badge " + (status.enabled ? "kv-badge-accent" : "kv-badge-neutral");
  }
  if ($("acct-travel-enable")) $("acct-travel-enable").disabled = Boolean(status.enabled);
  if ($("acct-travel-disable")) $("acct-travel-disable").disabled = !status.enabled;
}

let orgPagers = {};
let environmentPager = null;

function orgPager(key, config) {
  if (!orgPagers[key]) orgPagers[key] = createPagedList(config);
  return orgPagers[key];
}

async function loadOrgAudit(orgId, reset = false) {
  const pager = orgPager("audit", {
    mount: "org-audit",
    label: "Audit events",
    searchPlaceholder: "Search audit events",
    sorts: [
      { value: "occurred_at", label: "Date" },
      { value: "action", label: "Action" },
      { value: "outcome", label: "Outcome" },
    ],
    defaultSort: "occurred_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No audit events yet.",
    noResultsText: "No audit events match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/audit`, "events"),
    renderItem: (event) =>
      buildRow({
        title: `${event.action}, ${event.outcome}`,
        meta: `${formatTimestamp(event.occurredAt)}, actor: ${event.actorAccountId || "system"}${
          event.subjectId ? `, subject: ${event.subjectId}` : ""
        }`,
        metaClass: "mt-1 break-all text-xs text-ink-muted",
      }),
  });
  return reset ? pager.reset() : pager.reload();
}

async function collectionMetadataKey() {
  let raw = null;
  try {
    raw = localStorage.getItem("kv-collection-key");
  } catch {
    raw = null;
  }
  if (raw) {
    return crypto.subtle.importKey("raw", b64ToBytes(raw), "AES-GCM", false, ["encrypt"]);
  }
  const keyBytes = crypto.getRandomValues(new Uint8Array(32));
  try {
    localStorage.setItem("kv-collection-key", bytesToB64(keyBytes));
  } catch {
    // Storage unavailable; metadata stays in memory only for this action.
  }
  return crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
}

async function encryptCollectionMetadata(name) {
  const key = await collectionMetadataKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(JSON.stringify({ name }))
  );
  const out = new Uint8Array(iv.length + cipher.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(cipher), iv.length);
  return bytesToB64(out);
}

function showToast(message, kind = "ok") {
  const stack = $("kv-toast-stack");
  if (!stack) return;
  const toast = document.createElement("div");
  toast.className = "kv-toast";
  const badge = document.createElement("span");
  badge.className = kind === "error" ? "kv-badge kv-badge-danger" : "kv-badge kv-badge-success";
  badge.textContent = kind === "error" ? "Error" : "Saved";
  const text = document.createElement("span");
  text.className = "min-w-0 flex-1";
  text.textContent = message;
  toast.append(badge, text);
  stack.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

function populateSelect(selectEl, items, emptyLabel, getValue, getLabel) {
  if (!selectEl) return;
  const prev = selectEl.value;
  selectEl.replaceChildren();
  if (!items || items.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = emptyLabel;
    selectEl.appendChild(opt);
    selectEl.disabled = true;
    return;
  }
  selectEl.disabled = false;
  for (const item of items) {
    const opt = document.createElement("option");
    opt.value = getValue(item);
    opt.textContent = getLabel(item);
    selectEl.appendChild(opt);
  }
  if (prev && Array.from(selectEl.options).some((o) => o.value === prev)) {
    selectEl.value = prev;
  }
}

function initOrgMembers(orgId) {
  return orgPager("members", {
    mount: "org-members",
    label: "Members",
    searchPlaceholder: "Search members",
    sorts: [
      { value: "created_at", label: "Date joined" },
      { value: "role", label: "Role" },
      { value: "status", label: "Status" },
    ],
    defaultSort: "created_at",
    defaultOrder: "asc",
    pageSize: 25,
    emptyText: "No members yet.",
    noResultsText: "No members match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/members`, "members"),
    renderItem: (member) => {
      const actions = [];
      if (member.status === "active") {
        actions.push(
          rowButton("Offboard", null, () => {
            activateOrgTab("policies");
            if ($("org-offboard-account")) $("org-offboard-account").value = member.accountId;
            $("org-offboard-email")?.focus();
          })
        );
      }
      return buildRow({
        title: [
          el("span", "capitalize", member.role),
          badge(member.status, member.status === "active" ? "kv-badge-success" : "kv-badge-neutral"),
        ],
        meta: member.accountId,
        metaClass: "mt-1 break-all font-mono text-xs text-ink-muted",
        actions,
      });
    },
  });
}

async function refreshMemberPickers(orgId) {
  const members = await fetchAllPages(`/api/v1/orgs/${orgId}/members`, { sort: "created_at", order: "asc" });
  const active = members.filter((member) => member.status === "active");
  const label = (member) => `${member.role} (${member.accountId.slice(0, 8)})`;
  populateSelect($("org-group-member-account"), active, "No active members", (m) => m.accountId, label);
  populateSelect($("org-access-account"), active, "No active members", (m) => m.accountId, label);
  populateSelect($("org-offboard-account"), active, "No active members", (m) => m.accountId, label);
}

async function loadOrgMembers(orgId, reset = false) {
  const pager = initOrgMembers(orgId);
  await Promise.all([
    reset ? pager.reset() : pager.reload(),
    refreshMemberPickers(orgId).catch(() => {}),
  ]);
}

function initOrgInvitations(orgId) {
  return orgPager("invitations", {
    mount: "org-invitations",
    label: "Invitations",
    searchPlaceholder: "Search invitations",
    sorts: [
      { value: "created_at", label: "Date created" },
      { value: "email", label: "Email" },
      { value: "role", label: "Role" },
      { value: "expires_at", label: "Expires" },
    ],
    defaultSort: "created_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No invitations yet.",
    noResultsText: "No invitations match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/invitations`, "invitations"),
    renderItem: (invitation) => {
      const state = invitation.acceptedAt ? "Accepted" : invitation.revokedAt ? "Revoked" : "Pending";
      const tone = invitation.acceptedAt
        ? "kv-badge-success"
        : invitation.revokedAt
          ? "kv-badge-neutral"
          : "kv-badge-warning";
      return buildRow({
        title: [
          el("span", "break-words", invitation.email),
          badge(invitation.role, "kv-badge-neutral"),
          badge(state, tone),
        ],
        meta: `Expires ${formatTimestamp(invitation.expiresAt)}`,
        metaClass: "mt-1 text-xs text-ink-muted",
      });
    },
  });
}

async function loadOrgInvitations(orgId, reset = false) {
  const pager = initOrgInvitations(orgId);
  return reset ? pager.reset() : pager.reload();
}

function initOrgGroups(orgId) {
  return orgPager("groups", {
    mount: "org-groups",
    label: "Groups",
    searchPlaceholder: "Search groups",
    sorts: [
      { value: "name", label: "Name" },
      { value: "created_at", label: "Date created" },
    ],
    defaultSort: "name",
    defaultOrder: "asc",
    pageSize: 25,
    emptyText: "No groups yet.",
    noResultsText: "No groups match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/groups`, "groups"),
    renderItem: (group) => buildRow({ title: group.name, meta: group.id }),
  });
}

async function refreshGroupPicker(orgId) {
  const groups = await fetchAllPages(`/api/v1/orgs/${orgId}/groups`, { sort: "name", order: "asc" });
  populateSelect($("org-group-member-group"), groups, "Create a group first", (group) => group.id, (group) => group.name);
}

async function loadOrgGroups(orgId, reset = false) {
  const pager = initOrgGroups(orgId);
  await Promise.all([reset ? pager.reset() : pager.reload(), refreshGroupPicker(orgId).catch(() => {})]);
}

function initOrgCollections(orgId) {
  return orgPager("collections", {
    mount: "org-collections",
    label: "Collections",
    searchPlaceholder: "Search collections",
    sorts: [
      { value: "created_at", label: "Date created" },
      { value: "current_key_version", label: "Key version" },
    ],
    defaultSort: "created_at",
    defaultOrder: "desc",
    pageSize: 25,
    emptyText: "No collections yet.",
    noResultsText: "No collections match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/collections`, "collections"),
    renderItem: (collection) =>
      buildRow({
        title: [
          collection.travelSafe ? "Travel-safe collection" : "Collection",
          badge(`Key v${collection.currentKeyVersion}`, "kv-badge-neutral"),
        ],
        meta: collection.id,
      }),
  });
}

async function refreshCollectionPickers(orgId) {
  const collections = await fetchAllPages(`/api/v1/orgs/${orgId}/collections`, {
    sort: "created_at",
    order: "desc",
  });
  const label = (collection) =>
    `${collection.travelSafe ? "Travel-safe" : "Collection"} (${collection.id.slice(0, 8)})`;
  populateSelect($("org-access-collection"), collections, "Create a collection first", (c) => c.id, label);
  populateSelect($("org-collection-view"), collections, "Create a collection first", (c) => c.id, label);
  loadCollectionAccessPanels($("org-collection-view")?.value || "");
}

async function loadOrgCollections(orgId, reset = false) {
  const pager = initOrgCollections(orgId);
  await Promise.all([
    reset ? pager.reset() : pager.reload(),
    refreshCollectionPickers(orgId).catch(() => {}),
  ]);
}

function loadCollectionAccessPanels(collectionId) {
  const accessMount = $("org-collection-access");
  const grantsMount = $("org-collection-grants");
  if (!collectionId) {
    accessMount?.replaceChildren();
    grantsMount?.replaceChildren();
    return;
  }
  const accessPager = createPagedList({
    mount: accessMount,
    label: "Collection access",
    searchPlaceholder: "Search access by account",
    sorts: [
      { value: "granted_at", label: "Date granted" },
      { value: "account_id", label: "Account" },
    ],
    defaultSort: "granted_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No member has access to this collection.",
    noResultsText: "No access grants match this search.",
    fetchPage: pageFetcher(`/api/v1/collections/${collectionId}/access`, "grants"),
    renderItem: (grant) =>
      buildRow({
        title: el("span", "break-all font-mono text-xs", grant.accountId),
        meta: `Granted ${formatTimestamp(grant.grantedAt)}${grant.revokedAt ? ", revoked" : ""}`,
        metaClass: "mt-1 text-xs text-ink-muted",
        actions: [
          badge(grant.canWrite ? "Write" : "Read", grant.canWrite ? "kv-badge-accent" : "kv-badge-neutral"),
        ],
      }),
  });
  const grantsPager = createPagedList({
    mount: grantsMount,
    label: "Collection key grants",
    searchPlaceholder: "Search key grants",
    sorts: [
      { value: "created_at", label: "Date created" },
      { value: "key_version", label: "Key version" },
    ],
    defaultSort: "created_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No key grants for this collection.",
    noResultsText: "No key grants match this search.",
    fetchPage: pageFetcher(`/api/v1/collections/${collectionId}/grants`, "grants"),
    renderItem: (grant) =>
      buildRow({
        title: el("span", "break-all font-mono text-xs", grant.recipientAccountId),
        meta: `Key v${grant.keyVersion}, created ${formatTimestamp(grant.createdAt)}${
          grant.revokedAt ? ", revoked" : ""
        }`,
        metaClass: "mt-1 text-xs text-ink-muted",
      }),
  });
  accessPager?.reload();
  grantsPager?.reload();
}

function initOrgCertificates(orgId) {
  return orgPager("certificates", {
    mount: "org-certificates",
    label: "Certificates",
    searchPlaceholder: "Search certificates",
    sorts: [
      { value: "not_after", label: "Expiry date" },
      { value: "name", label: "Name" },
      { value: "created_at", label: "Date created" },
    ],
    defaultSort: "not_after",
    defaultOrder: "asc",
    pageSize: 25,
    emptyText: "No certificates stored.",
    noResultsText: "No certificates match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/certificates`, "certificates"),
    renderItem: (cert) =>
      buildRow({
        title: [el("span", "break-words", cert.name), badge(cert.source, "kv-badge-neutral")],
        meta: `${(cert.domains || []).join(", ") || "No domains"}, expires ${formatTimestamp(
          cert.notAfter
        )}, serial ${cert.serial}`,
        metaClass: "mt-1 break-all text-xs text-ink-muted",
        actions: [
          rowButton("Remove", null, async () => {
            try {
              await apiRequest("DELETE", `/api/v1/orgs/${orgId}/certificates/${cert.id}`);
              await loadOrgCertificates(orgId, true);
              await loadOrgAudit(orgId, true);
            } catch (err) {
              showBanner($("org-banner"), errorMessage(err, "Could not remove certificate."), "error");
            }
          }),
        ],
      }),
  });
}

function initOrgAlerts(orgId) {
  return orgPager("certAlerts", {
    mount: "org-cert-alerts",
    label: "Certificate alerts",
    searchPlaceholder: "Search alerts",
    sorts: [
      { value: "not_after", label: "Expiry date" },
      { value: "name", label: "Name" },
    ],
    defaultSort: "not_after",
    defaultOrder: "asc",
    pageSize: 10,
    emptyText: "No expiry alerts.",
    noResultsText: "No alerts match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/certificates/alerts`, "alerts"),
    renderItem: (alert) =>
      buildRow({
        title: [
          el("span", "break-words", alert.certificate ? alert.certificate.name : "Certificate"),
          badge(alert.status, "kv-badge-danger"),
        ],
        meta:
          alert.secondsUntilExpiry <= 0
            ? "Certificate has expired."
            : `Expires in ${Math.ceil(alert.secondsUntilExpiry / 86400)} day(s).`,
        metaClass: "mt-1 text-xs text-ink-muted",
      }),
  });
}

async function loadOrgCertificates(orgId, reset = false) {
  const certificates = initOrgCertificates(orgId);
  const alerts = initOrgAlerts(orgId);
  await Promise.all([
    reset ? certificates.reset() : certificates.reload(),
    reset ? alerts.reset() : alerts.reload(),
  ]);
}

function initOrgMachines(orgId) {
  return orgPager("machines", {
    mount: "org-machines",
    label: "Machine identities",
    searchPlaceholder: "Search machine identities",
    sorts: [
      { value: "name", label: "Name" },
      { value: "id", label: "Identifier" },
    ],
    defaultSort: "name",
    defaultOrder: "asc",
    pageSize: 25,
    emptyText: "No machine identities yet.",
    noResultsText: "No machine identities match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/machines`, "machines"),
    renderItem: (machine) =>
      buildRow({
        title: [
          el("span", "break-words", machine.name),
          badge((machine.scopes || []).join(", ") || "No scopes", "kv-badge-neutral"),
        ],
        meta: machine.id,
        actions: [
          rowButton("Delete", null, async () => {
            try {
              await apiRequest("DELETE", `/api/v1/machines/${machine.id}`);
              showToast("Machine identity deleted.");
              await loadOrgMachines(orgId, true);
              await loadOrgAudit(orgId, true);
            } catch (err) {
              showBanner($("org-banner"), errorMessage(err, "Could not delete machine identity."), "error");
            }
          }),
        ],
      }),
  });
}

async function refreshMachinePicker(orgId) {
  const machines = await fetchAllPages(`/api/v1/orgs/${orgId}/machines`, { sort: "name", order: "asc" });
  populateSelect(
    $("org-token-machine-id"),
    machines,
    "Create a machine identity first",
    (machine) => machine.id,
    (machine) => machine.name
  );
}

async function loadOrgMachines(orgId, reset = false) {
  const pager = initOrgMachines(orgId);
  await Promise.all([reset ? pager.reset() : pager.reload(), refreshMachinePicker(orgId).catch(() => {})]);
}

function initOrgPolicies(orgId) {
  return orgPager("policies", {
    mount: "org-policies",
    label: "Policies",
    searchPlaceholder: "Search policies",
    sorts: [
      { value: "kind", label: "Policy type" },
      { value: "updated_at", label: "Last updated" },
    ],
    defaultSort: "kind",
    defaultOrder: "asc",
    pageSize: 10,
    emptyText: "No policies configured.",
    noResultsText: "No policies match this search.",
    fetchPage: pageFetcher(`/api/v1/orgs/${orgId}/policies`, "policies"),
    renderItem: (policy) =>
      buildRow({
        title: [
          el("span", "break-words capitalize", String(policy.kind || "").replace(/_/g, " ")),
          badge(policy.enabled ? "Enforced" : "Off", policy.enabled ? "kv-badge-success" : "kv-badge-neutral"),
        ],
        meta: policy.configJson,
        metaClass: "mt-1 break-all font-mono text-xs text-ink-muted",
      }),
  });
}

async function loadOrgPolicies(orgId, reset = false) {
  const pager = initOrgPolicies(orgId);
  return reset ? pager.reset() : pager.reload();
}

function initOrgProjects(orgId) {
  return orgPager("projects", {
    mount: "org-projects",
    label: "Secrets projects",
    searchPlaceholder: "Search projects",
    sorts: [
      { value: "name", label: "Name" },
      { value: "created_at", label: "Date created" },
    ],
    defaultSort: "name",
    defaultOrder: "asc",
    pageSize: 10,
    emptyText: "No secrets projects yet.",
    noResultsText: "No projects match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/projects?organizationId=${encodeURIComponent(orgId)}`, "projects"),
    renderItem: (project) =>
      buildRow({
        title: project.name,
        meta: project.id,
        actions: [
          rowButton("Open environments", null, () => {
            if ($("org-env-project-id")) $("org-env-project-id").value = project.id;
            loadProjectEnvironments(project.id);
          }),
        ],
      }),
  });
}

async function refreshProjectPicker(orgId) {
  const projects = await fetchAllPages(`/api/v1/secrets/projects?organizationId=${encodeURIComponent(orgId)}`, {
    sort: "name",
    order: "asc",
  });
  populateSelect($("org-env-project-id"), projects, "Create a project first", (project) => project.id, (project) => project.name);
  const projectId = $("org-env-project-id")?.value || "";
  if (projectId) {
    await loadProjectEnvironments(projectId);
  } else {
    clearEnvironmentPanels();
  }
}

function clearSecretPanels() {
  $("org-secrets-list")?.replaceChildren();
  $("org-env-access")?.replaceChildren();
  $("org-env-grants")?.replaceChildren();
  $("org-secret-versions")?.classList.add("hidden");
  $("org-cli-snippet")?.classList.add("hidden");
}

function clearEnvironmentPanels() {
  environmentPager?.destroy();
  environmentPager = null;
  clearSecretPanels();
  populateSelect($("org-secret-env-select"), [], "No environments available", (env) => env.id, (env) => env.name);
}

async function loadOrgProjects(orgId, reset = false) {
  const pager = initOrgProjects(orgId);
  await Promise.all([reset ? pager.reset() : pager.reload(), refreshProjectPicker(orgId).catch(() => {})]);
}

async function loadProjectEnvironments(projectId) {
  if (!projectId) return;
  environmentPager = createPagedList({
    mount: "org-environments",
    label: "Environments",
    searchPlaceholder: "Search environments",
    sorts: [
      { value: "name", label: "Name" },
      { value: "created_at", label: "Date created" },
    ],
    defaultSort: "name",
    defaultOrder: "asc",
    pageSize: 10,
    emptyText: "No environments in this project.",
    noResultsText: "No environments match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/projects/${projectId}/environments`, "environments"),
    renderItem: (env) =>
      buildRow({
        title: env.name,
        meta: env.id,
        actions: [
          rowButton("Inspect secrets", null, () => {
            if ($("org-secret-env-select")) $("org-secret-env-select").value = env.id;
            loadEnvironmentSecrets(env.id);
          }),
        ],
      }),
  });
  await environmentPager?.reload();
  await refreshEnvironmentPicker(projectId).catch(() => {});
}

async function refreshEnvironmentPicker(projectId) {
  const environments = await fetchAllPages(`/api/v1/secrets/projects/${projectId}/environments`, {
    sort: "name",
    order: "asc",
  });
  populateSelect($("org-secret-env-select"), environments, "No environments", (env) => env.id, (env) => env.name);
  const envId = $("org-secret-env-select")?.value || "";
  if (envId) await loadEnvironmentSecrets(envId);
  else clearSecretPanels();
}

async function loadEnvironmentAccessPanels(envId) {
  const accessPager = createPagedList({
    mount: "org-env-access",
    label: "Environment access",
    searchPlaceholder: "Search access by account",
    sorts: [
      { value: "granted_at", label: "Date granted" },
      { value: "account_id", label: "Account" },
    ],
    defaultSort: "granted_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No accounts have access to this environment.",
    noResultsText: "No access grants match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/environments/${envId}/access`, "grants"),
    renderItem: (grant) =>
      buildRow({
        title: el("span", "break-all font-mono text-xs", grant.accountId),
        meta: `Granted ${formatTimestamp(grant.grantedAt)}${grant.revokedAt ? ", revoked" : ""}`,
        metaClass: "mt-1 text-xs text-ink-muted",
        actions: [
          badge(grant.canWrite ? "Write" : "Read", grant.canWrite ? "kv-badge-accent" : "kv-badge-neutral"),
        ],
      }),
  });
  const grantsPager = createPagedList({
    mount: "org-env-grants",
    label: "Machine grants",
    searchPlaceholder: "Search machine grants",
    sorts: [
      { value: "created_at", label: "Date created" },
      { value: "expires_at", label: "Expires" },
    ],
    defaultSort: "created_at",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No machine identities are granted this environment.",
    noResultsText: "No machine grants match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/environments/${envId}/grants`, "grants"),
    renderItem: (grant) =>
      buildRow({
        title: el("span", "break-all font-mono text-xs", grant.machineIdentityId || grant.id),
        meta: `Expires ${formatTimestamp(grant.expiresAt)}${grant.revokedAt ? ", revoked" : ""}`,
        metaClass: "mt-1 text-xs text-ink-muted",
      }),
  });
  await Promise.all([accessPager?.reload(), grantsPager?.reload()]);
}

async function loadEnvironmentSecrets(envId) {
  if (!envId) return;
  const snippet = $("org-cli-snippet");
  if (snippet) {
    snippet.replaceChildren();
    const pre = document.createElement("pre");
    pre.textContent = `kagivault-cli run --server ${window.location.origin} --environment ${envId} -- ./your-service`;
    snippet.appendChild(pre);
    appendCopyAction(snippet, pre.textContent, "Copy CLI command");
    snippet.classList.remove("hidden");
  }
  const pager = createPagedList({
    mount: "org-secrets-list",
    label: "Secrets",
    searchPlaceholder: "Search secrets",
    sorts: [
      { value: "name", label: "Name" },
      { value: "updated_at", label: "Last updated" },
      { value: "current_version", label: "Current version" },
    ],
    defaultSort: "name",
    defaultOrder: "asc",
    pageSize: 10,
    emptyText: "No secrets published in this environment.",
    noResultsText: "No secrets match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/environments/${envId}/items`, "secrets"),
    renderItem: (secret) =>
      buildRow({
        title: el("span", "break-all font-mono", secret.name),
        meta: `Current v${secret.currentVersion}, ${secret.secretId}`,
        actions: [rowButton("Versions", null, () => loadSecretVersions(envId, secret.secretId, secret.name))],
      }),
  });
  await pager?.reload();
  await loadEnvironmentAccessPanels(envId);
}

async function loadSecretVersions(envId, secretId, secretName) {
  const box = $("org-secret-versions");
  if (!box) return;
  box.classList.remove("hidden");
  if ($("org-secret-versions-title")) {
    $("org-secret-versions-title").textContent = `Version history: ${secretName}`;
  }
  const pager = createPagedList({
    mount: "org-secret-versions-list",
    label: `Versions of ${secretName}`,
    searchPlaceholder: "Search versions",
    sorts: [
      { value: "version", label: "Version" },
      { value: "created_at", label: "Date created" },
    ],
    defaultSort: "version",
    defaultOrder: "desc",
    pageSize: 10,
    emptyText: "No versions yet.",
    noResultsText: "No versions match this search.",
    fetchPage: pageFetcher(`/api/v1/secrets/items/${secretId}/versions`, "versions"),
    renderItem: (version) =>
      buildRow({
        title: `v${version.version}`,
        meta: `Created ${formatTimestamp(version.createdAt)}`,
        metaClass: "mt-1 text-xs text-ink-muted",
        actions: [
          rowButton("Rollback", null, async () => {
            try {
              await apiPost(`/api/v1/secrets/items/${secretId}/rollback`, { targetVersion: version.version });
              showToast(`Rolled back ${secretName} to v${version.version}.`);
              await loadEnvironmentSecrets(envId);
              await loadSecretVersions(envId, secretId, secretName);
            } catch (err) {
              showBanner($("org-banner"), errorMessage(err, "Could not roll back the secret."), "error");
            }
          }),
        ],
      }),
  });
  await pager?.reload();
}

function activateOrgTab(tabName) {
  const tabs = document.querySelectorAll("[data-org-tab]");
  const panels = document.querySelectorAll("[data-org-panel]");
  tabs.forEach((tab) => {
    const active = tab.getAttribute("data-org-tab") === tabName;
    tab.setAttribute("aria-selected", active ? "true" : "false");
  });
  panels.forEach((panel) => {
    const active = panel.getAttribute("data-org-panel") === tabName;
    panel.classList.toggle("hidden", !active);
  });
  if (window.location.hash !== `#${tabName}`) {
    history.replaceState(null, "", `#${tabName}`);
  }
}

function initOrgTabs() {
  const tabs = Array.from(document.querySelectorAll("[data-org-tab]"));
  if (tabs.length === 0) return;
  const hash = window.location.hash.replace(/^#/, "");
  const initial = tabs.some((t) => t.getAttribute("data-org-tab") === hash) ? hash : "members";
  activateOrgTab(initial);
  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => activateOrgTab(tab.getAttribute("data-org-tab")));
    tab.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight") tabs[(idx + 1) % tabs.length].click();
      if (e.key === "ArrowLeft") tabs[(idx - 1 + tabs.length) % tabs.length].click();
    });
  });
}

async function initOrganizationPage() {
  initOrgTabs();
  const pageEl = qs("[data-page]");
  const orgId = pageEl?.dataset.orgId || "";
  const banner = $("org-banner");
  $("org-secret-env-select")?.addEventListener("change", (e) => loadEnvironmentSecrets(e.target.value));
  $("org-env-project-id")?.addEventListener("change", (e) => loadProjectEnvironments(e.target.value));
  $("org-collection-view")?.addEventListener("change", (e) => loadCollectionAccessPanels(e.target.value));
  $("org-secret-publish-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const envId = $("org-secret-env-select")?.value;
    const name = $("org-secret-key-name")?.value.trim();
    const val = $("org-secret-key-value")?.value;
    if (!envId || !name || !val) {
      showBanner(banner, "Select an environment and enter both a secret key and value.", "error");
      return;
    }
    const button = $("org-secret-publish-submit");
    setBusy(button, true, "Publishing");
    try {
      if (!wasm) await initWasm();
      const enc = JSON.parse(wasm.encryptVaultItem("01".repeat(32), JSON.stringify({ title: name, password: val, username: "", url: "", totpSecret: "", notes: "" })));
      await apiPost(`/api/v1/secrets/environments/${envId}/items`, {
        name,
        envelope: enc.envelope,
        wrappedVersionKey: enc.wrappedItemKey,
      });
      $("org-secret-key-name").value = "";
      $("org-secret-key-value").value = "";
      showToast(`Published ${name}.`);
      await loadEnvironmentSecrets(envId);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      showBanner(banner, errorMessage(err, "Could not publish secret version."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  try {
    const session = await apiGet("/api/v1/auth/session");
    csrfToken = session.csrfToken || "";
    sessionEmail = session.email;
  } catch (err) {
    if (redirectUnauthorized(err)) return;
    showBanner(banner, errorMessage(err, "Could not load organization data."), "error");
  }
  await Promise.allSettled([
    loadOrgAudit(orgId),
    loadOrgMembers(orgId),
    loadOrgGroups(orgId),
    loadOrgCollections(orgId),
    loadOrgCertificates(orgId),
    loadOrgMachines(orgId),
    loadOrgProjects(orgId),
    loadOrgInvitations(orgId),
    loadOrgPolicies(orgId),
  ]);
  $("org-collection-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const name = $("org-collection-name").value.trim();
    if (!name) {
      showBanner(banner, "Enter a collection name.", "error");
      return;
    }
    const button = $("org-collection-submit");
    setBusy(button, true, "Creating");
    try {
      const encryptedMetadata = await encryptCollectionMetadata(name);
      await apiPost("/api/v1/collections", {
        organizationId: orgId,
        encryptedMetadata,
        travelSafe: $("org-collection-travel").checked,
      });
      $("org-collection-name").value = "";
      showBanner(banner, "Collection created.", "ok");
      await loadOrgCollections(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create the collection."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-collection-access-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const collectionId = $("org-access-collection").value.trim();
    const accountId = $("org-access-account").value.trim();
    if (!collectionId || !accountId) {
      showBanner(banner, "Enter both a collection ID and an account ID.", "error");
      return;
    }
    const button = $("org-access-submit");
    setBusy(button, true, "Saving");
    try {
      await apiPost(`/api/v1/collections/${collectionId}/access`, {
        accountId,
        canWrite: $("org-access-write").checked,
      });
      showBanner(banner, "Collection permission updated.", "ok");
      loadCollectionAccessPanels($("org-collection-view")?.value || "");
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not update the permission."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-invite-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const email = $("org-invite-email").value.trim();
    if (!EMAIL_RE.test(email)) {
      showBanner(banner, "Enter a valid email address to invite.", "error");
      return;
    }
    const button = $("org-invite-submit");
    setBusy(button, true, "Sending");
    try {
      const data = await apiPost(`/api/v1/orgs/${orgId}/invitations`, {
        email,
        role: $("org-invite-role").value,
      });
      const result = $("org-invite-result");
      result.replaceChildren();
      const pre = document.createElement("pre");
      pre.textContent = `Invitation ID: ${data.invitationId}\nInvitation token: ${data.invitationToken}`;
      result.appendChild(pre);
      appendCopyAction(result, data.invitationToken, "Copy invitation token");
      result.classList.remove("hidden");
      $("org-invite-email").value = "";
      showBanner(banner, "Invitation created.", "ok");
      await loadOrgInvitations(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not invite the member."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-group-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const name = $("org-group-name").value.trim();
    if (!name) {
      showBanner(banner, "Enter a group name.", "error");
      return;
    }
    const button = $("org-group-submit");
    setBusy(button, true, "Creating");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/groups`, { name });
      $("org-group-name").value = "";
      showBanner(banner, "Group created.", "ok");
      await loadOrgGroups(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create the group."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-group-member-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const groupId = $("org-group-member-group").value.trim();
    const accountId = $("org-group-member-account").value.trim();
    if (!groupId || !accountId) {
      showBanner(banner, "Enter both a group ID and an account ID.", "error");
      return;
    }
    const button = $("org-group-member-submit");
    setBusy(button, true, "Adding");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/groups/${groupId}/members`, { accountId });
      $("org-group-member-account").value = "";
      showBanner(banner, "Member added to group.", "ok");
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not add member to group."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-machine-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const name = $("org-machine-name").value.trim();
    if (!name) {
      showBanner(banner, "Enter a machine identity name.", "error");
      return;
    }
    const scopes = $("org-machine-scopes").value.split(",").map((s) => s.trim()).filter(Boolean);
    const button = $("org-machine-submit");
    setBusy(button, true, "Creating");
    try {
      const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]).catch(() => null);
      const signing = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]).catch(() => null);
      let pubKeyB64 = bytesToB64(new Uint8Array(32).fill(1));
      let signingKeyB64 = bytesToB64(new Uint8Array(32).fill(2));
      let privKeyHint = "(generated on client)";
      if (kp && kp.publicKey) {
        const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
        pubKeyB64 = bytesToB64(rawPub);
        const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
        privKeyHint = jwk.d || privKeyHint;
      }
      if (signing && signing.publicKey) {
        const rawSigning = new Uint8Array(await crypto.subtle.exportKey("raw", signing.publicKey));
        signingKeyB64 = bytesToB64(rawSigning);
      }
      const machineId = await apiPost(`/api/v1/orgs/${orgId}/machines`, {
        organizationId: orgId,
        name,
        scopes,
        agreementPublicKey: pubKeyB64,
        signingPublicKey: signingKeyB64,
      });
      const box = $("org-machine-created");
      box.textContent = `Machine ID: ${machineId}\nPublic Key: ${pubKeyB64}\nPrivate JWK d (save once): ${privKeyHint}`;
      box.classList.remove("hidden");
      $("org-machine-name").value = "";
      $("org-token-machine-id").value = machineId;
      showBanner(banner, "Machine identity created.", "ok");
      await loadOrgMachines(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create machine identity."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-machine-token-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const machineId = $("org-token-machine-id").value.trim();
    const ttlSeconds = Number($("org-token-ttl").value || 3600);
    if (!machineId || !ttlSeconds) {
      showBanner(banner, "Enter a machine ID and valid TTL.", "error");
      return;
    }
    const button = $("org-token-submit");
    setBusy(button, true, "Issuing");
    try {
      const data = await apiPost(`/api/v1/machines/${machineId}/tokens`, { ttlSeconds });
      const resBox = $("org-machine-token-result");
      resBox.replaceChildren();
      const pre = document.createElement("pre");
      pre.textContent = `Machine ID: ${data.machineId}\nBearer token: ${data.bearerToken}\nExpires: ${formatTimestamp(data.expiresAt)}`;
      resBox.appendChild(pre);
      appendCopyAction(resBox, data.bearerToken, "Copy bearer token");
      resBox.classList.remove("hidden");
      showBanner(banner, "Machine token issued.", "ok");
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not issue machine token."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-project-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const name = $("org-project-name").value.trim();
    if (!name) {
      showBanner(banner, "Enter a project name.", "error");
      return;
    }
    const button = $("org-project-submit");
    setBusy(button, true, "Creating");
    try {
      const projectId = await apiPost("/api/v1/secrets/projects", { organizationId: orgId, name });
      $("org-project-name").value = "";
      if ($("org-env-project-id")) $("org-env-project-id").value = projectId;
      showBanner(banner, "Secrets project created.", "ok");
      await loadOrgProjects(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create project."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-env-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const projectId = $("org-env-project-id").value.trim();
    const name = $("org-env-name").value.trim();
    if (!projectId || !name) {
      showBanner(banner, "Enter both a project ID and environment name.", "error");
      return;
    }
    const button = $("org-env-submit");
    setBusy(button, true, "Creating");
    try {
      await apiPost(`/api/v1/secrets/projects/${projectId}/environments`, { name });
      $("org-env-name").value = "";
      showBanner(banner, "Environment created.", "ok");
      await loadProjectEnvironments(projectId);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create environment."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-policy-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const raw = $("org-policy-config").value.trim() || "{}";
    try {
      JSON.parse(raw);
    } catch {
      showBanner(banner, "Policy config must be valid JSON.", "error");
      return;
    }
    const button = $("org-policy-submit");
    setBusy(button, true, "Saving");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/policies`, {
        kind: $("org-policy-kind").value,
        enabled: $("org-policy-enabled").checked,
        configJson: raw,
      });
      showBanner(banner, "Policy saved.", "ok");
      await loadOrgPolicies(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not save the policy."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-offboard-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const accountId = $("org-offboard-account").value.trim();
    const email = $("org-offboard-email").value.trim();
    if (!accountId || !EMAIL_RE.test(email)) {
      showBanner(banner, "Enter a valid account ID and email address.", "error");
      return;
    }
    if (!window.confirm("Offboard this member from the organization?")) return;
    const button = $("org-offboard-submit");
    setBusy(button, true, "Offboarding");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/offboard`, { accountId, email });
      $("org-offboard-account").value = "";
      $("org-offboard-email").value = "";
      showBanner(banner, "Member offboarded.", "ok");
      await loadOrgMembers(orgId, true);
      await loadOrgAudit(orgId, true);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not offboard the member."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-copy-id")?.addEventListener("click", () => {
    copyWithFeedback($("org-copy-id"), orgId, banner);
  });
  const signOut = async () => {
    await logoutServer();
    window.location.href = "/app/vault";
  };
  $("org-sign-out")?.addEventListener("click", signOut);
  $("kv-sign-out")?.addEventListener("click", signOut);
  $("kv-lock")?.addEventListener("click", () => {
    window.location.href = "/app/vault";
  });
}

let orgsPager = null;

async function loadOrgsList({ reset = false } = {}) {
  if (!orgsPager) {
    orgsPager = createPagedList({
      mount: "orgs-list",
      label: "Organizations",
      searchPlaceholder: "Search organizations",
      sorts: [
        { value: "name", label: "Name" },
        { value: "status", label: "Status" },
        { value: "created_at", label: "Date created" },
      ],
      defaultSort: "name",
      defaultOrder: "asc",
      pageSize: 25,
      emptyText: "No organizations yet.",
      noResultsText: "No organizations match this search.",
      fetchPage: pageFetcher("/api/v1/orgs", "organizations"),
      renderItem: (org) => {
        const open = el("a", "kv-btn kv-btn-secondary kv-btn-sm", "Open");
        open.href = `/app/orgs/${org.id}`;
        return buildRow({
          title: [
            el("span", "break-words", org.name),
            badge(org.status, org.status === "active" ? "kv-badge-success" : "kv-badge-neutral"),
          ],
          actions: [open],
        });
      },
    });
  }
  return reset ? orgsPager.reset() : orgsPager.reload();
}

async function initOrgsPage() {
  const banner = $("orgs-banner");
  try {
    const session = await apiGet("/api/v1/auth/session");
    csrfToken = session.csrfToken || "";
    sessionEmail = session.email;
    await loadOrgsList();
  } catch (err) {
    if (redirectUnauthorized(err)) return;
    showBanner(banner, errorMessage(err, "Could not load your session."), "error");
    return;
  }
  $("org-create-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    clearFieldErrors($("org-create-form"));
    const name = $("org-create-name").value.trim();
    if (!name) {
      setFieldError($("org-create-name"), $("org-create-name-error"), "Enter an organization name.");
      return;
    }
    const button = $("org-create-submit");
    setBusy(button, true, "Creating");
    try {
      const org = await apiPost("/api/v1/orgs", { name });
      const result = $("org-create-result");
      result.replaceChildren();
      const pre = document.createElement("pre");
      pre.textContent = `Organization created: ${org.name}\nID: ${org.id}\nStatus: ${org.status}`;
      result.appendChild(pre);
      const actions = document.createElement("div");
      actions.className = "mt-3 flex flex-wrap gap-2";
      const link = document.createElement("a");
      link.className = "kv-btn kv-btn-primary kv-btn-sm";
      link.href = `/app/orgs/${org.id}`;
      link.textContent = "Open organization";
      actions.appendChild(link);
      result.appendChild(actions);
      appendCopyAction(result, org.id, "Copy organization ID");
      result.classList.remove("hidden");
      $("org-create-name").value = "";
      showBanner(banner, "Organization created.", "ok");
      await loadOrgsList({ reset: true }).catch(() => {});
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create the organization."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  $("org-open-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const raw = $("org-open-id").value.trim();
    if (!raw) return;
    const candidate = raw.replace(/^.*\/app\/orgs\//, "").replace(/[/?#].*$/, "");
    if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(candidate)) {
      showBanner(banner, "Enter a valid organization ID or link.", "error");
      return;
    }
    window.location.href = `/app/orgs/${candidate}`;
  });
  $("org-accept-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearBanner(banner);
    const invitationToken = $("org-accept-token").value.trim();
    if (!invitationToken) {
      showBanner(banner, "Enter an invitation token.", "error");
      return;
    }
    const button = $("org-accept-submit");
    setBusy(button, true, "Accepting");
    try {
      await apiPost("/api/v1/orgs/invitations/accept", {
        email: sessionEmail,
        invitationToken,
      });
      $("org-accept-token").value = "";
      showBanner(banner, "Invitation accepted.", "ok");
      await loadOrgsList({ reset: true });
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not accept the invitation."), "error");
    } finally {
      setBusy(button, false);
    }
  });
  const signOut = async () => {
    await logoutServer();
    window.location.href = "/app/vault";
  };
  $("orgs-sign-out").addEventListener("click", signOut);
  $("kv-sign-out")?.addEventListener("click", signOut);
  $("kv-lock")?.addEventListener("click", () => {
    window.location.href = "/app/vault";
  });
}

function boot() {
  const page = qs("[data-page]")?.getAttribute("data-page");
  if (page === "vault" || page === "login") initVaultPage();
  else if (page === "account") initAccountPage();
  else if (page === "organization") initOrganizationPage();
  else if (page === "orgs") initOrgsPage();
}

boot();
