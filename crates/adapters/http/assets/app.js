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
  $("auth-eyebrow").textContent = register ? "Create account" : "Personal vault";
  $("auth-heading").textContent = register ? "Create your vault" : "Sign in to your vault";
  $("auth-subtitle").textContent = register
    ? "Choose a master password and generate a Secret Key. Both are required to unlock your vault."
    : "Use your master password and Secret Key to decrypt your vault in this browser.";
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
  setBusy(button, true, "Sending…");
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
  setBusy(submit, true, registering ? "Creating account…" : "Signing in…");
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
  setBusy(button, true, "Verifying…");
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
  $("vault-items")?.replaceChildren();
  if ($("item-count")) $("item-count").textContent = "";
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
  setBusy(button, true, "Unlocking…");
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

function renderItemList() {
  const list = $("vault-items");
  if (!list) return;
  list.replaceChildren();
  const q = ($("item-search")?.value || "").trim().toLowerCase();
  const filtered = vaultItems.filter((item) => {
    if (!q) return true;
    return [item.data.title, item.data.username, item.data.url].some((value) =>
      (value || "").toLowerCase().includes(q)
    );
  });
  if ($("item-count")) {
    $("item-count").textContent = q
      ? `${filtered.length} of ${vaultItems.length}`
      : `${vaultItems.length}`;
  }
  const note = $("vault-items-note");
  if (note) {
    if (lockedItemCount > 0) {
      note.textContent = `${lockedItemCount} organization item(s) require a collection key and are not shown here.`;
      note.classList.remove("hidden");
    } else {
      note.textContent = "";
      note.classList.add("hidden");
    }
  }
  if (vaultItems.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty";
    li.textContent = "No items yet. Select New Item to create your first entry.";
    list.appendChild(li);
    return;
  }
  if (filtered.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty";
    li.textContent = "No items match your search.";
    list.appendChild(li);
    return;
  }
  for (const item of filtered) {
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "kv-vault-row";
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
      renderItemList();
      renderSelectedItem();
    });
    li.appendChild(button);
    list.appendChild(li);
  }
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
  $("detail-username").textContent = item.data.username || "—";
  const password = item.data.password || "";
  $("detail-password").textContent = password
    ? showDetailPassword
      ? password
      : "•".repeat(Math.min(password.length, 24))
    : "—";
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
    link.textContent = url || "—";
  }
  $("detail-totp").textContent = item.data.totp || "—";
  $("detail-notes").textContent = item.data.notes || "—";
}

function openNewItem() {
  editingItemId = null;
  selectedItemId = null;
  showDetailPassword = false;
  const form = $("kv-item-form");
  clearFieldErrors(form);
  form.reset();
  resetReveal("item-password", "item-toggle-password");
  $("item-editor-title").textContent = "New Item";
  $("kv-save-item").textContent = "Save Item";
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
  $("item-editor-title").textContent = "Edit Item";
  $("kv-save-item").textContent = "Save Changes";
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
    renderItemList();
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
  renderItemList();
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
  setBusy(button, true, "Saving…");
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
  setBusy(button, true, "Deleting…");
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
    setBusy(button, true, "Syncing…");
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
  $("item-search").addEventListener("input", renderItemList);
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

async function loadAccountSessions() {
  const data = await apiGet("/api/v1/auth/sessions");
  renderSessions((data.sessions || []).filter((session) => session.state !== "revoked"));
}

function renderSessions(sessions) {
  const list = $("acct-sessions");
  if (!list) return;
  list.replaceChildren();
  const banner = $("acct-banner");
  if (!sessions || sessions.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty rounded-xl border border-dashed border-line";
    li.textContent = "No active sessions.";
    list.appendChild(li);
    return;
  }
  for (const session of sessions) {
    const li = document.createElement("li");
    li.className =
      "flex flex-col gap-3 rounded-xl border px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between " +
      (session.current ? "border-accent bg-accent-soft/40" : "border-line bg-sunken/40");
    li.dataset.sessionId = session.sessionId;
    const title = document.createElement("div");
    title.className = "text-sm font-semibold text-ink";
    title.textContent = session.current ? "Current session" : `Session ${session.sessionId.slice(0, 8)}`;
    const meta = document.createElement("div");
    meta.className = "mt-1 text-xs text-ink-muted";
    meta.textContent = `State: ${session.state} · Created: ${formatTimestamp(
      session.createdAt
    )} · Last seen: ${formatTimestamp(session.lastSeenAt)}`;
    const actions = document.createElement("div");
    actions.className = "flex flex-wrap gap-2";
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "kv-btn kv-btn-danger kv-btn-sm";
    revoke.textContent = "Revoke";
    revoke.disabled = session.state !== "active";
    revoke.addEventListener("click", async () => {
      clearBanner(banner);
      setBusy(revoke, true, "Revoking…");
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
    actions.appendChild(revoke);
    li.append(title, meta, actions);
    list.appendChild(li);
  }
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
  setBusy(button, true, "Starting…");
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
  setBusy(button, true, "Confirming…");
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
      showBanner(banner, "Travel Mode enabled. Local decrypted vault data was purged.", "ok");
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

function renderOrgAudit(events) {
  const list = $("org-audit");
  if (!list) return;
  list.replaceChildren();
  if (!events || events.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty rounded-xl border border-dashed border-line";
    li.textContent = "No audit events yet.";
    list.appendChild(li);
    return;
  }
  for (const event of events) {
    const li = document.createElement("li");
    li.className = "rounded-xl border border-line bg-sunken/40 px-4 py-3 text-sm";
    const title = document.createElement("div");
    title.className = "text-sm font-semibold text-ink";
    title.textContent = `${event.action} · ${event.outcome}`;
    const meta = document.createElement("div");
    meta.className = "mt-1 text-xs text-ink-muted";
    meta.textContent = `${formatTimestamp(event.occurredAt)} · Actor: ${
      event.actorAccountId || "system"
    }${event.subjectId ? ` · Subject: ${event.subjectId}` : ""}`;
    li.append(title, meta);
    list.appendChild(li);
  }
}

async function loadOrgAudit(orgId) {
  const data = await apiGet(`/api/v1/orgs/${orgId}/audit`);
  renderOrgAudit(data.events || []);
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

function renderSimpleList(list, items, emptyText, mapper) {
  if (!list) return;
  list.replaceChildren();
  if (!items || items.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty rounded-xl border border-dashed border-line";
    li.textContent = emptyText;
    list.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.className = "rounded-xl border border-line bg-sunken/40 px-4 py-3";
    mapper(li, item);
    list.appendChild(li);
  }
}

async function loadOrgMembers(orgId) {
  const data = await apiGet(`/api/v1/orgs/${orgId}/members`);
  renderSimpleList($("org-members"), data.members || [], "No members.", (li, member) => {
    const title = document.createElement("div");
    title.className = "font-semibold text-ink";
    title.textContent = `${member.role} · ${member.status}`;
    const meta = document.createElement("div");
    meta.className = "mt-1 break-all font-mono text-xs text-ink-muted";
    meta.textContent = member.accountId;
    li.append(title, meta);
  });
}

async function loadOrgGroups(orgId) {
  const data = await apiGet(`/api/v1/orgs/${orgId}/groups`);
  renderSimpleList($("org-groups"), data.groups || [], "No groups yet.", (li, group) => {
    const title = document.createElement("div");
    title.className = "font-semibold text-ink";
    title.textContent = group.name;
    const meta = document.createElement("div");
    meta.className = "mt-1 break-all font-mono text-xs text-ink-muted";
    meta.textContent = group.id;
    li.append(title, meta);
  });
}

async function loadOrgCollections(orgId) {
  const data = await apiGet(`/api/v1/orgs/${orgId}/collections`);
  renderSimpleList($("org-collections"), data.collections || [], "No collections yet.", (li, col) => {
    const title = document.createElement("div");
    title.className = "font-semibold text-ink";
    title.textContent = col.travelSafe ? "Travel-safe collection" : "Collection";
    const meta = document.createElement("div");
    meta.className = "mt-1 break-all font-mono text-xs text-ink-muted";
    meta.textContent = `id ${col.id} · key v${col.currentKeyVersion}`;
    li.append(title, meta);
  });
}

async function loadOrgCertificates(orgId) {
  const certs = await apiGet(`/api/v1/orgs/${orgId}/certificates`);
  renderSimpleList($("org-certificates"), certs.certificates || [], "No certificates stored.", (li, cert) => {
    const title = document.createElement("div");
    title.className = "font-semibold text-ink";
    title.textContent = `${cert.name} · ${cert.domains.join(", ")}`;
    const meta = document.createElement("div");
    meta.className = "mt-1 text-xs text-ink-muted";
    meta.textContent = `expires ${formatTimestamp(cert.notAfter)} · ${cert.source}`;
    li.append(title, meta);
  });
  const alerts = await apiGet(`/api/v1/orgs/${orgId}/certificates/alerts`);
  renderSimpleList($("org-cert-alerts"), alerts.alerts || [], "No expiry alerts.", (li, alert) => {
    const title = document.createElement("div");
    title.className = "font-semibold text-danger-ink";
    title.textContent = `${alert.certificate.name} · ${alert.status}`;
    const meta = document.createElement("div");
    meta.className = "mt-1 text-xs text-ink-muted";
    meta.textContent = alert.secondsUntilExpiry <= 0
      ? "Certificate has expired."
      : `Expires in ${Math.ceil(alert.secondsUntilExpiry / 86400)} day(s).`;
    li.append(title, meta);
  });
}

async function initOrganizationPage() {
  const pageEl = qs("[data-page]");
  const orgId = pageEl?.dataset.orgId || "";
  const banner = $("org-banner");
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
    setBusy(button, true, "Creating…");
    try {
      const encryptedMetadata = await encryptCollectionMetadata(name);
      await apiPost("/api/v1/collections", {
        organizationId: orgId,
        encryptedMetadata,
        travelSafe: $("org-collection-travel").checked,
      });
      $("org-collection-name").value = "";
      showBanner(banner, "Collection created.", "ok");
      await loadOrgCollections(orgId);
      await loadOrgAudit(orgId);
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
    setBusy(button, true, "Saving…");
    try {
      await apiPost(`/api/v1/collections/${collectionId}/access`, {
        accountId,
        canWrite: $("org-access-write").checked,
      });
      showBanner(banner, "Collection permission updated.", "ok");
      await loadOrgAudit(orgId);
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
    setBusy(button, true, "Sending…");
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
      await loadOrgAudit(orgId);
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
    setBusy(button, true, "Creating…");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/groups`, { name });
      $("org-group-name").value = "";
      showBanner(banner, "Group created.", "ok");
      await loadOrgAudit(orgId);
    } catch (err) {
      if (redirectUnauthorized(err)) return;
      showBanner(banner, errorMessage(err, "Could not create the group."), "error");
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
    setBusy(button, true, "Saving…");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/policies`, {
        kind: $("org-policy-kind").value,
        enabled: $("org-policy-enabled").checked,
        configJson: raw,
      });
      showBanner(banner, "Policy saved.", "ok");
      await loadOrgAudit(orgId);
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
    setBusy(button, true, "Offboarding…");
    try {
      await apiPost(`/api/v1/orgs/${orgId}/offboard`, { accountId, email });
      $("org-offboard-account").value = "";
      $("org-offboard-email").value = "";
      showBanner(banner, "Member offboarded.", "ok");
      await loadOrgAudit(orgId);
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

async function loadOrgsList() {
  const data = await apiGet("/api/v1/orgs");
  const list = $("orgs-list");
  if (!list) return;
  list.replaceChildren();
  const orgs = data.organizations || [];
  if (orgs.length === 0) {
    const li = document.createElement("li");
    li.className = "kv-vault-list-empty rounded-xl border border-dashed border-line";
    li.textContent = "No organizations yet.";
    list.appendChild(li);
    return;
  }
  for (const org of orgs) {
    const li = document.createElement("li");
    li.className = "flex items-center justify-between gap-3 rounded-xl border border-line bg-sunken/40 px-4 py-3";
    const name = document.createElement("span");
    name.className = "min-w-0 truncate font-semibold text-ink";
    name.textContent = org.name;
    const open = document.createElement("a");
    open.className = "kv-btn kv-btn-secondary kv-btn-sm";
    open.href = `/app/orgs/${org.id}`;
    open.textContent = "Open";
    li.append(name, open);
    list.appendChild(li);
  }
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
    setBusy(button, true, "Creating…");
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
      await loadOrgsList().catch(() => {});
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
