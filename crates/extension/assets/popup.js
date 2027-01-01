"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const STORAGE_KEY = "kagivault.vault.v1";
const SALT_KEY = "kagivault.vault.salt.v1";
const ITER_KEY = "kagivault.vault.iterations.v1";
const PBKDF2_ITERATIONS = 600000;
const PBKDF2_LEGACY_ITERATIONS = 120000;

const $ = (id) => document.getElementById(id);
let derivedKey = null;
let items = [];
let activeOrigin = "";

function showBanner(text, kind = "error") {
  const el = $("banner");
  el.textContent = text;
  el.className = `banner ${kind}`;
}
function clearBanner() {
  const el = $("banner");
  el.textContent = "";
  el.className = "banner hidden";
}
function bytesToB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function b64ToBytes(text) {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
async function deriveKey(passphrase, salt) {
  let saltBytes = salt;
  let iterations;
  if (!saltBytes) {
    saltBytes = crypto.getRandomValues(new Uint8Array(16));
    iterations = PBKDF2_ITERATIONS;
    await api.storage.local.set({
      [SALT_KEY]: bytesToB64(saltBytes),
      [ITER_KEY]: iterations,
    });
  } else {
    const stored = (await api.storage.local.get(ITER_KEY))[ITER_KEY];
    iterations = Number.isInteger(stored) && stored > 0 ? stored : PBKDF2_LEGACY_ITERATIONS;
    if (!stored) {
      await api.storage.local.set({ [ITER_KEY]: iterations });
    }
  }
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function persist(nextItems) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(nextItems));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, derivedKey, plain);
  await api.storage.local.set({
    [STORAGE_KEY]: {
      iv: bytesToB64(iv),
      data: bytesToB64(new Uint8Array(cipher)),
    },
  });
}
async function loadItems() {
  const stored = (await api.storage.local.get(STORAGE_KEY))[STORAGE_KEY];
  if (!stored) {
    items = [];
    return;
  }
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(stored.iv) },
    derivedKey,
    b64ToBytes(stored.data)
  );
  items = JSON.parse(new TextDecoder().decode(plain));
  if (!Array.isArray(items)) items = [];
}
function canonicalOrigin(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:") return null;
    return url.origin;
  } catch {
    return null;
  }
}
function isPunycode(origin) {
  try {
    return new URL(origin).hostname.split(".").some((label) => label.startsWith("xn--"));
  } catch {
    return false;
  }
}
function renderItems() {
  const list = $("item-list");
  list.replaceChildren();
  const matching = items.filter((item) => item.origin === activeOrigin);
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "No items saved yet. Add a login below.";
    list.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.className = "item";
    const title = document.createElement("div");
    title.className = "item-title";
    title.textContent = item.title;
    const origin = document.createElement("div");
    origin.className = "item-origin";
    origin.textContent = item.origin;
    const actions = document.createElement("div");
    actions.className = "item-actions";
    const fill = document.createElement("button");
    fill.type = "button";
    fill.className = "primary small-btn";
    fill.textContent = "Autofill";
    fill.disabled = item.origin !== activeOrigin;
    if (fill.disabled) fill.title = "Origin does not match the active tab";
    fill.addEventListener("click", () => autofill(item));
    const del = document.createElement("button");
    del.type = "button";
    del.className = "ghost small-btn";
    del.textContent = "Delete";
    del.addEventListener("click", async () => {
      items = items.filter((i) => i !== item);
      await persist(items);
      renderItems();
      showBanner("Item deleted.", "success");
    });
    actions.append(fill, del);
    li.append(title, origin, actions);
    list.appendChild(li);
  }
  if (matching.length === 0 && items.length > 0) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "No saved login matches this exact origin.";
    list.appendChild(li);
  }
}
async function autofill(item) {
  clearBanner();
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id) {
    showBanner("No active tab available.");
    return;
  }
  const tabOrigin = canonicalOrigin(tab.url || "");
  if (!tabOrigin || tabOrigin !== item.origin) {
    showBanner("Refused: origin does not match this tab.");
    return;
  }
  try {
    const results = await api.scripting.executeScript({
      target: { tabId: tab.id },
      func: fillLoginFields,
      args: [item.username || "", item.password || "", item.origin],
    });
    const filled = results && results[0] && results[0].result;
    if (filled) showBanner("Filled credentials. Review and submit yourself.", "success");
    else showBanner("No password field found on this page.");
  } catch {
    showBanner("Could not fill this page. Browser internal pages are blocked.");
  }
}
function fillLoginFields(username, password, expectedOrigin) {
  if (globalThis.location.origin !== expectedOrigin) return false;
  const passwordInput = document.querySelector('input[type="password"]');
  if (!passwordInput) return false;
  const form = passwordInput.form || document;
  const userInput =
    form.querySelector('input[type="email"], input[autocomplete="username"], input[name*="user" i], input[type="text"]') ||
    null;
  const setValue = (input, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };
  if (userInput && username) setValue(userInput, username);
  setValue(passwordInput, password);
  return true;
}
async function refreshActiveOrigin() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  activeOrigin = canonicalOrigin(tab?.url || "") || "";
  $("active-origin").textContent = activeOrigin || "Unsupported page";
  $("idn-warning").classList.toggle("hidden", !activeOrigin || !isPunycode(activeOrigin));
  renderItems();
}
async function unlock() {
  clearBanner();
  const passphrase = $("passphrase").value;
  if (passphrase.length < 8) {
    showBanner("Use a passphrase of at least 8 characters.");
    return;
  }
  const storedSalt = (await api.storage.local.get(SALT_KEY))[SALT_KEY];
  const existing = (await api.storage.local.get(STORAGE_KEY))[STORAGE_KEY];
  try {
    derivedKey = await deriveKey(passphrase, storedSalt ? b64ToBytes(storedSalt) : null);
    if (existing) {
      await loadItems();
    } else {
      items = [];
      await persist(items);
    }
  } catch {
    derivedKey = null;
    showBanner("Could not unlock vault (wrong passphrase or corrupt data).");
    return;
  }
  $("passphrase").value = "";
  $("lock-view").classList.add("hidden");
  $("vault-view").classList.remove("hidden");
  await refreshActiveOrigin();
}
function lock() {
  derivedKey = null;
  items = [];
  $("item-list").replaceChildren();
  $("vault-view").classList.add("hidden");
  $("lock-view").classList.remove("hidden");
  clearBanner();
}
$("unlock").addEventListener("click", unlock);
$("passphrase").addEventListener("keydown", (e) => {
  if (e.key === "Enter") unlock();
});
$("lock").addEventListener("click", lock);
$("add-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearBanner();
  const origin = canonicalOrigin($("item-origin").value.trim());
  const title = $("item-title").value.trim();
  if (!origin || !title) {
    showBanner("Enter a title and a valid http(s) origin.");
    return;
  }
  items.push({
    title,
    origin,
    username: $("item-username").value.trim(),
    password: $("item-password").value,
  });
  await persist(items);
  $("item-title").value = "";
  $("item-origin").value = "";
  $("item-username").value = "";
  $("item-password").value = "";
  renderItems();
  showBanner("Item saved locally (encrypted).", "success");
});
api.tabs.onActivated?.addListener(() => {
  if (derivedKey) refreshActiveOrigin();
});
$("server-check")?.addEventListener("click", async () => {
  clearBanner();
  const raw = ($("server-url")?.value || "").trim().replace(/\/+$/, "");
  if (!raw) {
    showBanner("Enter your Kagivault server URL.");
    return;
  }
  try {
    const res = await fetch(`${raw}/api/v1/version`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    await api.storage.local.set({ "kagivault.server.url": raw });
    $("sync-status").textContent = `Connected (v${data.protocolVersion})`;
    showBanner("Connected to Kagivault server.", "success");
  } catch {
    $("sync-status").textContent = "Unreachable";
    showBanner("Could not reach Kagivault server.");
  }
});
