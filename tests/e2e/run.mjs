import { chromium } from "playwright-core";
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const repoRoot = path.resolve(new URL("../..", import.meta.url).pathname);
const shotsDir = path.join(repoRoot, "docs", "screenshots", "e2e");
fs.mkdirSync(shotsDir, { recursive: true });

function findChromium() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  const base = path.join(os.homedir(), ".cache", "ms-playwright");
  if (!fs.existsSync(base)) throw new Error("No Playwright browser cache; set CHROMIUM_PATH");
  const entries = fs.readdirSync(base).filter((e) => e.startsWith("chromium-")).sort().reverse();
  for (const entry of entries) {
    const candidate = path.join(base, entry, "chrome-linux64", "chrome");
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error("No Chromium executable found; set CHROMIUM_PATH");
}

async function startSeededServer() {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "kgv-pw-"));
  const child = spawn(
    path.join(repoRoot, "target", "debug", "kagivault-e2e"),
    [
      "--server-bin", path.join(repoRoot, "target", "debug", "kagivault-server"),
      "--cli-bin", path.join(repoRoot, "target", "debug", "kagivault-cli"),
      "--work-dir", work,
      "--hold",
    ],
    {
      env: { ...process.env, KAGIVAULT_E2E_SECRET: "kgv-playwright-canary-3f2e1d0c9b8a" },
      stdio: ["pipe", "pipe", "pipe"],
    }
  );
  let buffer = "";
  let errBuffer = "";
  child.stderr.on("data", (d) => { errBuffer += d.toString(); });
  const base = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`E2E server did not become ready: ${errBuffer}`)), 120000);
    child.stdout.on("data", (d) => {
      buffer += d.toString();
      const match = buffer.match(/E2E READY (http:\/\/\S+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`E2E exited with ${code}: ${errBuffer}`));
    });
  });
  return { child, base, work };
}

async function screenshotPages(browser, base) {
  const loginEmail = "owner@example.test";
  const loginPassword = "Correct Horse Owner!";
  const secretKey = "42".repeat(32);

  for (const [theme, scheme] of [["light", "light"], ["dark", "dark"]]) {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      colorScheme: scheme,
    });
    await context.addInitScript((t) => {
      try { localStorage.setItem("kv-theme", t); } catch {}
    }, theme);
    const page = await context.newPage();
    await page.goto(`${base}/app/login`, { waitUntil: "networkidle" });
    await page.locator("#kv-email").waitFor({ state: "visible" });
    await page.screenshot({ path: path.join(shotsDir, `login-desktop-${theme}.png`), fullPage: true });
    await context.close();
  }

  {
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      colorScheme: "light",
      isMobile: true,
      hasTouch: true,
    });
    await context.addInitScript(() => { try { localStorage.setItem("kv-theme", "light"); } catch {} });
    const page = await context.newPage();
    await page.goto(`${base}/app/login`, { waitUntil: "networkidle" });
    await page.locator("#kv-email").waitFor({ state: "visible" });
    await page.screenshot({ path: path.join(shotsDir, "login-mobile-light.png"), fullPage: true });
    await context.close();
  }

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    colorScheme: "light",
  });
  await context.addInitScript(() => { try { localStorage.setItem("kv-theme", "light"); } catch {} });
  const page = await context.newPage();
  await page.goto(`${base}/app/vault`, { waitUntil: "networkidle" });
  await page.locator("#kv-email").fill(loginEmail);
  await page.locator("#kv-password").fill(loginPassword);
  await page.locator("#kv-secret-key").fill(secretKey);
  const cspErrors = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      cspErrors.push(msg.text());
      console.error("browser console:", msg.text());
    }
  });
  await page.locator("#kv-submit").click();
  try {
    await page.locator("#workspace-shell").waitFor({ state: "visible", timeout: 30000 });
  } catch (err) {
    const banner = await page.locator("#auth-banner").innerText().catch(() => "");
    const fieldErrors = await page.locator(".kv-error:not(.hidden)").allInnerTexts().catch(() => []);
    console.error("login failed banner:", banner, "errors:", fieldErrors);
    throw err;
  }
  if (cspErrors.length > 0) throw new Error("browser console errors: " + cspErrors.join(" | "));
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(shotsDir, "vault-desktop-light.png"), fullPage: true });

  await page.goto(`${base}/app/account`, { waitUntil: "networkidle" });
  await page.locator("#acct-banner").waitFor({ state: "attached" });
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(shotsDir, "account-desktop-light.png"), fullPage: true });

  await page.goto(`${base}/app/orgs`, { waitUntil: "networkidle" });
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(shotsDir, "orgs-desktop-light.png"), fullPage: true });
  const orgLink = page.locator("#orgs-list a").first();
  if (await orgLink.count()) {
    await orgLink.click();
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(shotsDir, "org-detail-desktop-light.png"), fullPage: true });
  }
  await context.close();

  // Desktop dark authenticated workspace.
  const dark = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    colorScheme: "dark",
  });
  await dark.addInitScript(() => { try { localStorage.setItem("kv-theme", "dark"); } catch {} });
  const dpage = await dark.newPage();
  await dpage.goto(`${base}/app/vault`, { waitUntil: "networkidle" });
  await dpage.locator("#kv-email").fill(loginEmail);
  await dpage.locator("#kv-password").fill(loginPassword);
  await dpage.locator("#kv-secret-key").fill(secretKey);
  await dpage.locator("#kv-submit").click();
  await dpage.locator("#workspace-shell").waitFor({ state: "visible", timeout: 30000 });
  await dpage.waitForTimeout(500);
  await dpage.screenshot({ path: path.join(shotsDir, "vault-desktop-dark.png"), fullPage: true });
  await dark.close();

  // Mobile authenticated workspace.
  const mobile = await browser.newContext({
    viewport: { width: 390, height: 844 },
    colorScheme: "dark",
    isMobile: true,
    hasTouch: true,
  });
  await mobile.addInitScript(() => { try { localStorage.setItem("kv-theme", "dark"); } catch {} });
  const mpage = await mobile.newPage();
  await mpage.goto(`${base}/app/vault`, { waitUntil: "networkidle" });
  await mpage.locator("#kv-email").fill(loginEmail);
  await mpage.locator("#kv-password").fill(loginPassword);
  await mpage.locator("#kv-secret-key").fill(secretKey);
  await mpage.locator("#kv-submit").click();
  await mpage.locator("#workspace-shell").waitFor({ state: "visible", timeout: 30000 });
  await mpage.waitForTimeout(500);
  await mpage.screenshot({ path: path.join(shotsDir, "vault-mobile-dark.png"), fullPage: true });
  await mobile.close();
}

async function extensionTest(browser) {
  const extDir = path.join(repoRoot, "dist", "extension", "chromium");
  if (!fs.existsSync(extDir)) {
    execFileSync(path.join(repoRoot, "scripts", "build-extension.sh"), [], { stdio: "inherit" });
  }
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "kgv-ext-"));
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: true,
    executablePath: findChromium(),
    viewport: { width: 390, height: 720 },
    args: [
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      "--no-sandbox",
    ],
  });
  try {
    let [sw] = context.serviceWorkers();
    if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 15000 });
    const extId = new URL(sw.url()).host;
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`, { waitUntil: "networkidle" });
    await popup.locator("#unlock").waitFor({ state: "visible" });
    await popup.locator("#passphrase").fill("extension-passphrase");
    await popup.locator("#unlock").click();
    await popup.locator("#vault-view").waitFor({ state: "visible" });
    await popup.locator("#item-title").fill("Example Login");
    await popup.locator("#item-origin").fill("https://example.com");
    await popup.locator("#item-username").fill("alice");
    await popup.locator("#item-password").fill("example-password");
    await popup.locator("#save-item").click();
    await popup.locator("#item-list .item").first().waitFor({ state: "visible" });
    const fillDisabled = await popup.locator("#item-list .item button.primary").first().isDisabled();
    if (!fillDisabled) {
      throw new Error("autofill was enabled on a non-matching extension page");
    }
    await popup.screenshot({ path: path.join(shotsDir, "extension-chromium-popup.png"), fullPage: true });
    // Manifest/package smoke: build all MV3 targets as well.
    execFileSync(path.join(repoRoot, "scripts", "build-extension.sh"), [], { stdio: "inherit" });
    for (const variant of ["chromium", "firefox", "safari"]) {
      const manifest = JSON.parse(
        fs.readFileSync(path.join(repoRoot, "dist", "extension", variant, "manifest.json"), "utf8")
      );
      if (manifest.manifest_version !== 3) throw new Error(`${variant} is not MV3`);
    }
  } finally {
    await context.close();
  }
}

const { child, base, work } = await startSeededServer();
let browser;
try {
  browser = await chromium.launch({
    headless: true,
    executablePath: findChromium(),
    args: ["--no-sandbox"],
  });
  await screenshotPages(browser, base);
} finally {
  if (browser) await browser.close();
}
try {
  await extensionTest(browser);
} finally {
  child.stdin.write("\n");
  child.kill("SIGTERM");
  fs.rmSync(work, { recursive: true, force: true });
}
console.log("Playwright E2E and screenshots OK");
