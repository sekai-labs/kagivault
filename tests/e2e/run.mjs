import { chromium } from "playwright-core";
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const repoRoot = path.resolve(new URL("../..", import.meta.url).pathname);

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

async function browserFlow(browser, base) {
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
    if (theme === "light") {
      await page.locator("#tab-register").click();
      await page.locator("#register-fields").waitFor({ state: "visible" });
      await page.locator("#tab-login").click();
      await page.locator("#register-fields").waitFor({ state: "hidden" });
    }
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

  // Vault CRUD + Live TOTP code verification
  await page.locator("#item-new").click();
  await page.locator("#item-title").fill("Production DB");
  await page.locator("#item-username").fill("dbadmin");
  await page.locator("#item-password").fill("SuperSecretPass!2027");
  await page.locator("#item-url").fill("https://db.internal.local");
  await page.locator("#item-totp").fill("JBSWY3DPEHPK3PXP");
  await page.locator("#kv-save-item").click();
  await page.locator("#detail-title").waitFor({ state: "visible", timeout: 15000 });
  await page.locator("#detail-totp-code").waitFor({ state: "visible", timeout: 10000 });
  const totpText = await page.locator("#detail-totp-code").innerText();
  if (!/^\d{3}\s\d{3}$/.test(totpText.trim())) {
    throw new Error(`Expected 6-digit TOTP code, got: ${totpText}`);
  }

  // Edit item & Lock/Unlock screen check
  await page.locator("#detail-edit").click();
  await page.locator("#kv-save-item").waitFor({ state: "visible" });
  await page.locator("#kv-lock").click();
  await page.locator("#unlock-shell").waitFor({ state: "visible", timeout: 10000 });

  await page.goto(`${base}/app/account`, { waitUntil: "networkidle" });
  await page.locator("#acct-banner").waitFor({ state: "attached" });
  await page.locator("#acct-enroll-start").click();
  await page.locator("#acct-enroll-result").waitFor({ state: "visible", timeout: 10000 });
  await page.waitForTimeout(300);

  await page.goto(`${base}/app/orgs`, { waitUntil: "networkidle" });
  await page.waitForTimeout(500);
  await page.locator("#org-create-name").fill("Staging Ops");
  await page.locator("#org-create-submit").click();
  await page.locator("#org-create-result").waitFor({ state: "visible", timeout: 10000 });
  const orgLink = page.locator("#orgs-list a").first();
  if (await orgLink.count()) {
    await orgLink.click();
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(500);

    // Tab 1: Members & Groups (create group + add member via picker)
    await page.locator("#org-group-name").fill("Platform Ops");
    await page.locator("#org-group-submit").click();
    await page.waitForTimeout(600);
    await page.locator("#org-group-member-submit").click();
    await page.waitForTimeout(600);

    // Tab 2: Collections (create collection + set permission via picker)
    await page.locator("#org-tab-collections").click();
    await page.locator("#org-panel-collections").waitFor({ state: "visible" });
    await page.locator("#org-collection-name").fill("Shared Infra");
    await page.locator("#org-collection-submit").click();
    await page.waitForTimeout(600);
    await page.locator("#org-access-submit").click();
    await page.waitForTimeout(600);

    // Tab 3: Secrets (project, environment, CLI snippet)
    await page.locator("#org-tab-secrets").click();
    await page.locator("#org-panel-secrets").waitFor({ state: "visible" });
    await page.locator("#org-project-name").fill("billing-api");
    await page.locator("#org-project-submit").click();
    await page.waitForTimeout(600);
    await page.locator("#org-env-name").fill("production");
    await page.locator("#org-env-submit").click();
    await page.waitForTimeout(600);
    await page.locator("#org-cli-snippet").waitFor({ state: "visible", timeout: 10000 });

    // Tab 4: Machines & Tokens
    await page.locator("#org-tab-machines").click();
    await page.locator("#org-panel-machines").waitFor({ state: "visible" });
    await page.locator("#org-machine-name").fill("ci-runner");
    await page.locator("#org-machine-submit").click();
    await page.waitForTimeout(600);
    await page.locator("#org-token-submit").click();
    await page.locator("#org-machine-token-result").waitFor({ state: "visible", timeout: 10000 });

    // Tab 5: Certificates
    await page.locator("#org-tab-certificates").click();
    await page.locator("#org-panel-certificates").waitFor({ state: "visible" });
    await page.waitForTimeout(400);

    // Tab 6: Policies & Offboard
    await page.locator("#org-tab-policies").click();
    await page.locator("#org-panel-policies").waitFor({ state: "visible" });
    await page.locator("#org-policy-kind").selectOption("disable_personal_export");
    await page.locator("#org-policy-submit").click();
    await page.waitForTimeout(600);

    // Tab 7: Audit Events
    await page.locator("#org-tab-audit").click();
    await page.locator("#org-panel-audit").waitFor({ state: "visible" });
    await page.waitForTimeout(400);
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
  await mobile.close();
}

async function extensionTest(base) {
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
    await popup.locator("#server-url").fill(base);
    await popup.locator("#server-check").click();
    await popup.waitForFunction(() => document.getElementById("sync-status")?.textContent?.includes("Connected"));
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
  await browserFlow(browser, base);
} finally {
  if (browser) await browser.close();
}
try {
  await extensionTest(base);
} finally {
  child.stdin.write("\n");
  child.kill("SIGTERM");
  fs.rmSync(work, { recursive: true, force: true });
}
console.log("Playwright E2E OK");
