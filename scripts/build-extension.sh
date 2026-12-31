#!/usr/bin/env bash
# Builds MV3 extension packages for Chrome/Edge/Brave, Firefox, and Safari.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
src="crates/extension/assets"
base="crates/extension/manifest.json"
out="${1:-$root/dist/extension}"
rm -rf "$out"
mkdir -p "$out/chromium" "$out/firefox" "$out/safari"

copy_assets() {
  local dest="$1"
  cp "$src/popup.html" "$src/popup.css" "$src/popup.js" "$src/background.js" "$dest/"
}

copy_assets "$out/chromium"
copy_assets "$out/firefox"
copy_assets "$out/safari"

# Chromium family (Chrome, Edge, Brave) and Safari use the service worker form.
node - "$base" "$out/chromium/manifest.json" "$out/safari/manifest.json" <<'NODE'
const fs = require("fs");
const [, , basePath, chromiumPath, safariPath] = process.argv;
const manifest = JSON.parse(fs.readFileSync(basePath, "utf8"));
manifest.manifest_version = 3;
manifest.permissions = ["activeTab", "storage", "scripting"];
manifest.background = { service_worker: "background.js" };
manifest.action = { default_popup: "popup.html", default_title: "Kagivault" };
manifest.content_security_policy = {
  extension_pages: "script-src 'self'; object-src 'self'",
};
delete manifest.browser_specific_settings;
fs.writeFileSync(chromiumPath, JSON.stringify(manifest, null, 2) + "\n");
const safari = { ...manifest, browser_specific_settings: { safari: { strict_min_version: "16.4" } } };
fs.writeFileSync(safariPath, JSON.stringify(safari, null, 2) + "\n");
NODE

# Firefox MV3 uses background.scripts rather than a service worker.
node - "$base" "$out/firefox/manifest.json" <<'NODE'
const fs = require("fs");
const [, , basePath, firefoxPath] = process.argv;
const manifest = JSON.parse(fs.readFileSync(basePath, "utf8"));
manifest.manifest_version = 3;
manifest.permissions = ["activeTab", "storage", "scripting"];
manifest.background = { scripts: ["background.js"] };
manifest.action = { default_popup: "popup.html", default_title: "Kagivault" };
manifest.content_security_policy = {
  extension_pages: "script-src 'self'; object-src 'self'",
};
manifest.browser_specific_settings = {
  gecko: { id: "agent@kagivault.local", strict_min_version: "115.0" },
};
fs.writeFileSync(firefoxPath, JSON.stringify(manifest, null, 2) + "\n");
NODE
echo "extension packages written to $out"
