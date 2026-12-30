import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const links = [
  ["standards", "Standards", "https://spacedatastandards.org/"],
  ["flatbuffers", "FlatBuffers", "https://digitalarsenal.github.io/flatbuffers/"],
  ["flatsql", "FlatSQL", "https://digitalarsenal.github.io/flatsql/"],
  ["sdn", "SDN", "https://spacedatanetwork.org/"],
  ["module-sdk", "Module SDK", "https://digitalarsenal.github.io/space-data-module-sdk/"],
  ["hd-wallet", "HD Wallet", "https://digitalarsenal.github.io/hd-wallet-wasm/"],
  ["sdn-ap", "SDN-AP", "https://digitalarsenal.github.io/sdn-ap/"],
  ["incentives", "Incentives", "https://digitalarsenal.github.io/sdn-incentives/"],
];

const headerTokens = [
  ["--sdn-stack-header-height", "52px"],
  ["--sdn-stack-header-brand-size", "15px"],
  ["--sdn-stack-header-link-size", "14px"],
  ["--sdn-stack-header-action-size", "13px"],
  ["--sdn-stack-header-mobile-link-size", "16px"],
];

// The site is served from https://digitalarsenal.github.io/flatbuffers/, so its vendored assets are root-absolute under it;
// the sources are in public/, which the build copies into dist/.
const SITE_PREFIX = "/flatbuffers/";
const START_MARKER = "<!-- SDN_CONSUMER_ASSETS_START -->";
const END_MARKER = "<!-- SDN_CONSUMER_ASSETS_END -->";
const approvedRelease = Object.freeze({
  publicStyleUrl: "/flatbuffers/assets/vendor/hd-wallet-ui/2.2.1/sdn-wallet-public-client.c3f68d1cfd88478f10d836a5e829d1dfc6a10157972cf0f7d4d319d0636f2cc4.css",
  publicStyleIntegrity: "sha384-fICuhN4I9xqOK1F5vGGzl26opuO+xQIvTZXMSV76lWTBiQ6AfzztMGLLDw8yRT8i",
  publicScriptUrl: "/flatbuffers/assets/vendor/hd-wallet-ui/2.2.1/sdn-wallet-public-client.9ab041131df957fcb6ef7e3d87bf9d19fe313bc5d7f1e53337752faf0ba354da.js",
  publicScriptIntegrity: "sha384-FNcHq8FI7eBz2YUhfO3jNfmdObbCXmfg4ugmBEHzXW/KBpbUdJXqIzpn30OWJBuB",
  navScriptUrl: "/flatbuffers/assets/vendor/sdn-stack-nav/1.4.0/sdn-stack-nav.86357abe5879903bf4dd2df646c8da75ea0145cbadd7e94f435ddc093069dfa4.js",
  navScriptIntegrity: "sha384-S5weNtA5seUU5U8ePpteOOBzXFM+s27yMuOycXJUS2+yZQgX3igyXorxkFf5gr5h",
  navStyleUrl: "/flatbuffers/assets/vendor/sdn-stack-nav/1.4.0/sdn-stack-nav.36a36359ce18322185e9ff179f88175bab67d5ad84a14d9c08a54f2ff27267e7.css",
  navStyleIntegrity: "sha384-c4M8Fg+kYaeOYYtJVr7jJsde24IhSWkWaRyAOHEZU9jozhRck089aw+mnHwxymds",
  registrySha256: "63784143e2ad8e2542d22148ff4a0a4da7a10f4b3f9909ae91a20dc0f60db06b",
  callbackHelperUrl: "/flatbuffers/assets/vendor/hd-wallet-ui/2.2.1/sdn-wallet-callback.0f2dee485c8f0d7afe5f70b4b42093a382c92d32af551bd71b41733336091c7a.js",
  callbackHelperIntegrity: "sha384-UZG2zFMk46nuXFtMDyh5Rgfsai9CJXgmqvWILzXVbKJfdbSvg+7GRavCRgLXL5xy",
});

const args = process.argv.slice(2);
const assetIndex = args.indexOf("--asset");
const assetPath = assetIndex === -1 ? null : args[assetIndex + 1];
const filteredArgs = assetIndex === -1 ? args : args.slice(0, assetIndex);
const [active, ...contentPaths] = filteredArgs;

if (!active || contentPaths.length === 0) {
  throw new Error("Usage: node scripts/check-sdn-stack-nav.mjs <active> <content...> [--asset <path>]");
}

function read(path) {
  return readFileSync(path, "utf8");
}

function assertContains(content, expected, path) {
  if (!content.includes(expected)) {
    throw new Error(`${path} is missing ${expected}`);
  }
}

function renderApprovedRegion(clientId, callbackUri) {
  return [
    START_MARKER,
    `<link rel="stylesheet" href="${approvedRelease.publicStyleUrl}" integrity="${approvedRelease.publicStyleIntegrity}" crossorigin="anonymous">`,
    `<script defer src="${approvedRelease.publicScriptUrl}" integrity="${approvedRelease.publicScriptIntegrity}" crossorigin="anonymous" data-sdn-wallet-public-client="v1"></script>`,
    `<script defer src="${approvedRelease.navScriptUrl}" integrity="${approvedRelease.navScriptIntegrity}" crossorigin="anonymous" data-nav-style-url="${approvedRelease.navStyleUrl}" data-nav-style-integrity="${approvedRelease.navStyleIntegrity}" data-wallet-client-url="${approvedRelease.publicScriptUrl}" data-wallet-client-integrity="${approvedRelease.publicScriptIntegrity}" data-wallet-style-url="${approvedRelease.publicStyleUrl}" data-wallet-style-integrity="${approvedRelease.publicStyleIntegrity}" data-wallet-client-id="${clientId}" data-wallet-callback-uri="${callbackUri}" data-wallet-registry-sha256="${approvedRelease.registrySha256}"></script>`,
    END_MARKER,
  ].join("\n");
}

function renderApprovedCallback() {
  return `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'none'; connect-src 'none'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"><title>Completing wallet connection</title></head><body><p>Completing wallet connection</p><script src="${approvedRelease.callbackHelperUrl}" integrity="${approvedRelease.callbackHelperIntegrity}" crossorigin="anonymous" data-callback-identity="sdn.wallet.callback.v1"></script></body></html>\n`;
}

function assertApprovedRegion(content, path, clientId, callbackUri) {
  if (content.split(START_MARKER).length !== 2 || content.split(END_MARKER).length !== 2) {
    throw new Error(`${path} requires one immutable consumer asset marker pair`);
  }
  const start = content.indexOf(START_MARKER);
  const end = content.indexOf(END_MARKER, start);
  const actual = content.slice(start, end + END_MARKER.length);
  if (actual !== renderApprovedRegion(clientId, callbackUri)) {
    throw new Error(`${path} consumer assets differ from the reviewed release`);
  }
}

function checkContent(path) {
  const content = read(path);
  if (content.includes("--sdn-stack-nav-height")) {
    throw new Error(`${path} must not reserve top header space for the SDN Stack nav`);
  }
  if (content.includes("Space Stack")) {
    throw new Error(`${path} must use SDN Stack, not Space Stack`);
  }
  return content;
}

const contents = contentPaths.map((path) => [path, checkContent(path)]);

if (!contents.some(([, content]) => /sdn-stack-nav(?:\.[0-9a-f]{64})?\.js/u.test(content))) {
  throw new Error("Expected a page shell to load an SDN Stack nav script");
}

if (!contents.some(([, content]) => content.includes("<sdn-stack-nav"))) {
  throw new Error("Expected a page shell to render <sdn-stack-nav>");
}

if (!contents.some(([, content]) => content.includes(`active="${active}"`))) {
  throw new Error(`Expected an sdn-stack-nav element with active="${active}"`);
}

if (!contents.some(([, content]) => content.includes('href="#stack"'))) {
  throw new Error("Expected a header Stack link pointing to #stack");
}

if (!contents.some(([, content]) => content.includes('id="stack"'))) {
  throw new Error("Expected a local #stack section");
}

for (const [name, value] of headerTokens) {
  const declaration = `${name}: ${value}`;
  if (!contents.some(([, content]) => content.includes(declaration))) {
    throw new Error(`Expected shared header token ${declaration}`);
  }
}

if (!contents.some(([, content]) => content.includes("height: var(--sdn-stack-header-height, 52px)"))) {
  throw new Error("Expected header height to use --sdn-stack-header-height");
}

if (!contents.some(([, content]) => content.includes("font-size: var(--sdn-stack-header-link-size, 14px)"))) {
  throw new Error("Expected desktop header links to use --sdn-stack-header-link-size");
}

if (assetPath) {
  const asset = read(assetPath);
  assertContains(asset, "SDN Stack", assetPath);
  assertContains(asset, "customElements.define(\"sdn-stack-nav\"", assetPath);
  assertContains(asset, "--sdn-stack-footer-height", assetPath);
  assertContains(asset, "bottom: 0", assetPath);
  if (asset.includes("top: 0")) {
    throw new Error(`${assetPath} must render as a fixed footer, not a top bar`);
  }
  if (asset.includes("--sdn-stack-nav-height")) {
    throw new Error(`${assetPath} must not publish a top nav offset variable`);
  }
  for (const [, label, href] of links) {
    assertContains(asset, label, assetPath);
    assertContains(asset, href, assetPath);
  }
  if (asset.includes("Space Stack")) {
    throw new Error(`${assetPath} must use SDN Stack, not Space Stack`);
  }
}

const clientId = "sdn-flatbuffers-pages-v1";
const callbackUri = "https://digitalarsenal.github.io/flatbuffers/wallet-callback.html";
const sourceHtml = read("index.html");
const builtHtml = read("dist/index.html");
assertApprovedRegion(sourceHtml, "index.html", clientId, callbackUri);
assertApprovedRegion(builtHtml, "dist/index.html", clientId, callbackUri);

for (const [path, content] of [["index.html", sourceHtml], ["dist/index.html", builtHtml]]) {
  if (content.includes("https://spacedatastandards.org/sdn-stack-nav.js")) {
    throw new Error(`${path} loads the mutable SDN Stack nav URL`);
  }
  if (content.includes("consumer-assets.v1.json")) {
    throw new Error(`${path} requests the consumer manifest at runtime`);
  }
}

const callbackPath = resolve("dist/wallet-callback.html");
let callback = "";
try {
  callback = read(callbackPath);
} catch {
  throw new Error("Missing built FlatBuffers wallet callback");
}
if (callback !== renderApprovedCallback()) {
  throw new Error(`${callbackPath} differs from the reviewed callback release`);
}

const sourceVideoRoot = resolve("videos");
const builtVideoRoot = resolve("dist/videos");
const sourceVideos = readdirSync(sourceVideoRoot).filter((name) => name.endsWith(".mp4")).sort();
let builtVideos = [];
try {
  builtVideos = readdirSync(builtVideoRoot).filter((name) => name.endsWith(".mp4")).sort();
} catch {
  throw new Error("Missing built FlatBuffers background videos");
}
if (sourceVideos.length === 0 || JSON.stringify(builtVideos) !== JSON.stringify(sourceVideos)) {
  throw new Error("Built FlatBuffers background video inventory differs from source");
}
for (const name of sourceVideos) {
  if (!readFileSync(resolve(sourceVideoRoot, name)).equals(readFileSync(resolve(builtVideoRoot, name)))) {
    throw new Error(`Built FlatBuffers background video differs from source: ${name}`);
  }
}

const workflowPath = resolve("../../.github/workflows/docs.yml");
const workflow = read(workflowPath);
const materializerInvocations = workflow.match(/node wasm\/docs\/scripts\/materialize-pages\.mjs[\s\\\n-]*(?:--source|--destination|--check)[\s\S]*?(?=\n\s*(?:#|mkdir|if|node|$))/gu) ?? [];
assertContains(workflow, "node wasm/docs/scripts/materialize-pages.mjs", workflowPath);
assertContains(workflow, "--source wasm/docs/dist", workflowPath);
assertContains(workflow, "--destination docs", workflowPath);
assertContains(workflow, "--check", workflowPath);
if (materializerInvocations.length < 1) {
  throw new Error(`${workflowPath} must materialize the complete reviewed dist tree through the reviewed script`);
}

// The vendored bytes: every pinned asset must be in public/ and in dist/ under its URL, its sha256 the one in its name
// and its sha384 the pinned integrity; and no page may name the asset host the owner ruled out.
for (const [url, integrity] of [
  [approvedRelease.publicStyleUrl, approvedRelease.publicStyleIntegrity],
  [approvedRelease.publicScriptUrl, approvedRelease.publicScriptIntegrity],
  [approvedRelease.navScriptUrl, approvedRelease.navScriptIntegrity],
  [approvedRelease.navStyleUrl, approvedRelease.navStyleIntegrity],
  [approvedRelease.callbackHelperUrl, approvedRelease.callbackHelperIntegrity],
]) {
  if (!url.startsWith(SITE_PREFIX)) throw new Error(`${url} is not vendored under ${SITE_PREFIX}`);
  for (const root of ["public", "dist"]) {
    const file = resolve(root, url.slice(SITE_PREFIX.length));
    let bytes;
    try {
      bytes = readFileSync(file);
    } catch {
      throw new Error(`Missing vendored asset ${file}`);
    }
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (!url.includes(`.${sha256}.`)) throw new Error(`${file} sha256 ${sha256} differs from its name`);
    if (`sha384-${createHash("sha384").update(bytes).digest("base64")}` !== integrity) throw new Error(`${file} differs from its pinned integrity`);
  }
}
for (const [path, content] of [["index.html", sourceHtml], ["dist/index.html", builtHtml], [callbackPath, callback]]) {
  if (content.includes("static.spacedatanetwork.org")) throw new Error(`${path} names static.spacedatanetwork.org`);
}

// Zero backward compatibility: the pinned nav release is the only one vendored, in public/ and in dist/.
const navVersion = approvedRelease.navScriptUrl.split("/").at(-2);
for (const root of ["public", "dist"]) {
  const navVendorRoot = resolve(root, "assets/vendor/sdn-stack-nav");
  const vendoredVersions = readdirSync(navVendorRoot);
  if (vendoredVersions.length !== 1 || vendoredVersions[0] !== navVersion) {
    throw new Error(`${navVendorRoot} must hold only ${navVersion} (found ${vendoredVersions.join(", ") || "nothing"})`);
  }
}

const packageDocument = JSON.parse(read("package.json"));
for (const dependency of ["hd-wallet-ui", "hd-wallet-wasm"]) {
  if (packageDocument.dependencies?.[dependency] || packageDocument.devDependencies?.[dependency]) {
    throw new Error(`FlatBuffers must not bundle ${dependency}`);
  }
}
