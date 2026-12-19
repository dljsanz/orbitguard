#!/usr/bin/env node
/**
 * Builds the zero-backend GitHub Pages static web application into `docs/`:
 *   - docs/index.html
 *   - docs/demo.html      (standalone inline video player page)
 *   - docs/app.js         (bundled browser ESM with @stellar/stellar-sdk + @stellar/freighter-api)
 *   - docs/data/*.json    (live verified Testnet manifests & E2E proof artifacts)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DOCS_DIR = path.join(ROOT, "docs");
const DATA_DIR = path.join(DOCS_DIR, "data");

fs.mkdirSync(DATA_DIR, { recursive: true });

await build({
  entryPoints: [path.join(ROOT, "web/main.ts")],
  outfile: path.join(DOCS_DIR, "app.js"),
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["es2022"],
  minify: true,
  sourcemap: false,
  define: {
    "process.env.NODE_ENV": '"production"',
    global: "globalThis",
  },
});

fs.copyFileSync(path.join(ROOT, "web/index.html"), path.join(DOCS_DIR, "index.html"));
if (fs.existsSync(path.join(ROOT, "web/demo.html"))) {
  fs.copyFileSync(path.join(ROOT, "web/demo.html"), path.join(DOCS_DIR, "demo.html"));
}

const dataFiles = [
  "testnet.json",
  "latest-e2e-report.json",
  "native-xlm-sac-proof.json",
  "dusd-agent-proof.json",
];
for (const file of dataFiles) {
  const src = path.join(ROOT, "deployments", file);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(DATA_DIR, file));
  }
}

const bundleKb = (fs.statSync(path.join(DOCS_DIR, "app.js")).size / 1024).toFixed(1);
console.log(`Built GitHub Pages static app -> docs/ (app.js: ${bundleKb} KB)`);
