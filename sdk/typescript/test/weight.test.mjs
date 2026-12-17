// The install-weight gate (sdk/contract/collector-cases.json install_weight,
// docs/plans/plane-a-sdk-buildout/contracts/collectors.md section 7): the core
// installed alone, fresh, from its lockfile, may not grow a dependency, and
// its size may grow only by upstream patch releases. The add-on
// (sdk/typescript-apm) is measured too: the names it adds over the core must
// be on the contract's addon_allowed list, and the OpenTelemetry packages it
// shares with the core must be the very same versions (one train).
//
// Opt-in (it downloads packages): SUPERBASED_WEIGHT_TEST=1 npm run test:weight
// (scripts/ci/sdk.sh node runs it).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const sdk = join(here, "..");
const apmDir = join(sdk, "..", "typescript-apm");
const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(sdk, "..", "contract");
const FILE = join(contractDir, "collector-cases.json");
const W = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")).install_weight?.typescript : null;
const skip = (process.env.SUPERBASED_WEIGHT_TEST !== "1" && "set SUPERBASED_WEIGHT_TEST=1 (downloads packages)") || (!W && "sdk/contract is not present");

/**
 * A fresh `npm ci` of the package's own manifest and lockfile, as the
 * contract's method says. With `runtimeOnly`, the development and peer
 * entries are taken out of both first: the add-on's lockfile links the core
 * as a dev dependency (file:../typescript), which npm prepares even under
 * --omit=dev, and npm ci wants a peer in the lockfile even under
 * --omit=peer. What is left is exactly the add-on's runtime tree as its
 * lockfile resolves it (the core it needs is the app's own install).
 */
function install(src, dest, { runtimeOnly = false } = {}) {
  mkdirSync(dest, { recursive: true });
  for (const f of ["package.json", "package-lock.json"]) copyFileSync(join(src, f), join(dest, f));
  if (runtimeOnly) {
    const pkg = JSON.parse(readFileSync(join(dest, "package.json"), "utf8"));
    const lock = JSON.parse(readFileSync(join(dest, "package-lock.json"), "utf8"));
    for (const o of [pkg, lock.packages[""]]) for (const k of ["devDependencies", "peerDependencies", "peerDependenciesMeta"]) delete o[k];
    for (const [k, v] of Object.entries(lock.packages)) if (k !== "" && (v.dev || v.peer || v.link || !k.startsWith("node_modules/"))) delete lock.packages[k];
    writeFileSync(join(dest, "package.json"), JSON.stringify(pkg, null, 2));
    writeFileSync(join(dest, "package-lock.json"), JSON.stringify(lock, null, 2));
  }
  const env = { ...process.env };
  delete env.NODE_PATH;
  for (const k of Object.keys(env)) if (k.startsWith("npm_")) delete env[k];
  execFileSync("npm", ["ci", "--omit=dev", "--omit=optional", "--omit=peer", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd: dest, env, stdio: ["ignore", "inherit", "inherit"] });
  return join(dest, "node_modules");
}

/** Every package directory under node_modules, nested ones too: name -> versions. */
function packages(nm, out = new Map()) {
  if (!existsSync(nm)) return out;
  for (const e of readdirSync(nm)) {
    if (e.startsWith(".")) continue;
    const dirs = e.startsWith("@") ? readdirSync(join(nm, e)).map((s) => [`${e}/${s}`, join(nm, e, s)]) : [[e, join(nm, e)]];
    for (const [name, dir] of dirs) {
      const pj = join(dir, "package.json");
      if (!existsSync(pj)) continue;
      const v = JSON.parse(readFileSync(pj, "utf8")).version;
      out.set(name, [...(out.get(name) ?? []), v]);
      packages(join(dir, "node_modules"), out);
    }
  }
  return out;
}

/** du -sb (apparent bytes, directories included); a walk where GNU du is missing. */
function bytes(dir) {
  try {
    return Number(execFileSync("du", ["-sb", dir], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split(/\s/)[0]);
  } catch {
    let n = 0;
    const walk = (p) => {
      const st = lstatSync(p);
      n += st.size;
      if (st.isDirectory()) for (const e of readdirSync(p)) walk(join(p, e));
    };
    walk(dir);
    return n;
  }
}

/** The version the package itself resolved (its top-level copy). */
const top = (nm, name) => JSON.parse(readFileSync(join(nm, name, "package.json"), "utf8")).version;

test("install weight: the core alone, fresh from its lockfile", { skip, timeout: 600_000 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "sbo-weight-"));
  try {
    const nm = install(sdk, join(tmp, "sdk", "typescript"));
    const names = [...packages(nm).keys()].sort();
    const size = bytes(nm);
    console.log(`core: ${names.length} packages, ${size} bytes (ceiling ${W.max_count}, ${W.max_bytes})`);
    const unlisted = names.filter((n) => !W.allowed.includes(n));
    assert.deepEqual(unlisted, [], "the core grew a dependency the contract does not allow");
    assert.ok(names.length <= W.max_count, `${names.length} packages, the contract allows ${W.max_count}`);
    assert.ok(size <= W.max_bytes, `${size} bytes installed, the contract allows ${W.max_bytes}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("install weight: the add-on adds only allowed names, on the core's train", { skip, timeout: 600_000 }, () => {
  assert.ok(existsSync(join(apmDir, "package-lock.json")), `the add-on is not beside the core (${apmDir})`);
  const tmp = mkdtempSync(join(tmpdir(), "sbo-weight-apm-"));
  try {
    const coreNm = install(sdk, join(tmp, "core"));
    const apmNm = install(apmDir, join(tmp, "apm"), { runtimeOnly: true });
    const core = packages(coreNm);
    const addon = packages(apmNm);
    const extra = [...addon.keys()].filter((n) => !core.has(n)).sort();
    console.log(`add-on: adds ${extra.length} names over the core: ${extra.join(", ")}`);
    const unlisted = extra.filter((n) => !W.addon_allowed.includes(n));
    assert.deepEqual(unlisted, [], "the add-on adds a name the contract does not allow");
    assert.ok(!addon.has("@superbased/sdk"), "the core is a peer of the add-on, never installed by it");

    // One train: every OpenTelemetry package both install is the same version.
    for (const name of [...addon.keys()].filter((n) => n.startsWith("@opentelemetry/") && core.has(n))) {
      assert.equal(top(apmNm, name), top(coreNm, name), `${name}: the add-on and the core resolve different versions`);
    }
    assert.equal(top(apmNm, "@opentelemetry/instrumentation-runtime-node"), "0.36.1", W.addon_rule);
    assert.match(top(apmNm, "@opentelemetry/core"), /^2\./, W.addon_rule);
    for (const n of ["@opentelemetry/sdk-logs", "@opentelemetry/otlp-transformer", "@opentelemetry/instrumentation"]) {
      assert.match(top(apmNm, n), /^0\.223\./, `${n}: ${W.addon_rule}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
