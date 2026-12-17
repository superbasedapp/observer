// Dual build: ESM to dist/esm, CommonJS to dist/cjs (with a package.json that
// marks the directory CommonJS, since the package itself is "type": "module").
// The same build as @superbased/sdk's (sdk/typescript/scripts/build.mjs).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
// The compiler and the Node types: this package's own node_modules, else the
// build tools scripts/prepare.mjs fetched (npm skips a linked folder's
// devDependencies).
const tools = join(root, "node_modules", ".superbased-build");
const own = existsSync(join(root, "node_modules", "typescript", "package.json"));
const tsc = createRequire(join(own ? root : tools, "package.json")).resolve("typescript/bin/tsc");
const typeRoots = existsSync(join(root, "node_modules", "@types", "node")) ? [] : ["--typeRoots", join(tools, "node_modules", "@types")];
rmSync(join(root, "dist"), { recursive: true, force: true });
for (const cfg of ["tsconfig.json", "tsconfig.cjs.json"]) {
  execFileSync(process.execPath, [tsc, "-p", join(root, cfg), ...typeRoots], { stdio: "inherit", cwd: root });
}
mkdirSync(join(root, "dist", "cjs"), { recursive: true });
writeFileSync(join(root, "dist", "cjs", "package.json"), JSON.stringify({ type: "commonjs" }) + "\n");
