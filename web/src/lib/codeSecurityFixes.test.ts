// Pins projectFixCommand (codeSecurityFixes.ts), the fix typed into a
// terminal in the project (v1.50.0 review WEB-3): PowerShell on a native
// Windows daemon, a POSIX shell elsewhere, nothing while the daemon's
// operating system is not known, and a file path quoted so that it cannot
// end its string in either shell.
import { test } from "node:test";
import assert from "node:assert/strict";
import { projectFixCommand } from "./codeSecurityFixes.ts";

test("POSIX: the commands of before, with plain paths bare", () => {
  assert.equal(projectFixCommand("lockfile", "package.json", "linux"), "npm install --package-lock-only");
  assert.equal(projectFixCommand("lockfile", "web/package.json", "darwin"), "cd web && npm install --package-lock-only");
  assert.equal(projectFixCommand("lockfile", "requirements.txt", "linux"), "uv pip compile requirements.txt -o requirements.txt");
  assert.equal(
    projectFixCommand("sha_comment", ".github/workflows/ci.yml", "linux"),
    "grep -nE 'uses: [^ ]+@[0-9a-f]{40}[[:space:]]*$' .github/workflows/ci.yml",
  );
});

test("POSIX: a single quote in a path stays inside the quoted string", () => {
  assert.equal(projectFixCommand("lockfile", "a';calc;'/package.json", "linux"), "cd 'a'\\'';calc;'\\''' && npm install --package-lock-only");
});

test("POSIX: a path with a backslash gets no typed command", () => {
  assert.equal(projectFixCommand("lockfile", "a\\'/package.json", "linux"), "");
});

test("Windows: PowerShell commands, every path single-quoted", () => {
  assert.equal(projectFixCommand("lockfile", "package.json", "windows"), "npm.cmd install --package-lock-only");
  assert.equal(
    projectFixCommand("lockfile", "web/package.json", "windows"),
    "Set-Location -LiteralPath 'web'; if ($?) { npm.cmd install --package-lock-only }",
  );
  assert.equal(
    projectFixCommand("lockfile", "app\\build.gradle", "windows"),
    "Set-Location -LiteralPath 'app'; if ($?) { .\\gradlew.bat --write-verification-metadata sha256 help }",
  );
  assert.equal(projectFixCommand("lockfile", "Cargo.toml", "windows"), "cargo generate-lockfile");
  assert.equal(projectFixCommand("lockfile", "requirements.txt", "windows"), "uv pip compile 'requirements.txt' -o 'requirements.txt'");
  assert.equal(
    projectFixCommand("sha_comment", ".github\\workflows\\ci.yml", "windows"),
    "Select-String -CaseSensitive -Pattern 'uses: [^ ]+@[0-9a-f]{40}\\s*$' -LiteralPath '.github\\workflows\\ci.yml'",
  );
});

test("Windows: ASCII and typographic single quotes are doubled, $ and the backtick stay plain", () => {
  assert.equal(
    projectFixCommand("lockfile", "a';calc;'/package.json", "windows"),
    "Set-Location -LiteralPath 'a'';calc;'''; if ($?) { npm.cmd install --package-lock-only }",
  );
  assert.equal(
    projectFixCommand("lockfile", "a’;calc;‘/package.json", "windows"),
    "Set-Location -LiteralPath 'a’’;calc;‘‘'; if ($?) { npm.cmd install --package-lock-only }",
  );
  assert.equal(projectFixCommand("lockfile", "$(calc)`/package.json", "windows"), "Set-Location -LiteralPath '$(calc)`'; if ($?) { npm.cmd install --package-lock-only }");
});

test("nothing is typed while the daemon's operating system is not known", () => {
  for (const os of [null, undefined, "", "unknown"]) {
    assert.equal(projectFixCommand("lockfile", "package.json", os), "", String(os));
  }
});

test("a control character in a file name, or no file, types nothing", () => {
  assert.equal(projectFixCommand("lockfile", "a\n/package.json", "linux"), "");
  assert.equal(projectFixCommand("lockfile", "a\r/package.json", "windows"), "");
  assert.equal(projectFixCommand("lockfile", undefined, "linux"), "");
  assert.equal(projectFixCommand("lockfile", "README.md", "linux"), "");
});
