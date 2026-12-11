import { test } from "node:test";
import assert from "node:assert/strict";
import { copyName, formOf, needsReload, pickerChoice, refusalOf, saveBody, setupOf, setupWords, type Profile } from "./sandholdProfiles.ts";

const tools: Profile = {
  name: "tools",
  about: "CI",
  shared: false,
  version: 2,
  etag: '"2"',
  setup: {
    isolation: "sealed",
    trust: "generated",
    network: { allow: ["deb.debian.org", "pypi.org"] },
    packages: ["jq"],
    secrets: ["GH_TOKEN"],
    size: { cpu: "500m", memory: "512Mi" },
    workdir: "/workspace/app",
    env: { MODE: "ci" },
    init: "echo ready",
  },
};

test("a profile in one line", () => {
  assert.equal(
    setupWords(tools.setup),
    "Sealed · reaches deb.debian.org, pypi.org · packages jq · secrets GH_TOKEN · size 500m CPU, 512Mi memory · starts in /workspace/app · 1 variable · runs a setup command",
  );
  assert.equal(setupWords({}), "the account's isolation · network none");
});

test("the editor round-trips a profile and keeps what it does not show", () => {
  const f = formOf(tools);
  assert.equal(f.network, "limited");
  assert.equal(f.env, "MODE=ci");
  const { setup, problem } = setupOf(f, tools.setup);
  assert.equal(problem, undefined);
  assert.deepEqual(setup, tools.setup);
  assert.equal(JSON.parse(saveBody(f, setup!, '"2"')).etag, '"2"');
});

test("the editor refuses what the node would", () => {
  assert.match(setupOf({ ...formOf(tools), name: "Bad Name" }).problem ?? "", /lowercase/);
  assert.match(setupOf({ ...formOf(tools), hosts: " " }).problem ?? "", /at least one host/);
  assert.match(setupOf({ ...formOf(tools), env: "NOEQUALS" }).problem ?? "", /NAME=value/);
  assert.match(setupOf({ ...formOf(tools), minutes: "1.5" }).problem ?? "", /whole number/);
  assert.deepEqual(setupOf({ ...formOf(null), name: "x", network: "open" }).setup, { network: { open: true } });
});

test("refusals, reload and names", () => {
  const r = refusalOf({ body: '{"error":"changed","fix":"reload it","code":"profile_changed"}' });
  assert.deepEqual(r, { error: "changed", fix: "reload it", code: "profile_changed" });
  assert.equal(needsReload(r), true);
  assert.equal(needsReload(refusalOf({ body: '{"error":"x","code":"profile_exists"}' })), false);
  assert.equal(refusalOf(new Error("boom")).error, "boom");
  assert.equal(copyName("tools", ["tools-copy"]), "tools-copy2");
  assert.equal(pickerChoice({ profiles: [tools], default: "tools" }), "tools");
  assert.equal(pickerChoice({ profiles: [], default: "tools" }), "");
});

test("derivedOf: the profile's hosts plus its bound secrets', plain and missing named", async () => {
  const { derivedOf, networkWords, secretWords, toggleSecret } = await import("./sandholdProfiles.ts");
  const secrets = [
    { name: "GH_TOKEN", hosts: ["github.com", "api.github.com"], bound: true },
    { name: "NOTE", hosts: [], bound: false },
  ];
  const f = { ...formOf(tools), network: "limited" as const, hosts: "pypi.org", secrets: "GH_TOKEN NOTE GONE" };
  const d = derivedOf(f, secrets);
  assert.equal(d.mode, "limited");
  assert.deepEqual(d.allow, ["pypi.org", "github.com", "api.github.com"]);
  assert.deepEqual(d.fromSecrets, { GH_TOKEN: ["github.com", "api.github.com"] });
  assert.deepEqual(d.plain, ["NOTE"]);
  assert.deepEqual(d.missing, ["GONE"]);
  assert.match(networkWords(d), /pypi\.org, github\.com, api\.github\.com \(its secrets add GH_TOKEN → github\.com, api\.github\.com\)/);
  // No hosts of its own: the secret's hosts alone make it limited.
  const only = derivedOf({ ...f, network: "none" as const, hosts: "", secrets: "GH_TOKEN" }, secrets);
  assert.equal(only.mode, "limited");
  assert.deepEqual(only.allow, ["github.com", "api.github.com"]);
  assert.equal(derivedOf({ ...f, network: "none" as const, hosts: "", secrets: "NOTE" }, secrets).mode, "none");
  assert.match(secretWords(secrets[0]), /bound to github\.com/);
  assert.match(secretWords(secrets[1]), /plain value/);
  assert.match(secretWords({ missing: true }), /missing/);
  assert.equal(toggleSecret("A B", "C", true), "A B C");
  assert.equal(toggleSecret("A B C", "B", false), "A C");
  assert.equal(toggleSecret("A", "A", true), "A");
});

test("the Secrets editor: write-only value, hosts or plain, checked as the daemon does", async () => {
  const { secretFormOf, secretSaveOf, SANDHOLD_BACKEND } = await import("./sandholdProfiles.ts");
  assert.equal(SANDHOLD_BACKEND, "sandhold");
  // Setting a secret again starts on its hosts, never a value.
  const again = secretFormOf({ name: "GH_TOKEN", hosts: ["github.com"], bound: true });
  assert.deepEqual(again, { name: "GH_TOKEN", value: "", hosts: "github.com", plain: false });
  assert.equal(secretFormOf({ name: "NOTE", hosts: [], bound: false }).plain, true);
  assert.match(secretSaveOf(again).problem ?? "", /Type the value/);
  assert.match(secretSaveOf({ ...again, name: "9bad" }).problem ?? "", /letters, digits/);
  assert.match(secretSaveOf({ ...again, value: "v4lue", hosts: " " }).problem ?? "", /which hosts GH_TOKEN/);
  // A value under 4 bytes is refused, as the daemon does.
  assert.match(secretSaveOf({ ...again, value: "abc" }).problem ?? "", /under 4 bytes/);
  const bound = secretSaveOf({ ...again, value: "s3cret-value", hosts: "GitHub.com api.github.com" });
  assert.equal(bound.problem, undefined);
  assert.deepEqual(JSON.parse(bound.body!), { value: "s3cret-value", hosts: ["github.com", "api.github.com"], plain: false });
  // Plain sends no hosts, whatever the hosts box still holds.
  assert.deepEqual(JSON.parse(secretSaveOf({ ...again, value: "xyzw", plain: true }).body!), { value: "xyzw", hosts: [], plain: true });
});
