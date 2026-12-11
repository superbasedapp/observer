// sandholdProfiles.ts is the pure half of the Profiles section of Terminals >
// Sandboxes and of the New Terminal dialog's profile picker
// (components/SandholdProfiles.tsx, components/SandholdProfilePicker.tsx).
// SandHold keeps the profiles (decision 2026-12-01); the daemon's routes
// (cmd/observer/sandbox_sandhold_profiles_routes.go) reach them over this
// machine's connection. Here: the shapes, the one-line words, the editor's
// form <-> setup mapping, and reading a refusal. No fetching here.

export const PROFILES_BASE = "/api/terminal/sandbox/sandhold/profiles";

export type ProfileSize = { cpu?: string; memory?: string; disk?: string };

export type ProfileSetup = {
  image?: string;
  isolation?: string;
  trust?: string;
  network?: { allow?: string[]; open?: boolean };
  timeoutSeconds?: number;
  workspace?: boolean;
  secrets?: string[];
  init?: string;
  packages?: string[];
  size?: ProfileSize;
  workdir?: string;
  env?: Record<string, string>;
};

/** An org secret as the node shows it: never a value (SandHold 2026-12-02). */
export type Secret = { name: string; hosts: string[]; bound: boolean; updatedAt?: string; updatedBy?: string };

/** A secret a profile links, with its hosts and bound state. */
export type SecretLink = { name: string; hosts: string[]; bound: boolean; missing?: boolean };

/** The network a sandbox from a profile gets: its own hosts plus its bound secrets'. */
export type ProfileNetwork = { mode: string; allow: string[]; fromProfile: string[]; fromSecrets: Record<string, string[]>; open?: boolean };

export const SECRETS_PATH = "/api/terminal/sandbox/sandhold/secrets";

export type SecretsReply = { node?: string; secrets: Secret[] };

export const PLAIN_SECRET_WARNING =
  "A sandbox started with a plain secret sees its real value: any code in it can read, print or send it. Bind it to the hosts it is for (in Secrets below, the SandHold portal's Secrets page, or observer sandbox secrets set NAME --host ...) and the sandbox sees only a placeholder.";

/** SANDHOLD_BACKEND is the SandHold node row's backend id (sandboxbackend.BackendSandHold). */
export const SANDHOLD_BACKEND = "sandhold";

export type Profile = {
  name: string;
  /** From a node with secret hosts (2026-12-02); absent from older nodes. */
  secretLinks?: SecretLink[];
  network?: ProfileNetwork;
  warnings?: string[];
  startNote?: string;
  about?: string;
  owner?: string;
  shared?: boolean;
  scope?: string;
  mine?: boolean;
  version?: number;
  etag?: string;
  setup: ProfileSetup;
  command?: string;
  updatedAt?: string;
};

export type ProfilesReply = { node?: string; profiles: Profile[]; default?: string };

/** A profile's name, as the node allows it. */
export const PROFILE_NAME = /^[a-z0-9][a-z0-9-]{0,39}$/;

const TIER_TITLE: Record<string, string> = { shared: "Shared", shielded: "Shielded", sealed: "Sealed", vault: "Vault" };

/** tierTitle is the node's tier word as a title ("" stays "the account's isolation"). */
export function tierTitle(t: string | undefined): string {
  if (!t) return "the account's isolation";
  return TIER_TITLE[t] ?? t.charAt(0).toUpperCase() + t.slice(1);
}

/** setupWords says what a profile sets up in one line. */
export function setupWords(s: ProfileSetup): string {
  const parts = [tierTitle(s.isolation)];
  if (s.network?.open) parts.push("network open");
  else if (s.network?.allow?.length) parts.push(`reaches ${s.network.allow.join(", ")}`);
  else parts.push("network none");
  if (s.timeoutSeconds) parts.push(`lives ${Math.round(s.timeoutSeconds / 60)} min`);
  if (s.image) parts.push(`image ${s.image}`);
  if (s.packages?.length) parts.push(`packages ${s.packages.join(", ")}`);
  if (s.secrets?.length) parts.push(`secrets ${s.secrets.join(", ")}`);
  const z = s.size;
  if (z && (z.cpu || z.memory || z.disk)) {
    parts.push(
      "size " +
        [z.cpu ? `${z.cpu} CPU` : "", z.memory ? `${z.memory} memory` : "", z.disk ? `${z.disk} disk` : ""].filter(Boolean).join(", "),
    );
  }
  if (s.workdir) parts.push(`starts in ${s.workdir}`);
  const n = Object.keys(s.env ?? {}).length;
  if (n) parts.push(n === 1 ? "1 variable" : `${n} variables`);
  if (s.init) parts.push("runs a setup command");
  return parts.join(" · ");
}

/** The editor's fields, as text. */
export type ProfileForm = {
  name: string;
  about: string;
  isolation: string;
  network: "none" | "limited" | "open";
  hosts: string;
  packages: string;
  secrets: string;
  cpu: string;
  memory: string;
  disk: string;
  workdir: string;
  env: string;
  init: string;
  minutes: string;
  image: string;
  shared: boolean;
};

const words = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

/** formOf is the editor's starting state: a profile's, or empty. */
export function formOf(p?: Profile | null, name?: string): ProfileForm {
  const s = p?.setup ?? {};
  return {
    name: name ?? p?.name ?? "",
    about: p?.about ?? "",
    isolation: s.isolation ?? "",
    network: s.network?.open ? "open" : s.network?.allow?.length ? "limited" : "none",
    hosts: (s.network?.allow ?? []).join(" "),
    packages: (s.packages ?? []).join(" "),
    secrets: (s.secrets ?? []).join(" "),
    cpu: s.size?.cpu ?? "",
    memory: s.size?.memory ?? "",
    disk: s.size?.disk ?? "",
    workdir: s.workdir ?? "",
    env: Object.entries(s.env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n"),
    init: s.init ?? "",
    minutes: s.timeoutSeconds ? String(Math.round(s.timeoutSeconds / 60)) : "",
    image: s.image ?? "",
    shared: !!p?.shared,
  };
}

/**
 * setupOf reads the editor into a setup, or the first problem in plain
 * words. base keeps what the editor does not show (trust, workspace). The
 * node checks everything again against the org's rules.
 */
export function setupOf(f: ProfileForm, base?: ProfileSetup): { setup?: ProfileSetup; problem?: string } {
  if (!PROFILE_NAME.test(f.name.trim())) return { problem: "Name the profile with lowercase letters, digits and dashes, for example python-tests." };
  const s: ProfileSetup = {};
  if (base?.trust) s.trust = base.trust;
  if (base?.workspace) s.workspace = true;
  if (f.isolation) s.isolation = f.isolation;
  if (f.image.trim()) s.image = f.image.trim();
  if (f.network === "open") s.network = { open: true };
  if (f.network === "limited") {
    const hs = words(f.hosts);
    if (!hs.length) return { problem: "Name at least one host the sandbox may reach, or choose no network." };
    s.network = { allow: hs };
  }
  if (f.minutes.trim()) {
    const m = Number(f.minutes.trim());
    if (!Number.isInteger(m) || m < 1) return { problem: "The lifetime is a whole number of minutes." };
    s.timeoutSeconds = m * 60;
  }
  const pk = words(f.packages);
  if (pk.length) s.packages = pk;
  const sec = words(f.secrets);
  if (sec.length) s.secrets = sec;
  const size: ProfileSize = {};
  if (f.cpu.trim()) size.cpu = f.cpu.trim();
  if (f.memory.trim()) size.memory = f.memory.trim();
  if (f.disk.trim()) size.disk = f.disk.trim();
  if (Object.keys(size).length) s.size = size;
  if (f.workdir.trim()) s.workdir = f.workdir.trim();
  const env: Record<string, string> = {};
  for (const line of f.env.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const i = line.indexOf("=");
    if (i < 1) return { problem: `Write each variable as NAME=value: ${line}` };
    env[line.slice(0, i).trim()] = line.slice(i + 1);
  }
  if (Object.keys(env).length) s.env = env;
  if (f.init.trim()) s.init = f.init.trim();
  return { setup: s };
}

/** saveBody is the daemon's PUT body: etag "" creates. */
export function saveBody(f: ProfileForm, setup: ProfileSetup, etag: string): string {
  return JSON.stringify({ setup, about: f.about.trim(), shared: f.shared, etag });
}

/** A refusal as the daemon writes it. */
export type Refusal = { error: string; fix?: string; code?: string };

/** refusalOf reads an ApiError's body (or any error) into its words. */
export function refusalOf(e: unknown): Refusal {
  const body = (e as { body?: string } | null)?.body;
  if (typeof body === "string" && body.trim().startsWith("{")) {
    try {
      const v = JSON.parse(body) as Refusal;
      if (v && typeof v.error === "string") return { error: v.error, fix: v.fix || undefined, code: v.code || undefined };
    } catch {
      // not JSON: the plain words below
    }
  }
  if (typeof body === "string" && body.trim()) return { error: body.trim() };
  return { error: e instanceof Error ? e.message : String(e) };
}

/** A refusal that means the profile changed since it was read: offer Reload. */
export function needsReload(r: Refusal | null): boolean {
  return r?.code === "profile_changed";
}

/** copyName is a free name for a duplicate of name. */
export function copyName(name: string, taken: string[]): string {
  const stem = name.slice(0, 34).replace(/-+$/, "");
  for (let i = 1; i < 100; i++) {
    const n = i === 1 ? `${stem}-copy` : `${stem}-copy${i}`;
    if (!taken.includes(n)) return n;
  }
  return `${stem}-new`;
}

/**
 * pickerChoice is the profile the New Terminal picker starts on: the
 * configured default when the node still has it, else none ("").
 */
export function pickerChoice(r: ProfilesReply | null): string {
  const d = r?.default ?? "";
  return d && r?.profiles.some((p) => p.name === d) ? d : "";
}

/** secretWords says a secret's (or a link's) hosts, or that it is plain or missing. */
export function secretWords(x: { hosts?: string[]; bound?: boolean; missing?: boolean }): string {
  if (x.missing) return "missing: set it again or unlink it";
  if (x.bound || (x.hosts?.length ?? 0) > 0) return `bound to ${(x.hosts ?? []).join(", ")}`;
  return "plain value: the sandbox sees it";
}

/** The network the editor's profile would get, worked out as the node does. */
export type Derived = { mode: "none" | "limited" | "open"; allow: string[]; fromSecrets: Record<string, string[]>; plain: string[]; missing: string[] };

/**
 * derivedOf is the network a sandbox from the editor's profile gets: its own
 * hosts plus the hosts of the bound secrets it links (secrets as the node
 * listed them), with the plain and missing ones named. The node works it
 * out again, and checks it against the org's ceiling, when the profile is
 * saved.
 */
export function derivedOf(f: ProfileForm, secrets: Secret[]): Derived {
  const own = f.network === "limited" ? words(f.hosts).map((h) => h.toLowerCase()) : [];
  const allow = [...own];
  const fromSecrets: Record<string, string[]> = {};
  const plain: string[] = [];
  const missing: string[] = [];
  for (const n of words(f.secrets)) {
    const x = secrets.find((s) => s.name === n);
    if (!x) {
      missing.push(n);
      continue;
    }
    if (!x.bound && !(x.hosts?.length ?? 0)) {
      plain.push(n);
      continue;
    }
    fromSecrets[n] = x.hosts;
    for (const h of x.hosts) if (!allow.includes(h)) allow.push(h);
  }
  const mode = f.network === "open" ? "open" : allow.length ? "limited" : "none";
  return { mode, allow, fromSecrets, plain, missing };
}

/** networkWords says a derived network in one line. */
export function networkWords(n: { mode: string; allow: string[]; fromSecrets: Record<string, string[]> }): string {
  const reach = n.mode === "open" ? "open, where the org allows it" : n.allow.length ? n.allow.join(", ") : "nothing";
  const added = Object.entries(n.fromSecrets).map(([k, hs]) => `${k} → ${hs.join(", ")}`);
  return added.length ? `${reach} (its secrets add ${added.join("; ")})` : reach;
}

/** toggleSecret adds or removes one secret name in the editor's list. */
export function toggleSecret(list: string, name: string, on: boolean): string {
  const cur = words(list).filter((n) => n !== name);
  if (on) cur.push(name);
  return cur.join(" ");
}

/** A secret's name, as the node allows it (sandhold.ValidSecretName). */
export const SECRET_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** SECRET_VALUE_MAX is the longest value the daemon takes (secretValueMax). */
export const SECRET_VALUE_MAX = 1 << 20;

/**
 * SECRET_VALUE_MIN is the shortest value the daemon takes, in bytes
 * (secretValueMin): a shorter one could not be kept out of the node's answers.
 */
export const SECRET_VALUE_MIN = 4;

/**
 * The Secrets editor: a name, the value (write-only: typed here, sent once,
 * never read back, cleared after the save), and the hosts it is for or plain.
 */
export type SecretForm = { name: string; value: string; hosts: string; plain: boolean };

/** secretFormOf starts the editor: empty, or on a secret to set again (its hosts, never a value). */
export function secretFormOf(x: Secret | null): SecretForm {
  if (!x) return { name: "", value: "", hosts: "", plain: false };
  const plain = !x.bound && !(x.hosts?.length ?? 0);
  return { name: x.name, value: "", hosts: (x.hosts ?? []).join(" "), plain };
}

/**
 * secretSaveOf checks the editor as the daemon would and gives the PUT body,
 * or the problem. The value goes in the body and nowhere else.
 */
export function secretSaveOf(f: SecretForm): { body?: string; problem?: string } {
  const name = f.name.trim();
  if (!SECRET_NAME.test(name)) return { problem: "A secret's name is letters, digits and _, not starting with a digit, at most 64 characters." };
  if (f.value === "") return { problem: "Type the value: it is sent to the node once and never shown again." };
  if (f.value.length > SECRET_VALUE_MAX) return { problem: "The value is too long." };
  if (new TextEncoder().encode(f.value).length < SECRET_VALUE_MIN) {
    return { problem: "The value is under 4 bytes: one that short could not be kept out of what the node answers, so it is not sent." };
  }
  const hosts = f.plain ? [] : words(f.hosts).map((h) => h.toLowerCase());
  if (!f.plain && hosts.length === 0) return { problem: `Say which hosts ${name} is for, or choose plain (only if code in the sandbox must read the real value).` };
  return { body: JSON.stringify({ value: f.value, hosts, plain: f.plain }) };
}
