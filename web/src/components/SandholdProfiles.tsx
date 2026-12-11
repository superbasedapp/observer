// SandholdProfiles.tsx is the Profiles section of the SandHold card
// (Terminals > Settings > Sandboxes; SandHold decision 2026-12-01): the
// connected node's sandbox profiles, listed, viewed, created, edited,
// duplicated and deleted, and the org's secrets they link, set and deleted.
// SandHold keeps both and checks every save against the org's rules; this
// page reaches them through the daemon
// (cmd/observer/sandbox_sandhold_profiles_routes.go), so the key or token
// never reaches the page. Every profile write is conditional: an edit sends
// the ETag it read, a create says the name must be free, and a change made
// elsewhere in between comes back as "changed since you read it" with
// Reload, never a silent overwrite. A secret's value is write-only: typed
// here, sent once in the PUT body, never read back (the node never returns
// one) and dropped from the form after the save. An AI agent cannot make
// these changes (the daemon and guard rule R-165 refuse it); a person can.

import { useCallback, useEffect, useRef, useState } from "react";
import { Button, confirmDialog } from "@/components/primitives";
import { fetchJSON } from "@/lib/api";
import { useLivePoll } from "@/lib/useLivePoll";
import {
  copyName,
  derivedOf,
  formOf,
  networkWords,
  needsReload,
  PLAIN_SECRET_WARNING,
  PROFILES_BASE,
  refusalOf,
  saveBody,
  secretFormOf,
  secretSaveOf,
  SECRETS_PATH,
  secretWords,
  setupOf,
  setupWords,
  tierTitle,
  toggleSecret,
  type Profile,
  type ProfileForm,
  type ProfilesReply,
  type Refusal,
  type Secret,
  type SecretForm,
  type SecretsReply,
} from "@/lib/sandholdProfiles";

const TIERS = ["", "shared", "shielded", "sealed", "vault"];
const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);
const inputClass = "w-full rounded-2 border bg-bg-0 px-2 py-1 font-mono text-[12px] text-fg-1";
const labelClass = "mb-0.5 block text-[11px] font-medium text-fg-2";

function RefusalNote({ r, onReload }: { r: Refusal; onReload?: () => void }) {
  return (
    <div className="rounded-2 border border-warn/40 bg-bg-2 p-2 text-[11px] text-fg-1" role="alert" data-testid="sandhold-profiles-refusal">
      <p>{r.error}</p>
      {r.fix && <p className="mt-0.5 text-fg-3">What to do: {r.fix}</p>}
      {onReload && needsReload(r) && (
        <Button size="sm" className="mt-1" onClick={onReload}>
          Reload
        </Button>
      )}
    </div>
  );
}

type Editing = { mode: "new" | "edit" | "copy"; form: ProfileForm; base?: Profile };

// SecretEditing is the open Secrets editor: a new secret, or one set again
// (its hosts, never a value).
type SecretEditing = { mode: "new" | "again"; form: SecretForm };

// SecretBadge says one secret's hosts, or that it is plain or missing.
function SecretBadge({ x }: { x: { hosts?: string[]; bound?: boolean; missing?: boolean } }) {
  const tone = x.missing ? "border-danger/40 text-danger" : x.bound || (x.hosts?.length ?? 0) > 0 ? "border-ok/40 text-fg-2" : "border-warn/50 text-warn";
  return (
    <span className={`rounded-1 border px-1 text-[10px] ${tone}`} data-testid="sandhold-secret-badge">
      {secretWords(x)}
    </span>
  );
}

export function SandholdProfiles({ confirmToken }: { confirmToken: string }) {
  const [reply, setReply] = useState<ProfilesReply | null>(null);
  const [loadErr, setLoadErr] = useState<Refusal | null>(null);
  const [open, setOpen] = useState<string>("");
  const [editing, setEditing] = useState<Editing | null>(null);
  const [err, setErr] = useState<Refusal | null>(null);
  const [busy, setBusy] = useState(false);
  // The org's secrets with their hosts (never a value), for the editor's
  // picker and the derived network; null when the node could not say.
  const [secrets, setSecrets] = useState<Secret[] | null>(null);
  const [secretEditing, setSecretEditing] = useState<SecretEditing | null>(null);
  const [secretErr, setSecretErr] = useState<Refusal | null>(null);
  // The node's word on the last secret saved (a plain secret's warning).
  const [secretNote, setSecretNote] = useState("");

  const load = useCallback(async () => {
    setLoadErr(null);
    try {
      setReply(await fetchJSON<ProfilesReply>(PROFILES_BASE, undefined, { headers: { "X-Observer-Confirm": confirmToken } }));
    } catch (e) {
      setLoadErr(refusalOf(e));
    }
    try {
      setSecrets((await fetchJSON<SecretsReply>(SECRETS_PATH, undefined, { headers: { "X-Observer-Confirm": confirmToken } })).secrets ?? []);
    } catch {
      setSecrets(null);
    }
  }, [confirmToken]);
  useEffect(() => {
    void load();
  }, [load]);
  // The org's admins and the portal change this list too: read again every few
  // seconds while the tab is visible (lib/livePoll), but not under an action in
  // flight or an open editor (the person's draft and the form they are filling stay as they are).
  const quietRef = useRef(false);
  quietRef.current = busy || editing != null || secretEditing != null;
  useLivePoll(load, () => quietRef.current);

  const write = async <T = { profile?: Profile }>(method: string, path: string, body: string, onErr: (r: Refusal | null) => void = setErr): Promise<T | null> => {
    setBusy(true);
    onErr(null);
    try {
      return await fetchJSON<T>(path, undefined, {
        method,
        headers: { "Content-Type": "application/json", "X-Observer-Confirm": confirmToken },
        body,
      });
    } catch (e) {
      onErr(refusalOf(e));
      return null;
    } finally {
      setBusy(false);
    }
  };

  // saveSecret sends the value once; the form (and the value with it) is
  // dropped on success and on Cancel.
  const saveSecret = async () => {
    if (!secretEditing) return;
    const { body, problem } = secretSaveOf(secretEditing.form);
    if (problem || !body) {
      setSecretErr({ error: problem ?? "The secret could not be read." });
      return;
    }
    const name = secretEditing.form.name.trim();
    const r = await write<{ secret?: { warning?: string } }>("PUT", `${SECRETS_PATH}/${encodeURIComponent(name)}`, body, setSecretErr);
    if (r) {
      setSecretEditing(null);
      setSecretNote(r.secret?.warning ? `${name}: ${r.secret.warning}` : "");
      await load();
    }
  };

  const removeSecret = async (x: Secret) => {
    if (
      !(await confirmDialog({
        title: `Delete the secret ${x.name}?`,
        body: "Its value cannot be read back. Profiles that link it show it as missing until it is set again or unlinked.",
        confirmLabel: "Delete",
        tone: "danger",
      }))
    )
      return;
    const r = await write<{ deleted?: string }>("DELETE", `${SECRETS_PATH}/${encodeURIComponent(x.name)}`, "{}", setSecretErr);
    if (r) {
      setSecretNote("");
      await load();
    }
  };
  const setSecret = (patch: Partial<SecretForm>) => secretEditing && setSecretEditing({ ...secretEditing, form: { ...secretEditing.form, ...patch } });

  // reloadOne reads one profile again (after "changed since you read it")
  // and reopens the editor on it, keeping nothing of the stale edit.
  const reloadOne = async (name: string) => {
    setErr(null);
    await load();
    try {
      const r = await fetchJSON<{ profile: Profile }>(`${PROFILES_BASE}/${encodeURIComponent(name)}`, undefined, {
        headers: { "X-Observer-Confirm": confirmToken },
      });
      setEditing({ mode: "edit", form: formOf(r.profile), base: r.profile });
    } catch (e) {
      setEditing(null);
      setErr(refusalOf(e));
    }
  };

  const save = async () => {
    if (!editing) return;
    const { setup, problem } = setupOf(editing.form, editing.base?.setup);
    if (problem || !setup) {
      setErr({ error: problem ?? "The profile could not be read." });
      return;
    }
    const name = editing.form.name.trim();
    const etag = editing.mode === "edit" ? (editing.base?.etag ?? "") : "";
    const r = await write("PUT", `${PROFILES_BASE}/${encodeURIComponent(name)}`, saveBody(editing.form, setup, etag));
    if (r) {
      setEditing(null);
      setOpen(name);
      await load();
    }
  };

  const remove = async (p: Profile) => {
    if (!(await confirmDialog({ title: `Delete the profile ${p.name}?`, body: "Sandboxes started from it are not touched.", confirmLabel: "Delete", tone: "danger" }))) return;
    const r = await write("DELETE", `${PROFILES_BASE}/${encodeURIComponent(p.name)}`, JSON.stringify({ etag: p.etag ?? "" }));
    if (r) {
      setOpen("");
      await load();
    }
  };

  const profiles = reply?.profiles ?? [];
  const set = (patch: Partial<ProfileForm>) => editing && setEditing({ ...editing, form: { ...editing.form, ...patch } });

  // A failed read keeps the list that is on screen (a poll must not blank the card).
  if (loadErr && !reply) return <RefusalNote r={loadErr} />;
  if (!reply) return <p className="text-[11px] text-fg-3">Reading the node&apos;s profiles</p>;

  return (
    <div className="space-y-3" data-testid="sandhold-profiles">
      <p className="text-[11px] text-fg-3">
        A profile is a sandbox setup the node keeps under a name: isolation, network, packages, secrets (by name, never their
        values), size, working folder and variables. Org admins keep the org&apos;s profiles; you can keep your own. The node&apos;s
        portal shows the same list. Pick one for a launch in the New Terminal dialog
        {reply.default ? `; ${reply.default} is this machine's default` : ""}.
      </p>
      {loadErr && <RefusalNote r={loadErr} />}
      {err && !editing && <RefusalNote r={err} onReload={() => void load()} />}
      {profiles.length === 0 ? (
        <p className="text-[11px] text-fg-2">No profiles yet.</p>
      ) : (
        <ul className="divide-y divide-line-2 rounded-2 border border-line-2">
          {profiles.map((p) => (
            <li key={p.name} className="p-2" data-testid="sandhold-profile-row">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="font-mono text-[12px] text-fg-1 hover:underline" onClick={() => setOpen(open === p.name ? "" : p.name)}>
                  {p.name}
                </button>
                <span className="rounded-1 bg-bg-2 px-1 text-[10px] text-fg-3">{p.shared ? "Org" : p.mine ? "Yours" : `Personal: ${p.owner ?? ""}`}</span>
                {reply.default === p.name && <span className="rounded-1 bg-bg-2 px-1 text-[10px] text-fg-3">Default</span>}
                <span className="text-[11px] text-fg-3">{setupWords(p.setup)}</span>
              </div>
              {open === p.name && (
                <div className="mt-2 space-y-1 text-[11px] text-fg-2">
                  {p.about && <p>For: {p.about}</p>}
                  <p>
                    {tierTitle(p.setup.isolation)} · version {p.version ?? 1}
                    {p.owner ? ` · saved by ${p.owner}` : ""}
                  </p>
                  {Object.entries(p.setup.env ?? {}).map(([k, v]) => (
                    <p key={k} className="font-mono">
                      {k}={v}
                    </p>
                  ))}
                  {p.setup.init && <p className="font-mono">Setup command: {p.setup.init}</p>}
                  {(p.secretLinks ?? []).map((l) => (
                    <p key={l.name} className="flex flex-wrap items-center gap-1" data-testid="sandhold-profile-secret">
                      <span className="font-mono">{l.name}</span> <SecretBadge x={l} />
                    </p>
                  ))}
                  {p.network && (p.secretLinks?.length ?? 0) > 0 && <p data-testid="sandhold-profile-network">Network a sandbox gets: {networkWords(p.network)}</p>}
                  {(p.warnings ?? []).map((w) => (
                    <p key={w} className="rounded-2 border border-warn/40 bg-bg-2 p-1 text-fg-1" role="note">
                      {w}
                    </p>
                  ))}
                  {p.startNote && <p className="text-fg-3">{p.startNote}</p>}
                  <div className="flex flex-wrap gap-2 pt-1">
                    {p.mine && (
                      <Button size="sm" disabled={busy} onClick={() => setEditing({ mode: "edit", form: formOf(p), base: p })}>
                        Edit
                      </Button>
                    )}
                    <Button
                      size="sm"
                      disabled={busy}
                      onClick={() =>
                        setEditing({
                          mode: "copy",
                          form: { ...formOf(p, copyName(p.name, profiles.map((x) => x.name))), shared: false },
                          base: p,
                        })
                      }
                    >
                      Duplicate
                    </Button>
                    {p.mine && (
                      <Button size="sm" variant="danger-outline" disabled={busy} onClick={() => void remove(p)}>
                        Delete
                      </Button>
                    )}
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {!editing && (
        <Button size="sm" onClick={() => setEditing({ mode: "new", form: formOf(null) })}>
          New profile
        </Button>
      )}
      {editing && (
        <form
          className="space-y-2 rounded-2 border border-line-2 bg-bg-1 p-2"
          data-testid="sandhold-profile-editor"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <p className="text-[12px] font-medium text-fg-1">
            {editing.mode === "edit" ? `Edit ${editing.base?.name}` : editing.mode === "copy" ? `Duplicate ${editing.base?.name}` : "New profile"}
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            <div>
              <label className={labelClass} htmlFor="sp-name">
                Name
              </label>
              <input id="sp-name" className={inputClass} value={editing.form.name} readOnly={editing.mode === "edit"} onChange={(e) => set({ name: e.target.value })} />
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-about">
                What it is for
              </label>
              <input id="sp-about" className={inputClass} value={editing.form.about} onChange={(e) => set({ about: e.target.value })} />
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-iso">
                Isolation
              </label>
              <select id="sp-iso" className={inputClass} value={editing.form.isolation} onChange={(e) => set({ isolation: e.target.value })}>
                {TIERS.map((t) => (
                  <option key={t} value={t}>
                    {t ? tierTitle(t) : "The account's default"}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-net">
                Network
              </label>
              <select id="sp-net" className={inputClass} value={editing.form.network} onChange={(e) => set({ network: e.target.value as ProfileForm["network"] })}>
                <option value="none">None</option>
                <option value="limited">Limited to the hosts below</option>
                <option value="open">Open, where the node and your org allow it</option>
              </select>
            </div>
            <div className="sm:col-span-2">
              <label className={labelClass} htmlFor="sp-hosts">
                Allowed hosts
              </label>
              <input id="sp-hosts" className={inputClass} disabled={editing.form.network !== "limited"} value={editing.form.hosts} placeholder="pypi.org deb.debian.org" onChange={(e) => set({ hosts: e.target.value })} />
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-pkgs">
                Packages
              </label>
              <input id="sp-pkgs" className={inputClass} value={editing.form.packages} placeholder="jq ripgrep" onChange={(e) => set({ packages: e.target.value })} />
              <p className="mt-0.5 text-[10.5px] text-fg-3">Debian packages, installed before the sandbox is handed over; the network must allow deb.debian.org.</p>
            </div>
            <div className="sm:col-span-2" data-testid="sandhold-profile-secrets">
              <label className={labelClass} htmlFor="sp-secrets">
                Secrets
              </label>
              {secrets && secrets.length > 0 && (
                <div className="mb-1 flex flex-wrap gap-2">
                  {secrets.map((x) => {
                    const on = editing.form.secrets.split(/[\s,]+/).includes(x.name);
                    return (
                      <label key={x.name} className="flex items-center gap-1 text-[11px] text-fg-2">
                        <input type="checkbox" checked={on} onChange={(e) => set({ secrets: toggleSecret(editing.form.secrets, x.name, e.target.checked) })} />
                        <span className="font-mono">{x.name}</span> <SecretBadge x={x} />
                      </label>
                    );
                  })}
                </div>
              )}
              <input id="sp-secrets" className={inputClass} value={editing.form.secrets} placeholder="GH_TOKEN" onChange={(e) => set({ secrets: e.target.value })} />
              <p className="mt-0.5 text-[10.5px] text-fg-3">
                Linked by name; a profile never holds a value. A secret bound to hosts is a placeholder in the sandbox and its hosts join the network. Add or bind
                secrets in Secrets below, in the SandHold portal or with observer sandbox secrets set.
              </p>
              {(() => {
                const d = derivedOf(editing.form, secrets ?? []);
                return (
                  <div className="mt-1 space-y-1 text-[11px] text-fg-2" data-testid="sandhold-profile-derived" aria-live="polite">
                    <p>
                      Network a sandbox gets: <span className="font-mono">{networkWords(d)}</span>
                    </p>
                    {d.plain.length > 0 && (
                      <p className="rounded-2 border border-warn/40 bg-bg-2 p-1 text-fg-1" role="note">
                        {d.plain.join(", ")}: {PLAIN_SECRET_WARNING}
                      </p>
                    )}
                    {secrets && d.missing.length > 0 && (
                      <p className="rounded-2 border border-danger/40 bg-bg-2 p-1 text-fg-1" role="note">
                        {d.missing.join(", ")}: no such secret on the node; the save is refused until it exists.
                      </p>
                    )}
                    {words(editing.form.secrets).length > 0 && <p className="text-fg-3">Sandboxes from a profile with secrets start cold: its packages and setup command run for each.</p>}
                  </div>
                );
              })()}
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-cpu">
                Size: CPU, memory, disk
              </label>
              <div className="flex gap-1">
                <input id="sp-cpu" aria-label="CPU" className={inputClass} value={editing.form.cpu} placeholder="1" onChange={(e) => set({ cpu: e.target.value })} />
                <input aria-label="Memory" className={inputClass} value={editing.form.memory} placeholder="1Gi" onChange={(e) => set({ memory: e.target.value })} />
                <input aria-label="Disk" className={inputClass} value={editing.form.disk} placeholder="4Gi" onChange={(e) => set({ disk: e.target.value })} />
              </div>
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-workdir">
                Working folder
              </label>
              <input id="sp-workdir" className={inputClass} value={editing.form.workdir} placeholder="/workspace/app" onChange={(e) => set({ workdir: e.target.value })} />
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-min">
                Lifetime (minutes)
              </label>
              <input id="sp-min" className={inputClass} value={editing.form.minutes} placeholder="the node's default" onChange={(e) => set({ minutes: e.target.value })} />
            </div>
            <div>
              <label className={labelClass} htmlFor="sp-image">
                Image
              </label>
              <input id="sp-image" className={inputClass} value={editing.form.image} placeholder="the node's default" onChange={(e) => set({ image: e.target.value })} />
            </div>
            <div className="sm:col-span-2">
              <label className={labelClass} htmlFor="sp-env">
                Variables (NAME=value, one a line; not secret)
              </label>
              <textarea id="sp-env" rows={2} className={inputClass} value={editing.form.env} onChange={(e) => set({ env: e.target.value })} />
            </div>
            <div className="sm:col-span-2">
              <label className={labelClass} htmlFor="sp-init">
                Setup command (runs once, as the sandbox&apos;s user)
              </label>
              <textarea id="sp-init" rows={2} className={inputClass} value={editing.form.init} onChange={(e) => set({ init: e.target.value })} />
            </div>
          </div>
          <label className="flex items-center gap-1 text-[11px] text-fg-2">
            <input type="checkbox" checked={editing.form.shared} onChange={(e) => set({ shared: e.target.checked })} />
            Org profile: every member can start it; only org admins can save one
          </label>
          {err && <RefusalNote r={err} onReload={editing.mode === "edit" && editing.base ? () => void reloadOne(editing.base!.name) : undefined} />}
          <div className="flex gap-2">
            <Button size="sm" variant="primary" type="submit" disabled={busy}>
              {busy ? "Saving" : editing.mode === "edit" ? "Save changes" : "Save profile"}
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => {
                setEditing(null);
                setErr(null);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}
      <div className="space-y-2 border-t border-line-2 pt-3" data-testid="sandhold-secrets">
        <p className="text-[12px] font-medium text-fg-1">Secrets</p>
        <p className="text-[11px] text-fg-3">
          The org&apos;s secrets, by name and the hosts each is for. A value is write-only: you type it here, it goes to the node once, and neither the node
          nor this page ever shows it again. A secret bound to hosts is a placeholder inside the sandbox, swapped for the value only on its way to those hosts.
        </p>
        {secretNote && (
          <p className="rounded-2 border border-warn/40 bg-bg-2 p-1 text-[11px] text-fg-1" role="note">
            {secretNote}
          </p>
        )}
        {secretErr && !secretEditing && <RefusalNote r={secretErr} />}
        {secrets === null ? (
          <p className="text-[11px] text-fg-3">The node&apos;s secrets could not be read.</p>
        ) : secrets.length === 0 ? (
          <p className="text-[11px] text-fg-2">No secrets yet.</p>
        ) : (
          <ul className="divide-y divide-line-2 rounded-2 border border-line-2">
            {secrets.map((x) => (
              <li key={x.name} className="flex flex-wrap items-center gap-2 p-2" data-testid="sandhold-secret-row">
                <span className="font-mono text-[12px] text-fg-1">{x.name}</span>
                <SecretBadge x={x} />
                {x.updatedBy && <span className="text-[10.5px] text-fg-3">set by {x.updatedBy}</span>}
                <span className="ml-auto flex gap-2">
                  <Button size="sm" disabled={busy || secretEditing != null} onClick={() => setSecretEditing({ mode: "again", form: secretFormOf(x) })}>
                    Set again
                  </Button>
                  <Button size="sm" variant="danger-outline" disabled={busy || secretEditing != null} onClick={() => void removeSecret(x)}>
                    Delete
                  </Button>
                </span>
              </li>
            ))}
          </ul>
        )}
        {!secretEditing && (
          <Button size="sm" onClick={() => setSecretEditing({ mode: "new", form: secretFormOf(null) })}>
            New secret
          </Button>
        )}
        {secretEditing && (
          <form
            className="space-y-2 rounded-2 border border-line-2 bg-bg-1 p-2"
            data-testid="sandhold-secret-editor"
            autoComplete="off"
            onSubmit={(e) => {
              e.preventDefault();
              void saveSecret();
            }}
          >
            <p className="text-[12px] font-medium text-fg-1">{secretEditing.mode === "again" ? `Set ${secretEditing.form.name} again` : "New secret"}</p>
            <div className="grid gap-2 sm:grid-cols-2">
              <div>
                <label className={labelClass} htmlFor="ss-name">
                  Name
                </label>
                <input
                  id="ss-name"
                  className={inputClass}
                  value={secretEditing.form.name}
                  readOnly={secretEditing.mode === "again"}
                  placeholder="GH_TOKEN"
                  onChange={(e) => setSecret({ name: e.target.value })}
                />
              </div>
              <div>
                <label className={labelClass} htmlFor="ss-value">
                  Value (write-only)
                </label>
                <input
                  id="ss-value"
                  type="password"
                  autoComplete="new-password"
                  spellCheck={false}
                  className={inputClass}
                  value={secretEditing.form.value}
                  onChange={(e) => setSecret({ value: e.target.value })}
                />
              </div>
              <div className="sm:col-span-2">
                <label className={labelClass} htmlFor="ss-hosts">
                  Hosts it is for
                </label>
                <input
                  id="ss-hosts"
                  className={inputClass}
                  disabled={secretEditing.form.plain}
                  value={secretEditing.form.hosts}
                  placeholder="github.com api.github.com"
                  onChange={(e) => setSecret({ hosts: e.target.value })}
                />
              </div>
            </div>
            <label className="flex items-center gap-1 text-[11px] text-fg-2">
              <input type="checkbox" checked={secretEditing.form.plain} onChange={(e) => setSecret({ plain: e.target.checked })} />
              Plain: the sandbox sees the real value (only if code in it must read it)
            </label>
            {secretEditing.form.plain && (
              <p className="rounded-2 border border-warn/40 bg-bg-2 p-1 text-[11px] text-fg-1" role="note">
                {PLAIN_SECRET_WARNING}
              </p>
            )}
            {secretErr && <RefusalNote r={secretErr} />}
            <div className="flex gap-2">
              <Button size="sm" variant="primary" type="submit" disabled={busy}>
                {busy ? "Saving" : "Save secret"}
              </Button>
              <Button
                size="sm"
                disabled={busy}
                onClick={() => {
                  setSecretEditing(null);
                  setSecretErr(null);
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
