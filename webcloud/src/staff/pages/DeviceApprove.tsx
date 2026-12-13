// Approving a CLI sign-in (staff device login, L3). `observer-cloud staff
// login` prints this page's address with its code. The page shows the code,
// the program and the address that asked, and approves only with a new
// passkey assertion of the signed-in staff member; the CLI then acts as that
// member. A code nobody here started is refused with Deny. A sign-in asked
// from another network is approved only after the staff member types the
// code their own terminal shows: the link that opened this page carries the
// code, so someone who sent the link cannot get it approved from the page
// alone (fork review CLD-1).

import { useEffect, useState } from "react";
import { KeyRound, MonitorSmartphone, ShieldX } from "lucide-react";
import { Button } from "@shared/primitives/Button";
import { Card } from "@shared/primitives/Card";
import { DefinitionList, DefinitionRow } from "@shared/primitives/DefinitionList";
import { ErrorState } from "@shared/primitives/ErrorState";
import { PageHeader } from "@shared/primitives/PageHeader";
import { Pill } from "@shared/primitives/Pill";
import { approveDevice, denyDevice, getDevicePending, needsPasskey, type DeviceGrantView } from "../api";
import { typedCodeMatches } from "../lib/deviceCode";
import { passkeyErrorText } from "../lib/webauthn";
import { useStaff } from "../session";

function codeFromURL(): string {
  try {
    return new URLSearchParams(window.location.search).get("code") ?? "";
  } catch {
    return "";
  }
}

export function DeviceApprove() {
  const staff = useStaff();
  const [code, setCode] = useState(codeFromURL);
  const [grant, setGrant] = useState<DeviceGrantView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [typed, setTyped] = useState("");

  async function look(c: string) {
    setErr(null);
    setGrant(null);
    setTyped("");
    if (!c.trim()) return;
    try {
      setGrant(await getDevicePending(c.trim()));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }
  useEffect(() => {
    if (code) void look(code);
    // Only the code the page was opened with.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function act(kind: "approve" | "deny") {
    if (!grant) return;
    setBusy(true);
    setErr(null);
    const confirm = grant.same_network ? "" : typed;
    const run = () => (kind === "approve" ? approveDevice(navigator.credentials, grant.user_code, confirm) : denyDevice(grant.user_code));
    try {
      try {
        setGrant(await run());
      } catch (e) {
        // No CSRF token in this tab yet: verify the passkey, then retry.
        if (!needsPasskey(e)) throw e;
        await staff.reverify();
        setGrant(await run());
      }
    } catch (e) {
      setErr(passkeyErrorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <PageHeader title="Approve a CLI sign-in" icon={MonitorSmartphone} sub="observer-cloud staff login asks here. Approve only a sign-in you started yourself." />
      <Card title="The code">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void look(code);
          }}
        >
          <input
            className="w-48 rounded-md border border-line-2 bg-bg-2 px-2 py-1 font-mono uppercase"
            aria-label="Sign-in code"
            placeholder="BCDF-GHJK"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          <Button size="sm" variant="soft" type="submit">
            Look up
          </Button>
        </form>
      </Card>
      {err && <ErrorState variant="inline" title="Not done" error={err} />}
      {grant && (
        <Card title={`Sign-in ${grant.user_code}`}>
          <DefinitionList>
            <DefinitionRow label="Program" value={grant.client || "(not named)"} />
            <DefinitionRow
              label="Asked from"
              value={
                <span>
                  {grant.requested_from}{" "}
                  {grant.same_network ? <Pill variant="success">your network</Pill> : <Pill variant="warn">another network</Pill>}
                </span>
              }
            />
            <DefinitionRow label="Asked at" value={new Date(grant.requested_at).toLocaleString()} />
            <DefinitionRow label="Code expires" value={new Date(grant.expires_at).toLocaleString()} />
            <DefinitionRow label="Signs in as" value={`${grant.display_name} (${grant.role})`} />
          </DefinitionList>
          {grant.status === "approved" ? (
            <p className="mt-3 text-[12px] text-fg-2">Approved. The CLI now holds a staff session of yours; its changes are logged under your name.</p>
          ) : grant.status === "denied" ? (
            <p className="mt-3 text-[12px] text-fg-2">Refused. The CLI gets nothing.</p>
          ) : (
            <div className="mt-3 flex flex-col gap-3">
              {!grant.same_network && (
                <div className="flex flex-col gap-2 text-[12px] text-fg-2">
                  <p>
                    This sign-in was asked from another network. If you started it, type the code your terminal shows. If you did not, deny
                    it.
                  </p>
                  <input
                    className="w-48 rounded-md border border-line-2 bg-bg-2 px-2 py-1 font-mono uppercase"
                    aria-label="The code your terminal shows"
                    autoComplete="off"
                    placeholder="Code from your terminal"
                    value={typed}
                    onChange={(e) => setTyped(e.target.value)}
                  />
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  iconLeft={KeyRound}
                  loading={busy}
                  disabled={!grant.same_network && !typedCodeMatches(typed, grant.user_code)}
                  onClick={() => void act("approve")}
                >
                  Approve with my passkey
                </Button>
                <Button size="sm" variant="ghost" iconLeft={ShieldX} disabled={busy} onClick={() => void act("deny")}>
                  Deny
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
