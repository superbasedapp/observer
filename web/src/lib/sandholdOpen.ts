// sandholdOpen.ts holds the words and checks of the SandHold card's "Open in
// SandHold" button (components/SandholdOpen.tsx) and of every line on the
// card that says how this machine reaches the node, one sentence per
// connection kind: a key Observer keeps ("key"), a short-lived token from
// the org ("org"), or SANDHOLD_API_KEY in the daemon's environment ("env").

/** OPEN_PATH is the daemon route that asks the node for a sign-in link. */
export const OPEN_PATH = "/api/terminal/sandbox/sandhold/open";

/** What POST /api/terminal/sandbox/sandhold/open answers. */
export type SandholdOpenAnswer = {
  url: string;
  /** true: url signs the person in, once, within a minute. */
  signed_in: boolean;
  expires_at?: string;
  /** Why url is the portal's plain address (an older node). */
  note?: string;
  node: string;
  via: string;
};

/**
 * openTarget is the address the new tab may be sent to: only the connected
 * node's own portal, over http(s); "" for anything else.
 */
export function openTarget(a: SandholdOpenAnswer | null | undefined, node: string | undefined): string {
  if (!a || !node || typeof a.url !== "string") return "";
  const base = node.replace(/\/+$/, "") + "/app/";
  if (!/^https?:\/\//.test(base) || !a.url.startsWith(base)) return "";
  return a.url;
}

/** openHelp says what the button does, for this connection kind. */
export function openHelp(via: string | undefined): string {
  switch (via) {
    case "org":
      return "Opens the node's portal in a new tab, signed in as you: Observer asks the node for a one-minute sign-in link with a short-lived token from your org. No key is kept, and the token never reaches this page.";
    case "env":
      return "Opens the node's portal in a new tab, signed in: Observer asks the node for a one-minute sign-in link with SANDHOLD_API_KEY from the daemon's environment. The key never reaches this page.";
    default:
      return "Opens the node's portal in a new tab, signed in: Observer asks the node for a one-minute sign-in link with the key it keeps. The key never reaches this page.";
  }
}

/** nodeCallNote says how a call to the node is made (the Advisor). */
export function nodeCallNote(via: string | undefined, node: string | undefined): string {
  const n = node || "the node";
  switch (via) {
    case "org":
      return `This calls ${n} with a short-lived token from your org. No key is kept, and the token never reaches this page.`;
    case "env":
      return `This calls ${n} with SANDHOLD_API_KEY from the daemon's environment. The key never reaches this page.`;
    default:
      return `This calls ${n} with the key Observer keeps. The key never reaches this page.`;
  }
}

/** replaceNote is what connecting to another node does to this connection. */
export function replaceNote(via: string | undefined): string {
  switch (via) {
    case "org":
      return "Connecting to another node replaces this one. No key was kept for it, so there is nothing to revoke.";
    case "env":
      return "SANDHOLD_URL and SANDHOLD_API_KEY in the daemon's environment win over a node connected here.";
    default:
      return "Connecting to another node replaces this one and revokes its key.";
  }
}
