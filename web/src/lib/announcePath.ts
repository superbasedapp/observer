// announcePath - the in-app half of an announcement's link (L-266, item 2).
// An announcement may carry `path`, a dashboard route ("/code-security"),
// beside or instead of its https `url`. The banner renders the path as a
// router link and prefers it over the url, so a feature banner opens the
// feature instead of a release page.
//
// Mirrors announce.Validate's path rule (internal/announce): one leading
// "/", no scheme, no host, no backslash, no spaces or control characters,
// at most ANNOUNCE_MAX_PATH characters. Anything else is dropped (the rest
// of the announcement still shows), as an http url is. Pure: no React, no
// fetch, so `node --test` loads it.

import { NAV_ITEMS } from "./nav.ts";

/** ANNOUNCE_MAX_PATH mirrors announce.MaxPathChars. */
export const ANNOUNCE_MAX_PATH = 256;

/** inAppPath returns p when it is a valid in-app path, else undefined. */
export function inAppPath(p: unknown): string | undefined {
  if (typeof p !== "string") return undefined;
  const s = p.trim();
  if (!s || [...s].length > ANNOUNCE_MAX_PATH) return undefined;
  if (!s.startsWith("/") || s.startsWith("//")) return undefined;
  // Backslashes (a browser reads "/\host" as "//host"), spaces and control
  // characters are refused outright.
  // eslint-disable-next-line no-control-regex
  if (/[\\\s\u0000-\u001f\u007f-\u009f]/.test(s)) return undefined;
  // A path resolves against the page's own origin and must stay there.
  try {
    const base = "http://in-app.invalid";
    if (new URL(s, base).origin !== base) return undefined;
  } catch {
    return undefined;
  }
  return s;
}

/** announcementPath reads the optional `path` of an untrusted announcement
 *  row (any rail), or undefined. */
export function announcementPath(raw: unknown): string | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  return inAppPath((raw as { path?: unknown }).path);
}

/** The banner's one link. */
export type AnnouncementLink =
  | { kind: "path"; to: string; label: string }
  | { kind: "url"; href: string; label: string }
  | null;

/** announcementLink picks the banner's link: the in-app path first (its
 *  label names the page when the path is a nav page: "Open Code security"),
 *  else the https url ("Details"), else none. */
export function announcementLink(a: { path?: string; url?: string }): AnnouncementLink {
  const path = inAppPath(a.path);
  if (path) {
    const route = path.replace(/[?#].*$/, "");
    const page = NAV_ITEMS.find((it) => it.path === route);
    return { kind: "path", to: path, label: page ? `Open ${page.label}` : "Open" };
  }
  if (a.url) return { kind: "url", href: a.url, label: "Details" };
  return null;
}
