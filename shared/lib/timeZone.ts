// timeZone - the zone the dashboard's times are in (v1.49.0 round 2,
// CV3-38). The organization has no time zone setting today, so every time
// on the dashboard is the browser's: the header clock says which, and the
// "as of" captions and the Explorer's Started column name it (withZone).
// Other time columns (Verdicts among them) do not name the zone yet; the
// header clock is the reference for those (r2-shell nit: this used to claim
// the Verdicts columns named it).
//
// Shared: web2 re-exports it from src/lib/timeZone.ts. Pure (no React):
// web2/src/lib/timeZone.test.ts.

/** The zone source: the browser's resolved IANA zone (UTC when unknown). */
export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** zoneAbbrev is the zone's short name at that instant ("PST", "CET",
 *  "GMT+5:30" where the locale has no abbreviation). */
export function zoneAbbrev(d: Date, timeZone: string = browserTimeZone()): string {
  try {
    const part = new Intl.DateTimeFormat("en-US", { timeZone, timeZoneName: "short" })
      .formatToParts(d)
      .find((p) => p.type === "timeZoneName");
    return part?.value ?? timeZone;
  } catch {
    return "UTC";
  }
}

/** clockText is the header clock: "Thu, Dec 3, 8:49 PM PST". */
export function clockText(d: Date, timeZone: string = browserTimeZone()): string {
  let body: string;
  try {
    body = new Intl.DateTimeFormat("en-US", {
      timeZone,
      weekday: "short",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    }).format(d);
  } catch {
    body = d.toISOString().slice(0, 16).replace("T", " ");
  }
  return `${body} ${zoneAbbrev(d, timeZone)}`;
}

/** zoneSentence explains the clock's zone in its tooltip. */
export function zoneSentence(timeZone: string = browserTimeZone(), d: Date = new Date()): string {
  return `Times on this dashboard are in your browser's time zone, ${timeZone} (${zoneAbbrev(d, timeZone)}). The organization has no time zone setting.`;
}

/** withZone suffixes a column header with the zone: "Started (PST)". */
export function withZone(header: string, d: Date = new Date(), timeZone: string = browserTimeZone()): string {
  return `${header} (${zoneAbbrev(d, timeZone)})`;
}
