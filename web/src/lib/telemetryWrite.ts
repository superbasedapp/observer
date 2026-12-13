// telemetryWrite.ts - the one writer of the /api/telemetry/* routes (the
// consent switch, the notice record, linking, view tokens and the card's
// other controls). Every write carries the dashboard's owner-local confirm
// token (X-Observer-Confirm, the double-submit of the sb_remote_confirm
// cookie; finding TEL-S7) and, on a remote view, the remote CSRF header
// through fetchJSON. Kept apart from telemetryApi.ts so that file stays pure
// for node --test.

import { ApiError, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { telemetryErrorText } from "@/lib/telemetryApi";

/** POSTs JSON to a telemetry route and returns the parsed answer, or throws
 *  an Error carrying the daemon's words. */
export async function telemetryPost<T>(path: string, body: unknown = {}): Promise<T> {
  try {
    return await fetchJSON<T>(path, undefined, {
      method: "POST",
      credentials: "same-origin",
      headers: await localConfirmHeaders(),
      body: JSON.stringify(body),
    });
  } catch (e) {
    if (e instanceof ApiError) throw new Error(telemetryErrorText(e.status, e.body));
    throw e;
  }
}
