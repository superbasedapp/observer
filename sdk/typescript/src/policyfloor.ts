/**
 * The policy pull's version-replay floor on disk (finding L1c; contract
 * docs/plans/ai-apps-seam-build-contract-2026-12-02.md 2.2 step 5): the last
 * accepted version and content digest per organization and subject, so a
 * restarted app cannot be served an older signed version than one it already
 * accepted. The file sits next to the SDK-held credential file
 * (`<credential file>.policy-floor`), is owner-only like it, and is shared by
 * every SDK (the same JSON):
 *
 *   {"floors":{"<org_id>|<subject>":{"version":7,"digest":"<hex>"}}}
 *
 * A missing, unreadable or corrupt file is no floor; a write never lowers a
 * floor already on disk.
 */

import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname } from "node:path";

export const POLICY_FLOOR_SUFFIX = ".policy-floor";
const FLOOR_LIMIT = 64 * 1024;

/** A subject's floor: the highest version accepted and its content digest. */
export interface PolicyFloor {
  version: number;
  digest: string;
}

/** Where the floor for the credential file at credentialPath lives ("" for none). */
export function policyFloorPath(credentialPath: string): string {
  return credentialPath ? credentialPath + POLICY_FLOOR_SUFFIX : "";
}

/** The key that names a subject's floor within an organization. */
export function policyFloorKey(orgId: string, subject: string): string {
  return `${orgId}|${subject}`;
}

function readFloors(path: string): Record<string, PolicyFloor> {
  if (!path) return {};
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.size > FLOOR_LIMIT) return {};
    const doc = JSON.parse(readFileSync(path, "utf8")) as unknown;
    const floors = doc && typeof doc === "object" ? (doc as { floors?: unknown }).floors : undefined;
    if (!floors || typeof floors !== "object" || Array.isArray(floors)) return {};
    const out: Record<string, PolicyFloor> = {};
    for (const [k, v] of Object.entries(floors as Record<string, unknown>)) {
      const f = v as { version?: unknown; digest?: unknown } | null;
      if (f && Number.isSafeInteger(f.version) && typeof f.digest === "string") out[k] = { version: f.version as number, digest: f.digest };
    }
    return out;
  } catch {
    return {};
  }
}

/** The floor held for key, null when none. */
export function readPolicyFloor(path: string, key: string): PolicyFloor | null {
  const floors = readFloors(path);
  const f = Object.prototype.hasOwnProperty.call(floors, key) ? floors[key] : undefined;
  return f && f.version > 0 ? f : null;
}

/**
 * Record key's floor: merged with the file's other keys, never lowering a
 * higher floor already there, written to an owner-only temporary file and
 * renamed over the old one. Throws on an I/O error.
 */
export function writePolicyFloor(path: string, key: string, floor: PolicyFloor): void {
  if (!path) return;
  const floors = readFloors(path);
  const have = Object.prototype.hasOwnProperty.call(floors, key) ? floors[key] : undefined;
  if (have && have.version > floor.version) return;
  floors[key] = { version: floor.version, digest: floor.digest };
  const raw = JSON.stringify({ floors });
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.tmp-${randomBytes(6).toString("hex")}`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, raw);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {
      // already gone
    }
    throw e;
  }
  closeSync(fd);
  try {
    renameSync(tmp, path);
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {
      // already gone
    }
    throw e;
  }
}
