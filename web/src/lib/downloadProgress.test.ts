import test from "node:test";
import assert from "node:assert/strict";
import { KEPT_SET, cancelBody, downloadAmount, downloadLine, downloadMB, downloadPercent, downloadRunning, type DownloadProgress } from "./downloadProgress.ts";

const p = (over: Partial<DownloadProgress>): DownloadProgress => ({ id: "opengrep", state: "running", done_bytes: 0, started_at: "2026-12-15T10:00:00Z", ...over });

test("megabytes are decimal: whole above 10 MB, one decimal below", () => {
  assert.equal(downloadMB(41_200_000), "41");
  assert.equal(downloadMB(8_140_000), "8.1");
  assert.equal(downloadMB(400_000), "0.4");
  assert.equal(downloadMB(0), "0");
});

test("the amount names the total, an estimate, or what arrived so far", () => {
  assert.equal(downloadAmount(p({ done_bytes: 41_000_000, total_bytes: 162_000_000 })), "41 of 162 MB");
  assert.equal(downloadAmount(p({ done_bytes: 41_000_000, total_bytes: 300_000_000, approx: true })), "41 of about 300 MB");
  assert.equal(downloadAmount(p({ done_bytes: 41_000_000 })), "41 MB so far");
  assert.equal(downloadPercent(p({ done_bytes: 41_000_000, total_bytes: 164_000_000 })), 25);
  assert.equal(downloadPercent(p({ done_bytes: 41_000_000 })), null);
});

test("a cancelled or failed download never reads as installed", () => {
  const cancelled = downloadLine(p({ state: "cancelled", done_bytes: 41_000_000 }), "Opengrep");
  assert.match(cancelled, /was cancelled after 41 MB\. Nothing from it was installed/);
  assert.doesNotMatch(cancelled, /is installed|passed its checks/);
  assert.match(downloadLine(p({ state: "failed", error: "sha256 mismatch" }), "the OSV databases", KEPT_SET), /failed: sha256 mismatch\. A database that finished/);
  assert.match(downloadLine(p({ done_bytes: 5_000_000, total_bytes: 9_000_000, item: "npm" }), "the OSV databases"), /^Downloading the OSV databases: 5 of 9 MB \(now npm\)\.$/);
  assert.match(downloadLine(p({ state: "done", done_bytes: 9_000_000 }), "the OSV databases"), /^The OSV databases downloaded/);
  assert.equal(downloadRunning(p({ state: "cancelled" })), false);
});

test("the cancel body names the download on a shared route", () => {
  assert.deepEqual(cancelBody(), { cancel: true });
  assert.deepEqual(cancelBody({ engine: "trivy" }), { engine: "trivy", cancel: true });
});
