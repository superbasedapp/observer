// download.ts hands a file to the browser as a download and releases it: the
// one place the LLM red team's results save a policy export or a corpus export.
// Presentational; it reads no network and holds no state.

/** saveBlobAs saves blob as a file named name. */
export function saveBlobAs(blob: Blob, name: string): void {
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 0);
}
