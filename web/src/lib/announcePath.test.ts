import { test } from "node:test";
import assert from "node:assert/strict";
import { ANNOUNCE_MAX_PATH, announcementLink, announcementPath, inAppPath } from "./announcePath.ts";

// One row per case, mirroring announce.Validate's path rows (Go): an
// in-app path is a route of this dashboard and can never leave it.
test("inAppPath accepts in-app routes and refuses everything else", () => {
  const rows: { name: string; in: unknown; want: string | undefined }[] = [
    { name: "a nav route", in: "/code-security", want: "/code-security" },
    { name: "a route with a query", in: "/apps?enable=1", want: "/apps?enable=1" },
    { name: "a route with a hash", in: "/settings#appearance", want: "/settings#appearance" },
    // FBL-4: these resolve on the dashboard's own origin, so they are in-app
    // paths (the escaped slashes stay in one segment; "/..//evil" is the path
    // "//evil", never a host).
    { name: "escaped double slash", in: "/%2F%2Fevil", want: "/%2F%2Fevil" },
    { name: "dot-dot before a double slash", in: "/..//evil", want: "/..//evil" },
    { name: "no leading slash", in: "code-security", want: undefined },
    { name: "protocol-relative", in: "//evil.example/x", want: undefined },
    { name: "a scheme", in: "https://superbased.app/docs", want: undefined },
    { name: "javascript", in: "javascript:alert(1)", want: undefined },
    { name: "a backslash", in: "/\\evil.example", want: undefined },
    { name: "a space", in: "/code security", want: undefined },
    { name: "a newline", in: "/code-security\n/x", want: undefined },
    { name: "too long", in: "/" + "x".repeat(ANNOUNCE_MAX_PATH), want: undefined },
    { name: "not a string", in: 42, want: undefined },
    { name: "empty", in: "", want: undefined },
  ];
  for (const r of rows) assert.equal(inAppPath(r.in), r.want, r.name);
});

test("announcementPath reads the optional path of a raw row", () => {
  assert.equal(announcementPath({ path: "/code-security" }), "/code-security");
  assert.equal(announcementPath({ path: "//x" }), undefined);
  assert.equal(announcementPath({}), undefined);
  assert.equal(announcementPath(null), undefined);
});

test("the banner link prefers the in-app path and names the page", () => {
  assert.deepEqual(announcementLink({ path: "/code-security", url: "https://superbased.app/docs" }), {
    kind: "path",
    to: "/code-security",
    label: "Open Code security",
  });
  assert.deepEqual(announcementLink({ path: "/apps?enable=1" }), { kind: "path", to: "/apps?enable=1", label: "Open" });
  assert.deepEqual(announcementLink({ url: "https://superbased.app/docs" }), {
    kind: "url",
    href: "https://superbased.app/docs",
    label: "Details",
  });
  assert.deepEqual(
    announcementLink({ path: "//evil.example", url: "https://superbased.app/docs" }),
    { kind: "url", href: "https://superbased.app/docs", label: "Details" },
    "an invalid path falls back to the url",
  );
  assert.equal(announcementLink({}), null);
});
