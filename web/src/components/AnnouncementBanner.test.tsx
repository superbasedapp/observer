// Component tests of the announcement banner's link (L-266, item 2): an
// in-app `path` renders as a router link (through the visibility gate) and
// wins over the https `url`; a url alone keeps its "Details" anchor.
// Rendered with react-dom/server under node's test runner.

import { before, test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AnnouncementStrip, mergeAnnouncements, type BannerAnnouncement } from "@/components/AnnouncementBanner";
import { apiCache } from "@/lib/useApi";
import { buildUrl } from "@/lib/api";

// The path link goes through GatedLink: answer the governance read as an
// ungoverned machine's.
before(async () => {
  await apiCache.fetch(buildUrl("/api/governance"), async () => ({
    active: false,
    state: "no_grant",
    version: 0,
    notice: {},
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
  }));
});

const base: BannerAnnouncement = {
  id: "2026-11-27-example",
  severity: "notice",
  title: "Code security is on",
  body: "An agent commit or push can ask you first.",
  expires_at: "2099-01-01T00:00:00Z",
  source: "release",
};

function render(a: BannerAnnouncement): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <AnnouncementStrip announcement={a} onDismiss={() => {}} />
    </MemoryRouter>,
  );
}

test("an in-app path renders as a router link, preferred over the url", () => {
  const html = render({ ...base, path: "/code-security", url: "https://superbased.app/docs/guides/code-security" });
  assert.match(html, /data-testid="announcement-path"/);
  assert.match(html, /href="\/code-security"/);
  assert.match(html, /Open Code security/);
  assert.doesNotMatch(html, /target="_blank"/, "the in-app link stays in this tab");
  assert.doesNotMatch(html, /announcement-url/, "the url is not shown beside the path");
});

test("a url alone renders the Details anchor in a new tab", () => {
  const html = render({ ...base, url: "https://superbased.app/docs/guides/code-security" });
  assert.match(html, /data-testid="announcement-url"/);
  assert.match(html, /href="https:\/\/superbased.app\/docs\/guides\/code-security"/);
  assert.match(html, /target="_blank"/);
  assert.match(html, /Details/);
});

test("no path and no url: no link, the strip still says its piece", () => {
  const html = render(base);
  assert.doesNotMatch(html, /announcement-path|announcement-url/);
  assert.match(html, /Code security is on/);
});

test("the merge keeps a valid path from the row and drops an invalid one", () => {
  const rows = [
    { ...base, id: "a", path: "/code-security" },
    { ...base, id: "b", path: "//evil.example/x" },
  ];
  const merged = mergeAnnouncements(rows);
  assert.equal(merged.find((a) => a.id === "a")?.path, "/code-security");
  assert.equal(merged.find((a) => a.id === "b")?.path, undefined);
});
