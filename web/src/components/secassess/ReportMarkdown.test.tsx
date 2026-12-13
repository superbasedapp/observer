import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportMarkdown } from "@/components/secassess/ReportMarkdown";

// The report dialog shows report.md as formatted text. The text is what an agent wrote, so markup typed in it is shown as characters and never becomes an element.
test("a report renders as Markdown: a heading and a table become elements, and a raw script tag or a script address does not", () => {
  const text = [
    "## What this does not show",
    "",
    "| Step | Result |",
    "| --- | :-: |",
    "| `scan` | **done** |",
    "| a \\| b | 2 |",
    "",
    "- first",
    "- second with `code`",
    "",
    "<script>alert(1)</script>",
    "",
    "[bad](javascript:alert(1)) and [good](https://example.com/a) and snake_case_name",
  ].join("\n");
  const html = renderToStaticMarkup(<ReportMarkdown text={text} />);
  // Block elements, not the characters that asked for them.
  assert.match(html, /<h2[^>]*>What this does not show<\/h2>/);
  assert.match(html, /<table[\s\S]*<th[^>]*>Step<\/th>[\s\S]*<th[^>]*text-center[^>]*>Result<\/th>/);
  assert.match(html, /<td[^>]*><code[^>]*>scan<\/code><\/td><td[^>]*><strong>done<\/strong><\/td>/);
  assert.match(html, /<td[^>]*>a \| b<\/td>/);
  assert.match(html, /<ul[^>]*><li[^>]*>first<\/li><li[^>]*>second with <code[^>]*>code<\/code><\/li><\/ul>/);
  assert.doesNotMatch(html, /## What|\| --- \|/);
  // Raw markup is text: the tag is escaped, no element is made from it.
  assert.doesNotMatch(html, /<script/i);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  // A script address leaves the words and no link; a web address is a link that opens with no opener or referrer.
  assert.doesNotMatch(html, /javascript:/);
  assert.match(html, /<a [^>]*href="https:\/\/example\.com\/a"[^>]*rel="noopener noreferrer nofollow"/);
  assert.equal((html.match(/<a /g) ?? []).length, 1);
  // A word with underscores inside it is not emphasis.
  assert.match(html, /snake_case_name/);
  assert.doesNotMatch(html, /<em>/);
});
