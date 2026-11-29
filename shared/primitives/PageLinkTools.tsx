import { useState } from "react";
import { Check, ExternalLink, Link } from "lucide-react";
import { Icon } from "./Icon";
import { Tooltip } from "./Tooltip";

// PageLinkTools are the org top bar's "Open in new tab" and "Copy link"
// buttons: the page's own URL, which carries its window, filters, tab and
// open drawer, so a copied link reopens exactly this view (T-451). The copy
// button confirms with a check for a moment; a browser that refuses the
// clipboard says so in the tooltip instead of failing silently.
//
// The node dashboard no longer carries them (L-266 item 7): its address is a
// 127.0.0.1 URL nobody else can open, and a browser tab already has a new
// tab. Inside the VS Code panel, where there is no address bar, it shows the
// one OpenInBrowser link below instead.
export function PageLinkTools({ className }: { className?: string }) {
  const [copied, setCopied] = useState<"idle" | "ok" | "failed">("idle");
  const copy = async () => {
    try {
      if (!navigator.clipboard) throw new Error("no clipboard");
      await navigator.clipboard.writeText(window.location.href);
      setCopied("ok");
    } catch {
      setCopied("failed");
    }
    window.setTimeout(() => setCopied("idle"), 1600);
  };
  const copyTip = copied === "ok" ? "Link copied" : copied === "failed" ? "This browser blocked the clipboard" : "Copy link";
  return (
    <span className={className}>
      <span className="flex items-center gap-2">
        <Tooltip content="Open in new tab">
          <button
            type="button"
            aria-label="Open in new tab"
            onClick={() => window.open(window.location.href, "_blank", "noopener")}
            className="grid h-7 w-7 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-3 hover:bg-bg-3 hover:text-fg-0"
          >
            <Icon icon={ExternalLink} size="xs" />
          </button>
        </Tooltip>
        <Tooltip content={copyTip}>
          <button
            type="button"
            aria-label={copyTip}
            onClick={() => void copy()}
            className="grid h-7 w-7 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-3 hover:bg-bg-3 hover:text-fg-0"
          >
            <Icon icon={copied === "ok" ? Check : Link} size="xs" />
          </button>
        </Tooltip>
      </span>
    </span>
  );
}

/** isEmbeddedFrame reports whether this page runs inside another page's frame
 *  (the VS Code extension's dashboard panel iframes the dashboard). A frame
 *  the browser will not let us inspect counts as embedded. */
export function isEmbeddedFrame(win: { top: unknown; self: unknown } | undefined = typeof window === "undefined" ? undefined : window): boolean {
  if (!win) return false;
  try {
    return win.top !== win.self;
  } catch {
    return true;
  }
}

/** OpenInBrowser is the one link tool of an embedded dashboard (the VS Code
 *  panel): this page's own address, opened in the browser. Renders nothing
 *  outside a frame. The panel's iframe allows popups, so a plain new-tab
 *  link leaves the editor for the browser. */
export function OpenInBrowser({ embedded = isEmbeddedFrame(), href }: { embedded?: boolean; href?: string }) {
  if (!embedded) return null;
  const to = href ?? (typeof window === "undefined" ? "/" : window.location.href);
  return (
    <Tooltip content="Open this page in your browser">
      <a
        href={to}
        target="_blank"
        rel="noopener noreferrer"
        data-testid="open-in-browser"
        className="flex h-7 shrink-0 items-center gap-1.5 rounded-2 border border-line-2 bg-bg-2 px-2.5 text-[11px] text-fg-2 hover:bg-bg-3 hover:text-fg-0"
      >
        <Icon icon={ExternalLink} size="xs" />
        <span className="hidden sm:inline">Open in browser</span>
      </a>
    </Tooltip>
  );
}
