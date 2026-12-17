import { useEffect, useRef, type ReactNode } from "react";

// HashTarget is a block a link can open at (`#id`), for a page whose section
// renders after its data loads: the page's own scroll on load runs before
// the section exists, so the section scrolls itself into view once it
// renders when the address names it.

/** HashTarget wraps children in `<div id>` and scrolls there when the hash is `#id`. */
export function HashTarget({ id, className, children }: { id: string; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (typeof window === "undefined" || window.location.hash !== `#${id}`) return;
    ref.current?.scrollIntoView({ block: "start", behavior: "smooth" });
  }, [id]);
  return (
    <div id={id} ref={ref} className={className ?? "scroll-mt-6"}>
      {children}
    </div>
  );
}
