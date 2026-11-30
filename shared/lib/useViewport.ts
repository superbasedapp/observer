import { useEffect, useState } from "react";
import type { Viewport } from "./floatPanel";

// useViewport follows the window's inner size (a floating panel re-clamps to
// it, and a phone width turns the panel into a sheet). Server rendering (the
// component tests) has no window and reads a desktop default.

/** VIEWPORT_DEFAULT is what a render without a window reads. */
export const VIEWPORT_DEFAULT: Viewport = { w: 1280, h: 800 };

function read(): Viewport {
  if (typeof window === "undefined") return VIEWPORT_DEFAULT;
  return { w: window.innerWidth, h: window.innerHeight };
}

/** useViewport is the window's inner size, live. */
export function useViewport(): Viewport {
  const [vp, setVp] = useState<Viewport>(read);
  useEffect(() => {
    if (typeof window === "undefined") return;
    let frame = 0;
    const on = () => {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        setVp((prev) => {
          const next = read();
          return prev.w === next.w && prev.h === next.h ? prev : next;
        });
      });
    };
    on();
    window.addEventListener("resize", on);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("resize", on);
    };
  }, []);
  return vp;
}
