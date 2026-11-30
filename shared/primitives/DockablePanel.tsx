import { useCallback, useEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import clsx from "clsx";
import { AppWindow, Minus, PanelLeft, PanelRight, X } from "lucide-react";
import { Icon } from "./Icon";
import { Tooltip } from "./Tooltip";
import {
  DEFAULT_BOUNDS,
  dockMode,
  dockSideOf,
  gripsFor,
  isSheet,
  moveFloat,
  panelBox,
  resizeDock,
  resizeFloat,
  snapSide,
  undockedRect,
  type DockSide,
  type Edge,
  type PanelBounds,
  type PanelLayout,
  type Rect,
  type Viewport,
} from "../lib/floatPanel";
import { focusableWithin, trapTarget } from "../lib/focusTrap";
import { overlayClosesOn } from "../lib/overlayEscape";
import { usePointerDrag } from "../lib/usePointerDrag";

// DockablePanel: a NON-MODAL window that floats (dragged by its header,
// resized from every edge and corner), docks to the left or right side as a
// full-height drawer (drag the header to a side, or the dock buttons), and
// becomes a full-screen sheet on a phone-width viewport. The geometry is the
// pure shared/lib/floatPanel.ts; this file maps it to elements.
//
// Controlled: the caller owns the layout (and where it is stored) and gets
// `onLayoutChange(next, commit)`; `commit` is true at the end of a gesture or
// a button press, which is when a caller persists. The panel never fetches
// and never reads storage itself (docs/app-design-system.md: shared is pure).
//
// Keyboard and focus: focus moves into the panel when it is shown (the
// element marked data-autofocus, else the first focusable one) and Tab wraps
// inside it while focus is there; the page behind stays usable (no scrim,
// no scroll lock). Escape closes it, but only for a key pressed with focus
// inside the panel's own DOM that no control inside already handled: a
// dialog a child opened (portalled to <body>) keeps its own Escape. On a
// sheet it is modal (aria-modal).
//
// `visible=false` keeps the panel mounted but hidden (minimized), so a turn in
// flight inside it keeps running.

/** Grip hit areas, per edge. */
const GRIP_CLASS: Readonly<Record<Edge, string>> = {
  n: "left-3 right-3 top-0 h-1.5 cursor-ns-resize",
  s: "left-3 right-3 bottom-0 h-1.5 cursor-ns-resize",
  w: "top-3 bottom-3 left-0 w-1.5 cursor-ew-resize",
  e: "top-3 bottom-3 right-0 w-1.5 cursor-ew-resize",
  nw: "left-0 top-0 h-3 w-3 cursor-nwse-resize",
  ne: "right-0 top-0 h-3 w-3 cursor-nesw-resize",
  sw: "left-0 bottom-0 h-3 w-3 cursor-nesw-resize",
  se: "right-0 bottom-0 h-3 w-3 cursor-nwse-resize",
};

/** GRIP_LABEL names each grip for assistive tech. */
const GRIP_LABEL: Readonly<Record<Edge, string>> = {
  n: "Resize from the top edge",
  s: "Resize from the bottom edge",
  w: "Resize from the left edge",
  e: "Resize from the right edge",
  nw: "Resize from the top left corner",
  ne: "Resize from the top right corner",
  sw: "Resize from the bottom left corner",
  se: "Resize from the bottom right corner",
};

/** Keyboard resize step, px (arrow keys on a focused grip). */
const KEY_STEP = 24;

export interface DockablePanelProps {
  /** The accessible name of the panel. */
  label: string;
  layout: PanelLayout;
  onLayoutChange: (next: PanelLayout, commit: boolean) => void;
  viewport: Viewport;
  /** false: minimized (mounted, hidden). */
  visible: boolean;
  onMinimize: () => void;
  onClose: () => void;
  /** The left part of the header (title, status); the window controls sit
   *  on the right. The whole header is the drag handle. */
  header: ReactNode;
  /** Extra header controls, placed before the window controls. */
  headerActions?: ReactNode;
  children: ReactNode;
  bounds?: PanelBounds;
  /** Stacking level (below a Modal's default 60, so a dialog a child opens
   *  sits on top). */
  zIndex?: number;
  className?: string;
  /** Data attribute for tests and screenshots. */
  id?: string;
}

export function DockablePanel({
  label,
  layout,
  onLayoutChange,
  viewport,
  visible,
  onMinimize,
  onClose,
  header,
  headerActions,
  children,
  bounds = DEFAULT_BOUNDS,
  zIndex = 55,
  className,
  id,
}: DockablePanelProps) {
  const rootRef = useRef<HTMLDivElement | null>(null);
  const sheet = isSheet(viewport);
  const side = dockSideOf(layout.mode);
  const box = panelBox(layout, viewport, bounds);
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const vpRef = useRef(viewport);
  vpRef.current = viewport;
  const [snapPreview, setSnapPreview] = useState<DockSide | null>(null);

  // Focus moves in when the panel is shown (open or restored).
  useEffect(() => {
    if (!visible) return;
    const id = requestAnimationFrame(() => {
      const root = rootRef.current;
      if (!root || root.contains(document.activeElement)) return;
      const marked = root.querySelector<HTMLElement>("[data-autofocus]");
      const first = marked ?? focusableWithin(root)[0];
      (first ?? root).focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(id);
  }, [visible]);

  // Header drag. The grab point stays under the pointer; a drawer dragged
  // off its side floats from the pointer; releasing near a side docks.
  const grab = useRef<{ start: Rect; ox: number; oy: number; undocked: boolean; lastX: number; lastY: number }>({
    start: layout.rect,
    ox: 0,
    oy: 0,
    undocked: false,
    lastX: 0,
    lastY: 0,
  });
  const moved = useRef(false);
  const headerDrag = usePointerDrag({
    onStart: (e) => {
      const l = layoutRef.current;
      const b = panelBox(l, vpRef.current, bounds);
      grab.current = { start: l.rect, ox: e.clientX - b.x, oy: e.clientY - b.y, undocked: false, lastX: e.clientX, lastY: e.clientY };
      moved.current = false;
    },
    onMove: (d, e) => {
      if (d.dx === 0 && d.dy === 0) return;
      const g = grab.current;
      g.lastX = e.clientX;
      g.lastY = e.clientY;
      const l = layoutRef.current;
      const vp = vpRef.current;
      if (dockSideOf(l.mode) && !g.undocked) {
        // A drawer stays put until the drag clearly leaves its side.
        if (Math.abs(d.dx) < 24) return;
        const rect = undockedRect(l, { x: e.clientX, y: e.clientY }, vp, bounds);
        g.undocked = true;
        g.start = rect;
        g.ox = e.clientX - rect.x;
        g.oy = e.clientY - rect.y;
        moved.current = true;
        onLayoutChange({ ...l, mode: "float", rect }, false);
        return;
      }
      moved.current = true;
      const rect = moveFloat({ ...g.start, x: 0, y: 0 }, { dx: e.clientX - g.ox, dy: e.clientY - g.oy }, vp, bounds);
      setSnapPreview(snapSide(e.clientX, vp));
      onLayoutChange({ ...l, mode: "float", rect }, false);
    },
    onEnd: () => {
      setSnapPreview(null);
      if (!moved.current) return;
      const l = layoutRef.current;
      const to = snapSide(grab.current.lastX, vpRef.current);
      onLayoutChange(to ? { ...l, mode: dockMode(to) } : l, true);
    },
  });

  // Resize grips.
  const resizing = useRef<{ edge: Edge; start: Rect; startDock: number }>({ edge: "se", start: layout.rect, startDock: layout.dockWidth });
  const pending = useRef<Edge>("se");
  const resizeDrag = usePointerDrag({
    onStart: () => {
      const l = layoutRef.current;
      resizing.current = { edge: pending.current, start: panelBox(l, vpRef.current, bounds), startDock: l.dockWidth };
      moved.current = false;
    },
    onMove: (d) => {
      if (d.dx === 0 && d.dy === 0) return;
      moved.current = true;
      onLayoutChange(applyResize(layoutRef.current, resizing.current, d, vpRef.current, bounds), false);
    },
    onEnd: () => {
      if (moved.current) onLayoutChange(layoutRef.current, true);
    },
  });

  const onGripKey = useCallback(
    (edge: Edge, e: KeyboardEvent<HTMLDivElement>) => {
      const step: Record<string, { dx: number; dy: number }> = {
        ArrowLeft: { dx: -KEY_STEP, dy: 0 },
        ArrowRight: { dx: KEY_STEP, dy: 0 },
        ArrowUp: { dx: 0, dy: -KEY_STEP },
        ArrowDown: { dx: 0, dy: KEY_STEP },
      };
      const d = step[e.key];
      if (!d) return;
      e.preventDefault();
      const l = layoutRef.current;
      const start = { edge, start: panelBox(l, vpRef.current, bounds), startDock: l.dockWidth };
      onLayoutChange(applyResize(l, start, d, vpRef.current, bounds), true);
    },
    [bounds, onLayoutChange],
  );

  const onRootKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const root = rootRef.current;
    // Only keys from the panel's own DOM: a portalled dialog a child opened
    // bubbles here through React but is not ours.
    const inside = !!root && e.target instanceof Node && root.contains(e.target);
    const action = panelKeyAction({ key: e.key, defaultPrevented: e.defaultPrevented, inside });
    if (action === "close") {
      e.preventDefault();
      onClose();
      return;
    }
    if (action !== "wrap" || !root) return;
    const items = focusableWithin(root);
    const target = trapTarget(items, document.activeElement as HTMLElement | null, e.shiftKey);
    if (items.length === 0) {
      e.preventDefault();
      return;
    }
    if (target) {
      e.preventDefault();
      target.focus();
    }
  };

  const set = (next: PanelLayout) => onLayoutChange(next, true);
  const grips = gripsFor(layout.mode, sheet);
  const style: CSSProperties = { left: box.x, top: box.y, width: box.w, height: box.h, zIndex };

  return (
    <>
      {snapPreview && !sheet && (
        <div
          aria-hidden
          data-snap-preview={snapPreview}
          className={clsx(
            "pointer-events-none fixed inset-y-2 rounded-3 border-2 border-dashed border-accent/60 bg-accent/10 sb-fade-in",
            snapPreview === "left" ? "left-2" : "right-2",
          )}
          style={{ width: Math.min(layout.dockWidth, viewport.w * bounds.maxDockFrac), zIndex: zIndex - 1 }}
        />
      )}
      <div
        ref={rootRef}
        id={id}
        role="dialog"
        aria-modal={sheet ? true : undefined}
        aria-label={label}
        tabIndex={-1}
        hidden={!visible}
        data-mode={sheet ? "sheet" : layout.mode}
        onKeyDown={onRootKeyDown}
        style={style}
        className={clsx(
          // The display class follows `visible`: a utility `flex` would beat
          // the `hidden` attribute's display:none.
          visible ? "flex" : "hidden",
          "fixed flex-col overflow-hidden border-line-2 bg-bg-1 text-fg-1 shadow-drawer focus:outline-none",
          sheet ? "rounded-none border-0 pb-[env(safe-area-inset-bottom)]" : side ? (side === "left" ? "border-r" : "border-l") : "rounded-4 border",
          visible && (side && !sheet ? (side === "right" ? "sb-slide-in-right" : "sb-fade-in") : "sb-scale-in"),
          className,
        )}
      >
        <header
          onPointerDown={(e) => {
            if (sheet) return;
            // A press on a control inside the header never starts a drag (it
            // would capture the pointer and swallow the click).
            if ((e.target as Element).closest("button,[role=button],input,select,textarea,a")) return;
            headerDrag.onPointerDown(e);
          }}
          onPointerMove={headerDrag.onPointerMove}
          onPointerUp={headerDrag.onPointerUp}
          onPointerCancel={headerDrag.onPointerCancel}
          onLostPointerCapture={headerDrag.onLostPointerCapture}
          onDoubleClick={(e) => {
            if (sheet || (e.target as Element).closest("button,[role=button],input,select,textarea,a")) return;
            set(side ? { ...layout, mode: "float" } : { ...layout, mode: "dock-right" });
          }}
          className={clsx(
            "relative flex shrink-0 select-none items-center gap-2 border-b border-line-1 bg-gradient-to-b from-accent/10 to-transparent px-3 py-2",
            !sheet && "cursor-grab touch-none active:cursor-grabbing",
          )}
        >
          <div className="min-w-0 flex-1">{header}</div>
          <div className="flex shrink-0 items-center gap-0.5">
            {headerActions}
            {!sheet && (
              <>
                {layout.mode !== "dock-left" && (
                  <WindowButton label="Dock to the left" icon={PanelLeft} onClick={() => set({ ...layout, mode: "dock-left" })} />
                )}
                {layout.mode !== "float" && (
                  <WindowButton label="Undock (float)" icon={AppWindow} onClick={() => set({ ...layout, mode: "float" })} />
                )}
                {layout.mode !== "dock-right" && (
                  <WindowButton label="Dock to the right" icon={PanelRight} onClick={() => set({ ...layout, mode: "dock-right" })} />
                )}
              </>
            )}
            <WindowButton label="Minimize" icon={Minus} onClick={onMinimize} />
            <WindowButton label="Close" hint="Esc" icon={X} onClick={onClose} />
          </div>
        </header>
        <div className="flex min-h-0 flex-1 flex-col">{children}</div>
        {grips.map((edge) => (
          <div
            key={edge}
            role="separator"
            aria-label={GRIP_LABEL[edge]}
            aria-orientation={edge === "n" || edge === "s" ? "horizontal" : "vertical"}
            tabIndex={edge.length === 1 ? 0 : -1}
            data-grip={edge}
            onKeyDown={(e) => onGripKey(edge, e)}
            onPointerDown={(e) => {
              pending.current = edge;
              resizeDrag.onPointerDown(e);
            }}
            onPointerMove={resizeDrag.onPointerMove}
            onPointerUp={resizeDrag.onPointerUp}
            onPointerCancel={resizeDrag.onPointerCancel}
            onLostPointerCapture={resizeDrag.onLostPointerCapture}
            className={clsx("absolute z-10 touch-none focus:outline-none focus-visible:bg-accent/40", GRIP_CLASS[edge])}
          />
        ))}
      </div>
    </>
  );
}

/** panelKeyAction: what a keydown that bubbled to the panel does. Only a key
 *  from the panel's own DOM counts (a dialog a child portalled to <body>
 *  bubbles through React but keeps its own Escape); Escape closes unless a
 *  control inside already handled it; Tab wraps focus inside the panel. */
export function panelKeyAction(e: { key: string; defaultPrevented: boolean; inside: boolean }): "close" | "wrap" | null {
  if (!e.inside) return null;
  if (overlayClosesOn(e)) return "close";
  if (e.key === "Tab" && !e.defaultPrevented) return "wrap";
  return null;
}

/** applyResize: one resize step for the panel's current mode. */
export function applyResize(
  l: PanelLayout,
  r: { edge: Edge; start: Rect; startDock: number },
  d: { dx: number; dy: number },
  vp: Viewport,
  bounds: PanelBounds,
): PanelLayout {
  const side = dockSideOf(l.mode);
  if (side) return { ...l, dockWidth: resizeDock(r.startDock, side, d.dx, vp, bounds) };
  return { ...l, rect: resizeFloat(r.start, r.edge, d, vp, bounds) };
}

function WindowButton({ label, hint, icon, onClick }: { label: string; hint?: string; icon: typeof X; onClick: () => void }) {
  return (
    <Tooltip content={hint ? <>{label} <kbd>{hint}</kbd></> : label}>
      <button
        type="button"
        aria-label={label}
        onClick={onClick}
        className="grid h-7 w-7 place-items-center rounded-2 text-fg-3 transition-colors hover:bg-bg-3 hover:text-fg-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-ring"
      >
        <Icon icon={icon} size="sm" />
      </button>
    </Tooltip>
  );
}
