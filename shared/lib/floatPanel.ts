// floatPanel: the pure geometry of a non-modal panel that floats, docks to a
// side as a full-height drawer, or becomes a full-screen sheet on a phone.
// The org dashboard's Assistant panel is the first user
// (shared/primitives/DockablePanel.tsx renders it); nothing here knows about
// the assistant.
//
// Pure: no React, no DOM globals. The viewport is passed in, storage is a
// string in and a string out, and every rule is a function or a table with
// one test row per case (web2/src/lib/floatPanel.test.ts).
//
// The modes, and what each one keeps:
//   float       a free rectangle: dragged by its header, resized from every
//               edge and corner, always fully on screen.
//   dock-left   a full-height drawer on that side, resized from its inner
//   dock-right  edge only; the floating rectangle is kept underneath, so
//               undocking puts the panel back where it floated.
//   sheet       not a stored mode: any layout renders as the full viewport
//               below SHEET_MAX_WIDTH (a phone), and nothing resizes there.

export type Rect = { x: number; y: number; w: number; h: number };
export type Viewport = { w: number; h: number };
export type DockSide = "left" | "right";
export type PanelMode = "float" | "dock-left" | "dock-right";

/** PanelLayout is what is remembered per browser. */
export interface PanelLayout {
  mode: PanelMode;
  /** The floating rectangle (kept while docked, so undock restores it). */
  rect: Rect;
  /** The drawer width while docked. */
  dockWidth: number;
}

/** PanelBounds are the size rules. */
export interface PanelBounds {
  minW: number;
  minH: number;
  /** The smallest drawer. */
  minDockW: number;
  /** A drawer never covers more than this share of the viewport width. */
  maxDockFrac: number;
  /** The gap a floating panel keeps from every viewport edge. */
  margin: number;
}

export const DEFAULT_BOUNDS: PanelBounds = { minW: 340, minH: 360, minDockW: 340, maxDockFrac: 0.6, margin: 8 };

/** Below this viewport width the panel is a full-screen sheet (the shared
 *  preset's `sm` breakpoint, so it agrees with every `sm:` class). */
export const SHEET_MAX_WIDTH = 640;

/** A header drag released within this many px of a side docks to it. */
export const SNAP_ZONE_PX = 32;

/** The room a default floating panel leaves under itself for its launcher. */
export const LAUNCHER_CLEARANCE_PX = 88;

/** isSheet: a phone-width viewport renders the panel full screen. */
export function isSheet(vp: Viewport): boolean {
  return vp.w < SHEET_MAX_WIDTH;
}

/** dockSideOf: the side a mode docks to, or null while floating. */
export function dockSideOf(mode: PanelMode): DockSide | null {
  return mode === "dock-left" ? "left" : mode === "dock-right" ? "right" : null;
}

/** dockMode: the mode that docks to a side. */
export function dockMode(side: DockSide): PanelMode {
  return side === "left" ? "dock-left" : "dock-right";
}

const clamp = (n: number, lo: number, hi: number) => Math.min(Math.max(n, lo), Math.max(lo, hi));

/** clampFloat keeps a floating rectangle within the size rules and wholly on
 *  screen: the size first (never above the viewport less its margins, never
 *  below the minimum unless the viewport itself is smaller), then the origin. */
export function clampFloat(r: Rect, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): Rect {
  const m = b.margin;
  const maxW = Math.max(0, vp.w - 2 * m);
  const maxH = Math.max(0, vp.h - 2 * m);
  const w = Math.min(Math.max(r.w, b.minW), maxW);
  const h = Math.min(Math.max(r.h, b.minH), maxH);
  return { x: clamp(r.x, m, vp.w - m - w), y: clamp(r.y, m, vp.h - m - h), w, h };
}

/** clampDockWidth keeps a drawer between its minimum and its share of the
 *  viewport (and never wider than the viewport). */
export function clampDockWidth(w: number, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): number {
  const max = Math.min(vp.w, Math.max(b.minDockW, Math.round(vp.w * b.maxDockFrac)));
  return clamp(Math.round(w), Math.min(b.minDockW, vp.w), max);
}

/** defaultLayout: a floating panel bottom-right, above its launcher. */
export function defaultLayout(vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS, size = { w: 420, h: 640 }): PanelLayout {
  const w = Math.min(size.w, vp.w - 2 * b.margin);
  const h = Math.min(size.h, vp.h - LAUNCHER_CLEARANCE_PX - b.margin);
  const rect = clampFloat({ x: vp.w - w - 24, y: vp.h - h - LAUNCHER_CLEARANCE_PX, w, h }, vp, b);
  return { mode: "float", rect, dockWidth: clampDockWidth(Math.max(size.w, b.minDockW), vp, b) };
}

/** moveFloat applies a header drag's cumulative delta to the rectangle it
 *  started from. */
export function moveFloat(start: Rect, d: { dx: number; dy: number }, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): Rect {
  return clampFloat({ ...start, x: start.x + d.dx, y: start.y + d.dy }, vp, b);
}

export type Side = "n" | "s" | "e" | "w";
export type Edge = "n" | "s" | "e" | "w" | "ne" | "nw" | "se" | "sw";

/** EDGE_SIDES: which sides each grip drives (n and w move the origin too). */
export const EDGE_SIDES: Readonly<Record<Edge, readonly Side[]>> = {
  n: ["n"],
  s: ["s"],
  e: ["e"],
  w: ["w"],
  ne: ["n", "e"],
  nw: ["n", "w"],
  se: ["s", "e"],
  sw: ["s", "w"],
};

/** resizeFloat applies a resize grip's cumulative delta. The edge opposite
 *  the grip never moves; a grip never leaves the viewport; the size never
 *  drops below the minimum (the moving origin stops instead). */
export function resizeFloat(
  start: Rect,
  edge: Edge,
  d: { dx: number; dy: number },
  vp: Viewport,
  b: PanelBounds = DEFAULT_BOUNDS,
): Rect {
  const sides = EDGE_SIDES[edge];
  const m = b.margin;
  const right = start.x + start.w;
  const bottom = start.y + start.h;
  let { x, y, w, h } = start;
  if (sides.includes("e")) w = clamp(start.w + d.dx, b.minW, vp.w - m - start.x);
  if (sides.includes("s")) h = clamp(start.h + d.dy, b.minH, vp.h - m - start.y);
  if (sides.includes("w")) {
    x = clamp(start.x + d.dx, m, right - b.minW);
    w = right - x;
  }
  if (sides.includes("n")) {
    y = clamp(start.y + d.dy, m, bottom - b.minH);
    h = bottom - y;
  }
  return { x, y, w, h };
}

/** resizeDock applies a drag of a drawer's inner edge: a right drawer grows
 *  as the edge moves left, a left drawer as it moves right. */
export function resizeDock(startW: number, side: DockSide, dx: number, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): number {
  return clampDockWidth(side === "right" ? startW - dx : startW + dx, vp, b);
}

/** gripsFor: the resize grips a mode offers. A drawer resizes from its inner
 *  edge only; a sheet does not resize. */
export function gripsFor(mode: PanelMode, sheet: boolean): readonly Edge[] {
  if (sheet) return [];
  if (mode === "dock-right") return ["w"];
  if (mode === "dock-left") return ["e"];
  return ["n", "s", "e", "w", "ne", "nw", "se", "sw"];
}

/** snapSide: a header drag released with the pointer this close to a side
 *  docks there; anywhere else it floats. */
export function snapSide(pointerX: number, vp: Viewport, zone = SNAP_ZONE_PX): DockSide | null {
  if (pointerX <= zone) return "left";
  if (pointerX >= vp.w - zone) return "right";
  return null;
}

/** undockedRect: where a drawer dragged off its side starts floating. It
 *  keeps the floating size and puts the header under the pointer, so the
 *  drag carries on from there. */
export function undockedRect(layout: PanelLayout, pointer: { x: number; y: number }, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): Rect {
  const r = layout.rect;
  return clampFloat({ ...r, x: pointer.x - Math.round(r.w / 2), y: pointer.y - 20 }, vp, b);
}

/** panelBox is the box the panel renders in for a layout and viewport. */
export function panelBox(layout: PanelLayout, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): Rect {
  if (isSheet(vp)) return { x: 0, y: 0, w: vp.w, h: vp.h };
  const side = dockSideOf(layout.mode);
  if (side) {
    const w = clampDockWidth(layout.dockWidth, vp, b);
    return { x: side === "left" ? 0 : vp.w - w, y: 0, w, h: vp.h };
  }
  return clampFloat(layout.rect, vp, b);
}

/** dockInset: the page room a drawer takes on each side, so the page can
 *  move aside instead of hiding under it. Floating, sheet and hidden take
 *  none. */
export function dockInset(layout: PanelLayout, vp: Viewport, visible: boolean, b: PanelBounds = DEFAULT_BOUNDS): { left: number; right: number } {
  if (!visible || isSheet(vp)) return { left: 0, right: 0 };
  const side = dockSideOf(layout.mode);
  if (!side) return { left: 0, right: 0 };
  const w = clampDockWidth(layout.dockWidth, vp, b);
  return side === "left" ? { left: w, right: 0 } : { left: 0, right: w };
}

const MODES: readonly PanelMode[] = ["float", "dock-left", "dock-right"];
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** parseLayout reads a stored layout. Anything missing, malformed or from an
 *  older shape falls back to the default; a stored rectangle is re-clamped
 *  to this viewport, so a smaller window never strands the panel. */
export function parseLayout(raw: string | null | undefined, vp: Viewport, b: PanelBounds = DEFAULT_BOUNDS): PanelLayout {
  const fallback = defaultLayout(vp, b);
  if (!raw) return fallback;
  let p: unknown;
  try {
    p = JSON.parse(raw);
  } catch {
    return fallback;
  }
  const o = p as { mode?: unknown; rect?: Partial<Record<keyof Rect, unknown>>; dockWidth?: unknown } | null;
  if (!o || typeof o !== "object") return fallback;
  const mode = MODES.includes(o.mode as PanelMode) ? (o.mode as PanelMode) : "float";
  const r = o.rect;
  const rect = r && isNum(r.x) && isNum(r.y) && isNum(r.w) && isNum(r.h) ? clampFloat({ x: r.x, y: r.y, w: r.w, h: r.h }, vp, b) : fallback.rect;
  const dockWidth = isNum(o.dockWidth) ? clampDockWidth(o.dockWidth, vp, b) : fallback.dockWidth;
  return { mode, rect, dockWidth };
}

/** serializeLayout is the stored form (rounded px). */
export function serializeLayout(l: PanelLayout): string {
  const r = l.rect;
  return JSON.stringify({
    mode: l.mode,
    rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.w), h: Math.round(r.h) },
    dockWidth: Math.round(l.dockWidth),
  });
}

/** isPanelToggleKey: the one shortcut that opens and closes the panel,
 *  Cmd/Ctrl + . (the node dashboard's floating New terminal uses the same
 *  chord, so the floating control answers to one key on both dashboards). */
export function isPanelToggleKey(e: { key: string; metaKey: boolean; ctrlKey: boolean; altKey?: boolean; shiftKey?: boolean }): boolean {
  return e.key === "." && (e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey;
}
