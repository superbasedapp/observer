// Re-export shim: the pointer-drag primitive moved to
// shared/lib/usePointerDrag.ts (lane ASSIST-PANEL) so the org dashboard's
// Assistant panel uses the same gesture owner.
export { usePointerDrag, clampRectToViewport, type DragDelta, type Rect } from "@shared/lib/usePointerDrag";
