// topBarWidths.ts - the widths at which the node top bar shows its
// lower-value words (v1.45.0 e2e Minor 3). At 1,280 to 1,599 px an enrolled,
// signed-in node's status side (the idle ribbon chip's sentence, the last
// activity, the "Open online" word beside its icon) left the breadcrumb
// about 95 px: the page name rendered at width 0 and the plane pill read
// "Coding agen". The e2e run measured everything fitting from 1,600 px, so
// those words wait for it; below it the chips keep their icon or action
// ("Start one") and their accessible names. Pure data, no imports.

/** TOPBAR_WIDE_CHIP_CLASS: a whole low-value chip, from 1,600 px. */
export const TOPBAR_WIDE_CHIP_CLASS = "hidden min-[1600px]:inline-flex";

/** TOPBAR_WIDE_TEXT_CLASS: a chip's words beside its icon, from 1,600 px. */
export const TOPBAR_WIDE_TEXT_CLASS = "hidden min-[1600px]:inline";
