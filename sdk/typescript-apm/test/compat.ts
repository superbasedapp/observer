// Type check only (npm run typecheck): the add-on's seam types and the
// core's agree, both ways. A drift on either side fails tsc here.
import type { ApmModule, ApmSeam as CoreSeam, ApmHandle as CoreHandle, LogInput as CoreInput, ShapedRecord as CoreRecord } from "@superbased/sdk";

import { superbasedApm } from "../src/index.js";
import type { ApmHandle, ApmSeam, LogInput, ShapedRecord } from "../src/seam.js";

export const asModule: ApmModule = superbasedApm;
export const seamIn = (s: CoreSeam): ApmSeam => s;
export const seamOut = (s: ApmSeam): CoreSeam => s;
export const handleIn = (h: ApmHandle): CoreHandle => h;
export const handleOut = (h: CoreHandle): ApmHandle => h;
export const inputIn = (r: CoreInput): LogInput => r;
export const inputOut = (r: LogInput): CoreInput => r;
export const recordIn = (r: CoreRecord): ShapedRecord => r;
export const recordOut = (r: ShapedRecord): CoreRecord => r;
