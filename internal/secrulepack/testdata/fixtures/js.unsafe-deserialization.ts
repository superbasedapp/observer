import * as nodeSerialize from "node-serialize";
import { unserialize } from "node-serialize";

export function restore(raw: string): unknown {
  // ruleid: js.unsafe-deserialization
  const a = nodeSerialize.unserialize(raw);
  // ruleid: js.unsafe-deserialization
  const b = unserialize(raw);
  // ok: js.unsafe-deserialization
  const c = JSON.parse(raw);
  return [a, b, c];
}
