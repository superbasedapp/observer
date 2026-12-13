// The CLI sign-in code as a person types it (staff device login, L3). It
// mirrors normStaffUserCode in internal/cloudserver/api/staffdevice.go: any
// case, with or without the dash or spaces, 8 letters of the code alphabet.

const ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";

/** normDeviceCode returns the stored form XXXX-XXXX, or "" when the text is
 *  not a code. */
export function normDeviceCode(input: string): string {
  let out = "";
  for (const c of input.toUpperCase()) {
    if (c === "-" || c === " ") continue;
    if (!ALPHABET.includes(c)) return "";
    out += c;
  }
  if (out.length !== 8) return "";
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

/** typedCodeMatches: the code the approver typed is the sign-in's code. A
 *  sign-in asked from another network needs it before Approve (fork review
 *  CLD-1): the link that opened the page carries the code, so the page alone
 *  cannot approve it. */
export function typedCodeMatches(typed: string, code: string): boolean {
  const t = normDeviceCode(typed);
  return t !== "" && t === normDeviceCode(code);
}
