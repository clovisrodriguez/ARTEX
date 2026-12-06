import type { CompanyOutOfScope } from "@/lib/types";

// One out-of-scope entry per line; blank lines and "#" comment lines are skipped.
// A note may follow the entry after " # " (the server keeps it with the entry).
export function splitOutOfScopeLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("#"));
}

// The editable text of a saved list, the inverse of splitOutOfScopeLines.
export function outOfScopeText(entries: CompanyOutOfScope[] | undefined): string {
  return (entries ?? []).map((e) => (e.note ? `${e.raw}  # ${e.note}` : e.raw)).join("\n");
}
