import vi from "./vi.json";

// Every dotted path to a string in vi.json: a typo in t("...") fails `tsc`.
type Leaves<T, P extends string = ""> = {
  [K in keyof T & string]: T[K] extends string ? `${P}${K}` : Leaves<T[K], `${P}${K}.`>;
}[keyof T & string];
export type Key = Leaves<typeof vi>;

/** Look up a UI string; `{name}` placeholders are filled from `vars`. */
export function t(key: Key, vars?: Record<string, string | number | undefined>): string {
  const text = key.split(".").reduce<unknown>((node, k) => (node as Record<string, unknown>)[k], vi);
  if (typeof text !== "string") return key; // only reachable via a cast `as Key`
  return vars ? text.replace(/\{(\w+)\}/g, (m, k: string) => String(vars[k] ?? m)) : text;
}

const number = new Intl.NumberFormat("vi-VN", { maximumFractionDigits: 1 });

export const formatNumber = (n: number) => number.format(n);

/** Bytes as "152,4 GB", 1024-based like Windows Explorer so numbers match what users see there. */
export function formatBytes(bytes: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) {
    bytes /= 1024;
    i++;
  }
  return `${number.format(bytes)} ${units[i]}`;
}

export const formatSpeed = (bytesPerSec: number) => `${formatBytes(bytesPerSec)}/s`;

const date = new Intl.DateTimeFormat("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric" });

/** Day of a Unix time in seconds, as "11/12/2026" (`Manifest::created_unix`, `BaseCandidate::created_unix`). */
export const formatDate = (unixSecs: number) => date.format(new Date(unixSecs * 1000));
