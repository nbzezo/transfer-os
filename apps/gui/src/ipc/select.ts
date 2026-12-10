// Whether the built-in mock backend may run (ADR 0018 mục 1). The mock is chosen when building (see index.ts);
// a UI built without the Tauri CLI and then packed into the app would carry it into the real app, where it
// must not run: it fakes machines and transfers and keeps its state in browser storage.

export interface MockHost {
  /** Running inside the Tauri app (`isTauri()`), not a plain browser. */
  inTauri: boolean;
  /** Vite dev server (`npm run dev`, `tauri dev`). */
  dev: boolean;
  /** `VITE_TOS_BACKEND` at build time. */
  backend: string | undefined;
}

/** The browser, the dev server, or an explicit `VITE_TOS_BACKEND=mock` build; never a plain release in Tauri. */
export function mockAllowed(host: MockHost): boolean {
  return !host.inTauri || host.dev || host.backend === "mock";
}
