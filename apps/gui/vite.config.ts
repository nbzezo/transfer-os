import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Port fixed for tauri.conf.json devUrl.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  // TAURI_ENV_PLATFORM (set by `tauri build`/`tauri dev`) decides whether the mock is bundled (src/ipc/index.ts).
  envPrefix: ["VITE_", "TAURI_ENV_"],
  // Sample data of the mock has top-level counters (`id: n++`), which Rollup would keep as side effects even
  // when nothing imports the mock (Tauri builds): declare the module free of them so it is dropped too.
  build: { rollupOptions: { treeshake: { moduleSideEffects: (id) => !id.endsWith("/src/ipc/mock-data.ts") } } },
  server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
});
