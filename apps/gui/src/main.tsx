import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";
import { t } from "./i18n";
import { mockRefused, uiStateStore } from "./ipc";
import { initUiState } from "./uiState.ts";

type Appearance = { glass: boolean; accent: string | null };

/** Windows accent and glass state from src-tauri; the plain browser gets a stand-in. */
async function applyAppearance() {
  const root = document.documentElement;
  if (!isTauri()) {
    root.dataset.host = "browser";
    // ?glass=off previews the solid fallback (Transparency effects off).
    root.dataset.glass = new URLSearchParams(location.search).get("glass") ?? "on";
    return;
  }
  // Solid until Windows says glass is on, so a failed call never leaves a see-through window.
  root.dataset.glass = "off";
  // Windows Settings changed while the app is open (src-tauri watches them).
  await listen<Appearance>("appearance", (e) => show(e.payload));
  show(await invoke<Appearance>("appearance"));
}

function show(a: Appearance) {
  const root = document.documentElement;
  root.dataset.glass = a.glass ? "on" : "off";
  if (a.accent) root.style.setProperty("--accent", a.accent);
  else root.style.removeProperty("--accent");
}

// Release build inside Tauri: no browser context menu (its Refresh would reload the page, and a reload is not a
// user path; the browser keys are off in src-tauri). The dev build keeps it for DevTools.
if (isTauri() && !import.meta.env.DEV) document.addEventListener("contextmenu", (e) => e.preventDefault());

// Render even if the appearance call fails: defaults in tokens.css still work. Screen state first: screens read
// it while rendering (role, open package), also after a reload. A release that carries the mock shows only an
// error (src/ipc/select.ts).
Promise.allSettled([applyAppearance(), initUiState(uiStateStore)]).finally(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>{mockRefused ? <MockRefused /> : <App />}</StrictMode>,
  ),
);

function MockRefused() {
  return (
    <main className="mock-refused" role="alert">
      <h1>{t("app.mockRefused.title")}</h1>
      <p>{t("app.mockRefused.body")}</p>
    </main>
  );
}
