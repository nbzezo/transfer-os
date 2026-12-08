import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { invoke, isTauri } from "@tauri-apps/api/core";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";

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
  const a = await invoke<Appearance>("appearance");
  root.dataset.glass = a.glass ? "on" : "off";
  if (a.accent) root.style.setProperty("--accent", a.accent);
}

// Render even if the appearance call fails: defaults in tokens.css still work.
applyAppearance().finally(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  ),
);
