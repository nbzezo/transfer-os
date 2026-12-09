import { useEffect, useState } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Copy, Minus, Settings, Square, X } from "lucide-react";
import { t, type Key } from "../i18n";
import { flow, go, leaveSettings, type FlowId, type ScreenId } from "../nav";

const win = isTauri() ? getCurrentWindow() : null;

/** Custom-drawn title bar: macOS-style minimal, Windows caption buttons on the right. */
export function TitleBar({ screen }: { screen: ScreenId }) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    if (!win) return;
    const sync = () => win.isMaximized().then(setMaximized);
    sync();
    const off = win.onResized(sync);
    return () => void off.then((f) => f());
  }, []);

  const steps = flow();
  const index = steps.indexOf(screen as FlowId);

  return (
    <header className="titlebar" data-tauri-drag-region>
      <div className="titlebar__app" data-tauri-drag-region>
        <img src="/app-icon.svg" alt="" data-tauri-drag-region />
        <span data-tauri-drag-region>{t("app.name")}</span>
      </div>

      <div className="titlebar__center" data-tauri-drag-region>
        {index >= 0 && (
          <div className="steps" data-tauri-drag-region>
            <span data-tauri-drag-region>
              {t("app.stepOf", { n: index + 1, total: steps.length })} · {t(`steps.${screen}` as Key)}
            </span>
            <div className="steps__dots" aria-hidden="true" data-tauri-drag-region>
              {steps.map((id, i) => (
                <span
                  key={id}
                  className="steps__dot"
                  data-state={i < index ? "done" : i === index ? "current" : "todo"}
                  data-tauri-drag-region
                />
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="titlebar__tools">
        <button
          className="btn btn--plain btn--icon"
          aria-label={t("app.settings")}
          title={t("app.settings")}
          aria-current={screen === "cai-dat" ? "page" : undefined}
          onClick={() => (screen === "cai-dat" ? leaveSettings() : go("cai-dat"))}
        >
          <Settings size={18} strokeWidth={1.75} />
        </button>
      </div>

      <div className="caption-buttons">
        <button aria-label={t("app.minimize")} title={t("app.minimize")} onClick={() => win?.minimize()}>
          <Minus size={16} strokeWidth={1.5} />
        </button>
        <button
          aria-label={maximized ? t("app.restore") : t("app.maximize")}
          title={maximized ? t("app.restore") : t("app.maximize")}
          onClick={() => win?.toggleMaximize()}
        >
          {maximized ? <Copy size={14} strokeWidth={1.5} /> : <Square size={13} strokeWidth={1.5} />}
        </button>
        <button
          className="caption-close"
          aria-label={t("app.close")}
          title={t("app.close")}
          onClick={() => win?.close()}
        >
          <X size={17} strokeWidth={1.5} />
        </button>
      </div>
    </header>
  );
}
