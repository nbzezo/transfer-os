import { useState } from "react";
import { CalendarClock } from "lucide-react";
import { t } from "../../i18n";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import { applyPresync, packageReady } from "./package";
import "./style.css";

/**
 * New machine holding a pre-sync package (ADR 0016 mục 5): nothing to choose or apply until the hand-over. "Áp bản
 * này" is there for when no hand-over will come, behind a confirmation: once applied, it cannot be the base of one.
 */
export function PresyncWait() {
  const [confirm, setConfirm] = useState(false);
  const from = packageReady()?.source.hostname ?? "";

  return (
    <>
      <Panel
        title={t("presync.title")}
        footer={
          <>
            <p className="panel__footer-info" />
            <button className="btn" onClick={() => setConfirm(true)}>
              {t("presync.apply")}
            </button>
          </>
        }
      >
        <div className="presync" role="status">
          <CalendarClock size={40} strokeWidth={1.5} className="presync__icon" aria-hidden="true" />
          <p className="presync__body">{t("presync.body", { name: from })}</p>
          <p className="muted">{t("presync.next")}</p>
        </div>
      </Panel>

      <Sheet open={confirm} onClose={() => setConfirm(false)} label={t("presync.applyTitle")}>
        <div className="sheet__header">
          <div className="row__main">
            <h2 className="card__title">{t("presync.applyTitle")}</h2>
            <p className="muted">{t("presync.applyBody")}</p>
          </div>
        </div>
        <div className="sheet__footer">
          <button className="btn" onClick={() => setConfirm(false)} autoFocus>
            {t("common.cancel")}
          </button>
          <button
            className="btn btn--primary"
            onClick={() => {
              applyPresync();
              go("chon");
            }}
          >
            {t("presync.apply")}
          </button>
        </div>
      </Sheet>
    </>
  );
}
