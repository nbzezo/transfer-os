import { useState } from "react";
import { FolderOpen, KeyRound } from "lucide-react";
import { isTauri } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { t } from "../../i18n";
import type { Call } from "../../ipc";
import { PackageWarning, PACKAGE_WARNING } from "../../ui/PackageWarning";
import { Sheet } from "../../ui/Sheet";
import { exportCall, exportProblem, PACKAGE_KINDS, type ExportForm, type PackageKind } from "./export";

/**
 * Old machine, drive: what to write before `export_to` (ADR 0015 mục 7, ADR 0016 mục 5–8). Encrypted by default
 * on every kind; writing it in the clear takes an explicit tick and shows the ADR 0008 §5 warning. The password
 * stays in this sheet's state for one call and is cleared after it, and when the sheet closes.
 */
export function ExportSheet({
  open: shown,
  dir,
  onClose,
  onExport,
}: {
  open: boolean;
  dir: string;
  onClose: () => void;
  /** Sends the plan and this call; resolves with the text to show when it failed. */
  onExport: (c: Extract<Call, { method: "export_to" }>) => Promise<string | null>;
}) {
  const [kind, setKind] = useState<PackageKind>("full");
  const [baseDir, setBaseDir] = useState("");
  const [encrypt, setEncrypt] = useState(true);
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const forget = () => {
    setPassword("");
    setAgain("");
  };

  function close() {
    forget();
    setError(null);
    onClose();
  }

  async function submit() {
    const form: ExportForm = { dir, kind, baseDir, encrypt, password, again };
    const problem = exportProblem(form);
    if (problem) {
      setError(t(`export.problem.${problem}`));
      return;
    }
    setBusy(true);
    setError(null);
    const c = exportCall(form);
    forget(); // one call: the password is not kept for a retry (ADR 0015 mục 7)
    const failed = await onExport(c);
    setBusy(false);
    setError(failed);
  }

  return (
    <Sheet open={shown} onClose={close} label={t("export.title")}>
      <form
        className="export"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className="sheet__header">
          <h2 className="card__title">{t("export.title")}</h2>
        </div>
        <div className="sheet__body export__body">
          <fieldset className="export__kinds">
            <legend className="section-title">{t("export.kind")}</legend>
            {PACKAGE_KINDS.map((k) => (
              <label key={k} className="export__kind">
                <input type="radio" name="package-kind" checked={kind === k} onChange={() => setKind(k)} />
                <span className="row__main">
                  <span className="row__title">{t(`export.kindDesc.${k}`)}</span>
                  <span className="row__sub">{t(`export.kindHint.${k}`)}</span>
                </span>
              </label>
            ))}
          </fieldset>

          {kind === "handover" && (
            <div className="export__base">
              <label htmlFor="export-base" className="export__label">
                {t("export.baseDir")}
              </label>
              <div className="export__row">
                <input
                  id="export-base"
                  className="input mono"
                  value={baseDir}
                  onChange={(e) => setBaseDir(e.target.value)}
                  aria-describedby="export-base-hint"
                />
                {isTauri() && (
                  <button
                    className="btn"
                    type="button"
                    onClick={async () => {
                      const picked = await open({ directory: true, title: t("export.baseDir") });
                      if (typeof picked === "string") setBaseDir(picked);
                    }}
                  >
                    <FolderOpen size={16} aria-hidden="true" />
                    {t("welcome.drivePick")}
                  </button>
                )}
              </div>
              <p id="export-base-hint" className="faint">
                {t("export.baseDirHint")}
              </p>
              <p className="muted export__limit">{t("export.handoverLimit")}</p>
            </div>
          )}

          <label className="export__no-encrypt">
            <input type="checkbox" checked={!encrypt} onChange={(e) => setEncrypt(!e.target.checked)} />
            {t("export.noEncrypt")}
          </label>

          {encrypt ? (
            <div className="export__password">
              <label htmlFor="export-password" className="export__label">
                {t("export.password")}
              </label>
              <input
                id="export-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-describedby="export-password-hint"
              />
              <label htmlFor="export-again" className="export__label">
                {t("export.passwordAgain")}
              </label>
              <input
                id="export-again"
                className="input"
                type="password"
                autoComplete="new-password"
                value={again}
                onChange={(e) => setAgain(e.target.value)}
              />
              <p id="export-password-hint" className="faint">
                {t("export.passwordHint")}
              </p>
              {/* ADR 0016: a hand-over is encrypted exactly when its pre-sync is, with the same password. */}
              {kind === "handover" && <p className="export__same">{t("export.handoverPassword")}</p>}
              <p className="export__recovery">
                <KeyRound size={16} aria-hidden="true" /> {t("export.noRecovery")}
              </p>
            </div>
          ) : (
            <PackageWarning link="drive" />
          )}

          {error && (
            <p className="export__error" role="alert">
              {error}
            </p>
          )}
        </div>
        <div className="sheet__footer">
          <button className="btn" type="button" onClick={close}>
            {t("common.cancel")}
          </button>
          <button
            className="btn btn--primary"
            type="submit"
            disabled={busy}
            aria-describedby={encrypt ? undefined : PACKAGE_WARNING}
          >
            {t("select.export")}
          </button>
        </div>
      </form>
    </Sheet>
  );
}
