import { useState } from "react";
import { KeyRound, Lock } from "lucide-react";
import { formatDate, t } from "../../i18n";
import type { BaseCandidate, Call } from "../../ipc";
import { PackageWarning, PACKAGE_WARNING } from "../../ui/PackageWarning";
import { Sheet } from "../../ui/Sheet";
import {
  mustEncrypt,
  NETWORK_INCREMENTAL,
  PACKAGE_KINDS,
  sendProblem,
  sendsEncrypted,
  startCall,
  type PackageKind,
  type SendForm,
} from "./export";

/** How a pre-sync the new machine holds is named: its day, and the old machine's name only when the agent gave one. */
const baseLabel = (b: BaseCandidate) =>
  b.source_hostname
    ? t("sendSheet.baseFrom", { name: b.source_hostname, date: formatDate(b.created_unix) })
    : t("sendSheet.baseDate", { date: formatDate(b.created_unix) });

/**
 * Old machine, network: what to send before `start` (ADR 0015 mục 1, 7; ADR 0016 mục 5–7). Encrypted by default;
 * sending a full package in the clear takes an explicit tick and shows the ADR 0008 §5 warning. Pre-sync and
 * hand-over over the network are always encrypted (the agent refuses them without a password). The pre-sync
 * packages the new machine holds (`TargetInfo.base_candidates`) are shown only once "Bàn giao" is picked. The
 * password stays in this sheet's state for one call and is cleared before it goes, and when the sheet closes.
 */
export function SendSheet({
  open: shown,
  candidates,
  onClose,
  onSend,
}: {
  open: boolean;
  candidates: readonly BaseCandidate[];
  onClose: () => void;
  /** Sends the plan and this call; resolves with the text to show when it failed. */
  onSend: (c: Extract<Call, { method: "start" }>) => Promise<string | null>;
}) {
  const [kind, setKind] = useState<PackageKind>("full");
  const [base, setBase] = useState("");
  const [encrypt, setEncrypt] = useState(true);
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const encrypted = sendsEncrypted({ kind, encrypt });
  const listed = candidates.some((b) => b.package_id === base);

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
    // A pre-sync the new machine no longer lists cannot be the base: pick again.
    const form: SendForm = { kind, base: listed ? base : "", encrypt, password, again };
    const problem = sendProblem(form);
    if (problem) {
      setError(problem === "baseRequired" ? t("sendSheet.problem.baseRequired") : t(`export.problem.${problem}`));
      return;
    }
    setBusy(true);
    setError(null);
    const c = startCall(form);
    forget(); // one call: the password is not kept for a retry, also when the call fails (ADR 0015 mục 7)
    const failed = await onSend(c);
    setBusy(false);
    setError(failed);
  }

  return (
    <Sheet open={shown} onClose={close} label={t("sendSheet.title")}>
      <form
        className="export"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className="sheet__header">
          <h2 className="card__title">{t("sendSheet.title")}</h2>
        </div>
        <div className="sheet__body export__body">
          {NETWORK_INCREMENTAL && (
            <fieldset className="export__kinds">
              <legend className="section-title">{t("export.kind")}</legend>
              {PACKAGE_KINDS.map((k) => (
                <label key={k} className="export__kind">
                  <input type="radio" name="send-kind" checked={kind === k} onChange={() => setKind(k)} />
                  <span className="row__main">
                    <span className="row__title">{t(`export.kindDesc.${k}`)}</span>
                    <span className="row__sub">{t(`sendSheet.kindHint.${k}`)}</span>
                  </span>
                </label>
              ))}
            </fieldset>
          )}

          {kind === "handover" && (
            <div className="export__base">
              {candidates.length > 0 ? (
                <fieldset className="export__kinds">
                  <legend className="section-title">{t("sendSheet.base")}</legend>
                  {candidates.map((b) => (
                    <label key={b.package_id} className="export__kind">
                      <input
                        type="radio"
                        name="send-base"
                        checked={base === b.package_id}
                        onChange={() => setBase(b.package_id)}
                      />
                      <span className="row__main row__title">{baseLabel(b)}</span>
                    </label>
                  ))}
                </fieldset>
              ) : (
                <p className="muted">{t("sendSheet.noBase")}</p>
              )}
              <p className="muted export__limit">{t("export.handoverLimit")}</p>
            </div>
          )}

          {mustEncrypt(kind) ? (
            <p className="export__must-encrypt">
              <Lock size={16} aria-hidden="true" /> {t("sendSheet.mustEncrypt")}
            </p>
          ) : (
            <label className="export__no-encrypt">
              <input type="checkbox" checked={!encrypt} onChange={(e) => setEncrypt(!e.target.checked)} />
              {t("export.noEncrypt")}
            </label>
          )}

          {encrypted ? (
            <div className="export__password">
              <label htmlFor="send-password" className="export__label">
                {t("export.password")}
              </label>
              <input
                id="send-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-describedby="send-password-hint"
              />
              <label htmlFor="send-again" className="export__label">
                {t("export.passwordAgain")}
              </label>
              <input
                id="send-again"
                className="input"
                type="password"
                autoComplete="new-password"
                value={again}
                onChange={(e) => setAgain(e.target.value)}
              />
              <p id="send-password-hint" className="faint">
                {t("export.passwordHint")}
              </p>
              {/* ADR 0016 mục 6: the old machine opens the pre-sync with this password to send only the changes. */}
              {kind === "handover" && <p className="export__same">{t("export.handoverPassword")}</p>}
              <p className="export__recovery">
                <KeyRound size={16} aria-hidden="true" /> {t("export.noRecovery")}
              </p>
            </div>
          ) : (
            <PackageWarning link="send" />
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
            aria-describedby={encrypted ? undefined : PACKAGE_WARNING}
          >
            {t("select.send")}
          </button>
        </div>
      </form>
    </Sheet>
  );
}
