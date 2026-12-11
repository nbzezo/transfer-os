import { useEffect, useState } from "react";
import { FolderOpen, HardDrive, Laptop, LoaderCircle, MonitorSmartphone, ShieldCheck } from "lucide-react";
import { isTauri } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { t } from "../../i18n";
import { call, expect, IpcFailure, PROTOCOL } from "../../ipc";
import { go, step } from "../../nav";
import { failureText as agentText, type FailureWhere } from "../../ui/failure";
import { Panel } from "../../ui/Panel";
import { importCall, importNext, importReady, type BaseAsk } from "./importForm";
import { clearReopen, reopenRequested, setDriveDir, setMachineLink, setMachineRole } from "./role";
import "./style.css";

const ROLES = [
  { id: "old", icon: Laptop },
  { id: "new", icon: MonitorSmartphone },
  { id: "drive", icon: HardDrive },
] as const;

/** Text for a failed call: our own wording for a version mismatch, the agent's Vietnamese message otherwise. */
function failureText(e: unknown, where?: FailureWhere) {
  if (e instanceof IpcFailure && e.code === "protocol_mismatch") return t("welcome.protocolMismatch");
  return agentText(e, t("welcome.agentError"), where);
}

export function Welcome() {
  // Back from "Mở lại gói" (Kiểm tra trước): the new machine reads from the drive again, so that is picked already.
  const [role, setRole] = useState<(typeof ROLES)[number]["id"]>(() => (reopenRequested() ? "drive" : "new"));
  const [job, setJob] = useState<"export" | "import">(() => (reopenRequested() ? "import" : "export"));
  useEffect(clearReopen, []);
  const [dir, setDir] = useState("");
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Drive import of an encrypted package (ADR 0015 mục 7): `password_required` asks for the password, a wrong one
  // may be typed again, and after the agent's third `wrong_password` (`invalid_state`) nothing more is tried. The
  // password is kept only until the call that uses it.
  const [askPassword, setAskPassword] = useState(false);
  const [password, setPassword] = useState("");
  const [locked, setLocked] = useState(false);
  // Hand-over on the drive (ADR 0016 mục 7, P6-3 (a2)): the agent looks for its pre-sync beside it; when there is
  // none (`base_missing`) or it does not fit (`base_mismatch`), the user picks the pre-sync folder (`base_dir`).
  const [askBase, setAskBase] = useState<BaseAsk | null>(null);
  const [baseDir, setBaseDir] = useState("");
  // A password was typed and the call that used it failed: the field is empty again and says why.
  const [retyping, setRetyping] = useState(false);
  const importing = role === "drive" && job === "import";
  const form = { dir, baseDir, askPassword, password };

  useEffect(() => {
    let live = true;
    call({ method: "hello", params: { protocol: PROTOCOL } })
      .then((r) => {
        expect(r, "hello");
        if (live) setReady(true);
      })
      .catch((e) => live && setError(failureText(e)));
    return () => {
      live = false;
    };
  }, []);

  async function next() {
    setError(null);
    if (role !== "drive") {
      setMachineRole(role === "old" ? "source" : "target");
      setMachineLink("network");
      step("chao-mung", 1);
      return;
    }
    setMachineLink("drive"); // the drive replaces the network link, so there is nothing to pair
    if (job === "export") {
      // The old machine scans and chooses first; the package is written after Chọn (ADR 0011 mục 3).
      setMachineRole("source");
      setDriveDir(dir.trim());
      go("quet");
      return;
    }
    setBusy(true);
    const c = importCall(form, askBase);
    setPassword(""); // one call (ADR 0015 mục 7): a retry asks for it again
    try {
      expect(await call(c), "ok");
      setMachineRole("target");
      go("dang-nhan"); // opens the package, then `package_ready`
    } catch (e) {
      const asked = importNext(e, askPassword);
      setAskPassword(asked.askPassword);
      if (asked.askBase) setAskBase(asked.askBase);
      if (asked.locked) setLocked(true);
      setRetyping(askPassword);
      setError(e instanceof IpcFailure && e.code === "password_required" ? null : failureText(e, "drive-import"));
      setBusy(false);
    }
  }

  /** Another folder may hold another package: ask again only if that one is encrypted too. */
  function changeDir(value: string) {
    setDir(value);
    setAskPassword(false);
    setPassword("");
    setLocked(false);
    setAskBase(null);
    setBaseDir("");
    setRetyping(false);
    setError(null);
  }

  return (
    <Panel
      className="welcome"
      footer={
        <>
          <p className="panel__footer-info" aria-live="polite">
            {ready ? (
              <span>
                <ShieldCheck size={16} strokeWidth={1.75} className="welcome__note-icon" /> {t("welcome.note")}
              </span>
            ) : (
              !error && (
                <span>
                  <LoaderCircle size={16} className="spin welcome__note-icon" aria-hidden="true" />{" "}
                  {t("welcome.checking")}
                </span>
              )
            )}
          </p>
          <button
            className="btn btn--primary"
            disabled={
              !ready || busy || (role === "drive" && !dir.trim()) || (importing && !importReady(form, askBase, locked))
            }
            onClick={next}
          >
            {importing && (askPassword || askBase) ? t("import.open") : t("common.continue")}
          </button>
        </>
      }
    >
      <div className="welcome__hero">
        <img className="welcome__icon" src="/app-icon.svg" alt="" />
        <h1 id="panel-title" className="welcome__title" tabIndex={-1}>
          {t("welcome.title")}
        </h1>
        <p className="welcome__subtitle">{t("welcome.subtitle")}</p>
      </div>

      <div className="welcome__roles" role="radiogroup" aria-label={t("welcome.roleGroup")}>
        {ROLES.map(({ id, icon: Icon }) => (
          <label key={id} className="choice welcome__role">
            <input type="radio" name="role" value={id} checked={role === id} onChange={() => setRole(id)} />
            <span className="welcome__role-icon">
              <Icon size={40} strokeWidth={1.25} />
            </span>
            <span className="welcome__role-title">{t(`welcome.${id}`)}</span>
            <span className="welcome__role-desc">{t(`welcome.${id}Desc`)}</span>
          </label>
        ))}
      </div>

      {role === "drive" && (
        <fieldset className="welcome__drive">
          <legend className="section-title">{t("welcome.driveGroup")}</legend>
          {(["export", "import"] as const).map((id) => (
            <label key={id} className="welcome__drive-job">
              <input type="radio" name="drive-job" checked={job === id} onChange={() => setJob(id)} />
              {t(id === "export" ? "welcome.driveExport" : "welcome.driveImport")}
            </label>
          ))}
          <label htmlFor="drive-dir" className="welcome__drive-label">
            {t("welcome.driveDir")}
          </label>
          <div className="welcome__drive-row">
            <input
              id="drive-dir"
              className="input mono"
              value={dir}
              // Not while a call runs: its answer would set the asks of this folder on the next one.
              readOnly={busy}
              onChange={(e) => changeDir(e.target.value)}
              placeholder={t("welcome.driveDirPlaceholder")}
            />
            {isTauri() && (
              <button
                className="btn"
                type="button"
                disabled={busy}
                onClick={async () => {
                  const picked = await open({ directory: true, title: t("welcome.driveDir") });
                  if (typeof picked === "string") changeDir(picked);
                }}
              >
                <FolderOpen size={16} aria-hidden="true" />
                {t("welcome.drivePick")}
              </button>
            )}
          </div>
          {importing && askPassword && (
            <>
              <label htmlFor="import-password" className="welcome__drive-label">
                {t("import.password")}
              </label>
              <input
                id="import-password"
                className="input"
                type="password"
                autoComplete="off"
                value={password}
                disabled={locked}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => {
                  // The same rule as the button: no call without a pre-sync folder the agent said it needs.
                  if (e.key === "Enter" && !busy && importReady(form, askBase, locked)) void next();
                }}
                aria-describedby="import-password-hint"
              />
              <p id="import-password-hint" className="faint">
                {t(retyping && !locked ? "import.base.passwordAgain" : "import.passwordPrompt")}
              </p>
            </>
          )}
          {importing && askBase && (
            <div className="welcome__base" role="group" aria-labelledby="import-base-title">
              <p id="import-base-title" className="welcome__base-title">
                {t(askBase === "missing" ? "import.base.missingTitle" : "import.base.mismatchTitle")}
              </p>
              <label htmlFor="import-base" className="welcome__drive-label">
                {t("import.base.dir")}
              </label>
              <div className="welcome__drive-row">
                <input
                  id="import-base"
                  className="input mono"
                  value={baseDir}
                  readOnly={busy}
                  onChange={(e) => setBaseDir(e.target.value)}
                  aria-describedby={askBase === "missing" && !baseDir.trim() ? "import-base-hint" : undefined}
                />
                {isTauri() && (
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      const picked = await open({ directory: true, title: t("import.base.dir") });
                      if (typeof picked === "string") setBaseDir(picked);
                    }}
                  >
                    <FolderOpen size={16} aria-hidden="true" />
                    {t("welcome.drivePick")}
                  </button>
                )}
              </div>
              {askBase === "missing" && !baseDir.trim() && (
                <p id="import-base-hint" className="faint">
                  {t("import.base.dirRequired")}
                </p>
              )}
            </div>
          )}
        </fieldset>
      )}

      {error && (
        <p className="welcome__error" role="alert">
          {error}
        </p>
      )}
    </Panel>
  );
}
