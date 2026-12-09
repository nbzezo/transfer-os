import { useEffect, useState } from "react";
import { FolderOpen, HardDrive, Laptop, LoaderCircle, MonitorSmartphone, ShieldCheck } from "lucide-react";
import { isTauri } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { t } from "../../i18n";
import { call, expect, IpcFailure, PROTOCOL } from "../../ipc";
import { go, step } from "../../nav";
import { Panel } from "../../ui/Panel";
import { setDriveDir, setMachineLink, setMachineRole } from "./role";
import "./style.css";

const ROLES = [
  { id: "old", icon: Laptop },
  { id: "new", icon: MonitorSmartphone },
  { id: "drive", icon: HardDrive },
] as const;

/** Text for a failed call: our own wording for a version mismatch, the agent's Vietnamese message otherwise. */
function failureText(e: unknown) {
  if (e instanceof IpcFailure) return e.code === "protocol_mismatch" ? t("welcome.protocolMismatch") : e.message;
  return t("welcome.agentError");
}

export function Welcome() {
  const [role, setRole] = useState<(typeof ROLES)[number]["id"]>("new");
  const [job, setJob] = useState<"export" | "import">("export");
  const [dir, setDir] = useState("");
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
    try {
      expect(await call({ method: "import_from", params: { dir: dir.trim() } }), "ok");
      setMachineRole("target");
      go("dang-nhan"); // opens the package, then `package_ready`
    } catch (e) {
      setError(failureText(e));
      setBusy(false);
    }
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
            disabled={!ready || busy || (role === "drive" && !dir.trim())}
            onClick={next}
          >
            {t("common.continue")}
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
              onChange={(e) => setDir(e.target.value)}
              placeholder={t("welcome.driveDirPlaceholder")}
            />
            {isTauri() && (
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  const picked = await open({ directory: true, title: t("welcome.driveDir") });
                  if (typeof picked === "string") setDir(picked);
                }}
              >
                <FolderOpen size={16} aria-hidden="true" />
                {t("welcome.drivePick")}
              </button>
            )}
          </div>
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
