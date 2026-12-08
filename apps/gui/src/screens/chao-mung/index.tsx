import { useState } from "react";
import { HardDrive, Laptop, MonitorSmartphone, ShieldCheck } from "lucide-react";
import { t } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import "./style.css";

const ROLES = [
  { id: "old", icon: Laptop },
  { id: "new", icon: MonitorSmartphone },
  { id: "drive", icon: HardDrive },
] as const;

export function Welcome() {
  const [role, setRole] = useState<(typeof ROLES)[number]["id"]>("new");

  return (
    <Panel
      className="welcome"
      footer={
        <>
          <p className="panel__footer-info">
            <span>
              <ShieldCheck size={16} strokeWidth={1.75} className="welcome__note-icon" /> {t("welcome.note")}
            </span>
          </p>
          <button className="btn btn--primary" onClick={() => step("chao-mung", 1)}>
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
            <input
              type="radio"
              name="role"
              value={id}
              checked={role === id}
              onChange={() => setRole(id)}
            />
            <span className="welcome__role-icon">
              <Icon size={40} strokeWidth={1.25} />
            </span>
            <span className="welcome__role-title">{t(`welcome.${id}`)}</span>
            <span className="welcome__role-desc">{t(`welcome.${id}Desc`)}</span>
          </label>
        ))}
      </div>
    </Panel>
  );
}
