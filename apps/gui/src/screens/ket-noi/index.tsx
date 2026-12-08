import { useState } from "react";
import { Cable, EthernetPort, LoaderCircle, Monitor, Wifi } from "lucide-react";
import { formatSpeed, t } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import mock from "./mock.json";
import "./style.css";

const VIA_ICON = { wifi: Wifi, ethernet: EthernetPort, usb: Cable } as const;
type Via = keyof typeof VIA_ICON;

export function Connect() {
  const [picked, setPicked] = useState<string | null>(null);
  const device = mock.devices.find((d) => d.id === picked);

  return (
    <Panel
      title={t("connect.title")}
      subtitle={t("connect.subtitle")}
      footer={
        <>
          <span className="panel__footer-info" />
          <button className="btn" onClick={() => step("ket-noi", -1)}>
            {t("common.back")}
          </button>
        </>
      }
    >
      <div className="connect">
        <div>
          <h2 className="section-title connect__found">
            {t("connect.found")}
            <span className="faint connect__searching">
              <LoaderCircle size={14} className="spin" aria-hidden="true" /> {t("connect.searching")}
            </span>
          </h2>
          <div className="connect__devices" role="radiogroup" aria-label={t("connect.found")}>
            {mock.devices.map((d) => {
              const Icon = VIA_ICON[d.via as Via];
              return (
                <label key={d.id} className="choice connect__device">
                  <input
                    type="radio"
                    name="device"
                    checked={picked === d.id}
                    onChange={() => setPicked(d.id)}
                  />
                  <span className="tile connect__tile">
                    <Monitor size={20} strokeWidth={1.5} />
                  </span>
                  <span className="row__main">
                    <span className="row__title">{d.name}</span>
                    <span className="row__sub">
                      {d.os} · {d.ip}
                    </span>
                  </span>
                  <span className="connect__via">
                    <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
                    {t(`connect.via.${d.via as Via}`)}
                    <span className="faint">{t("connect.speed", { speed: formatSpeed(d.bytesPerSec) })}</span>
                  </span>
                </label>
              );
            })}
          </div>

          <form className="connect__manual" onSubmit={(e) => e.preventDefault()}>
            <label htmlFor="manual-ip" className="section-title">
              {t("connect.manual")}
            </label>
            <div className="connect__manual-row">
              <input
                id="manual-ip"
                className="input mono"
                inputMode="decimal"
                placeholder={t("connect.manualPlaceholder")}
              />
              <button className="btn" type="submit">
                {t("connect.manualConnect")}
              </button>
            </div>
          </form>
        </div>

        <aside className="card connect__pair" aria-live="polite">
          {device ? (
            <>
              <h2 className="card__title">{t("connect.pairTitle")}</h2>
              <p className="muted">{t("connect.pairWith", { name: device.name })}</p>
              <p className="connect__code mono" aria-label={mock.code.split("").join(" ")}>
                {mock.code.split("").map((c, i) => (
                  <span key={i} aria-hidden="true">
                    {c}
                  </span>
                ))}
              </p>
              <p className="muted connect__hint">{t("connect.pairHint")}</p>
              <div className="connect__pair-actions">
                <button className="btn" onClick={() => setPicked(null)}>
                  {t("connect.noMatch")}
                </button>
                <button className="btn btn--primary" onClick={() => step("ket-noi", 1)}>
                  {t("connect.match")}
                </button>
              </div>
            </>
          ) : (
            <p className="faint connect__empty">{t("connect.pairEmpty")}</p>
          )}
        </aside>
      </div>
    </Panel>
  );
}
