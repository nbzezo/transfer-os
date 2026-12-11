import { useEffect, useState } from "react";
import { Cable, EthernetPort, LoaderCircle, Monitor, Network, Wifi } from "lucide-react";
import { t } from "../../i18n";
import { call, expect, IpcFailure, useIpcEvent, type Event } from "../../ipc";
import { go, step } from "../../nav";
import { Panel } from "../../ui/Panel";
import { machineRole } from "../chao-mung/role";
import { openedInSession } from "../dang-nhan/package";
import { openable } from "../dang-nhan/received";
import "./style.css";

const LINK_ICON = { wifi: Wifi, ethernet: EthernetPort, cable: Cable, other: Network } as const;
type Peer = Extract<Event, { event: "peer_found" }>["data"];

const failureText = (e: unknown) => (e instanceof IpcFailure ? e.message : t("welcome.agentError"));

/** The source machine searches and picks a peer; the target waits to be found. Both compare the 6-digit code. */
export function Connect() {
  const [role] = useState(machineRole);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [picked, setPicked] = useState<string | null>(null);
  const [manual, setManual] = useState("");
  const [code, setCode] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  /** New machine: encrypted packages received earlier wait to be opened (ADR 0016 mục 5); no need to pair for them. */
  const [kept, setKept] = useState(false);

  function pair(peer?: string) {
    call({ method: "pair", params: { role, peer } })
      .then((r) => expect(r, "ok"))
      .catch((e) => setNotice(failureText(e)));
  }

  useEffect(() => pair(), []); // once on open: source starts searching, target starts waiting
  useEffect(() => {
    if (role !== "target") return;
    let live = true;
    call({ method: "list_received" }).then(
      (r) => live && setKept(openable(expect(r, "received"), openedInSession).length > 0),
      () => {}, // only a shortcut; Đang nhận lists them too
    );
    return () => {
      live = false;
    };
  }, [role]);

  /** Back to the start of pairing: the source searches again, the target waits again. */
  function restart(why: string | null) {
    setCode(null);
    setPicked(null);
    setConfirmed(false);
    setNotice(why);
    pair();
  }

  useIpcEvent((e) => {
    if (e.event === "peer_found") setPeers((ps) => (ps.some((p) => p.addr === e.data.addr) ? ps : [...ps, e.data]));
    else if (e.event === "pairing_code") setCode(e.data.code);
    else if (e.event === "paired") step("ket-noi", 1);
    else if (e.event === "unpaired") restart(t(`connect.unpaired.${e.data.reason}`));
  });

  /** ADR 0009 mục 2: stop pairing so the agent closes its port and firewall rule. */
  async function cancelPair() {
    try {
      expect(await call({ method: "cancel_pair" }), "ok");
      return true;
    } catch (e) {
      setNotice(failureText(e));
      return false;
    }
  }

  function pick(addr: string) {
    setPicked(addr);
    setCode(null); // a code from before the pick belongs to no chosen peer
    setNotice(null);
    pair(addr);
  }

  async function confirm(matches: boolean) {
    setNotice(null);
    setConfirmed(matches);
    try {
      expect(await call({ method: "confirm_code", params: { matches } }), "ok");
      if (matches) return; // `paired` moves on
      setCode(null);
      setPicked(null);
      setNotice(t("connect.pairRejected"));
      if (role === "target") pair(); // wait for the old machine again
    } catch (e) {
      setConfirmed(false);
      setNotice(failureText(e));
    }
  }

  const showCode = code && (role === "target" || picked);
  const name = peers.find((p) => p.addr === picked)?.name ?? picked;

  return (
    <Panel
      title={t(`connect.${role}.title`)}
      subtitle={t(`connect.${role}.subtitle`)}
      footer={
        <>
          <span className="panel__footer-info" />
          <button className="btn" onClick={() => void cancelPair().finally(() => step("ket-noi", -1))}>
            {t("common.back")}
          </button>
        </>
      }
    >
      <div className="connect">
        {role === "source" ? (
          <div>
            <h2 className="section-title connect__found">
              {t("connect.found")}
              <span className="faint connect__searching">
                <LoaderCircle size={14} className="spin" aria-hidden="true" /> {t("connect.searching")}
              </span>
            </h2>
            <div className="connect__devices" role="radiogroup" aria-label={t("connect.found")}>
              {peers.map((p) => {
                const Icon = LINK_ICON[p.link];
                return (
                  <label key={p.addr} className="choice connect__device">
                    <input type="radio" name="device" checked={picked === p.addr} onChange={() => pick(p.addr)} />
                    <span className="tile connect__tile">
                      <Monitor size={20} strokeWidth={1.5} />
                    </span>
                    <span className="row__main">
                      <span className="row__title">{p.name}</span>
                      <span className="row__sub mono">{p.addr}</span>
                    </span>
                    <span className="connect__via">
                      <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
                      {t(`connect.via.${p.link}`)}
                    </span>
                  </label>
                );
              })}
            </div>

            <form
              className="connect__manual"
              onSubmit={(e) => {
                e.preventDefault();
                if (manual.trim()) pick(manual.trim());
              }}
            >
              <label htmlFor="manual-ip" className="section-title">
                {t("connect.manual")}
              </label>
              <div className="connect__manual-row">
                <input
                  id="manual-ip"
                  className="input mono"
                  inputMode="decimal"
                  required
                  value={manual}
                  onChange={(e) => setManual(e.target.value)}
                  placeholder={t("connect.manualPlaceholder")}
                />
                <button className="btn" type="submit">
                  {t("connect.manualConnect")}
                </button>
              </div>
            </form>
          </div>
        ) : (
          <div>
            {!code && (
              <p className="muted connect__waiting">
                <LoaderCircle size={16} className="spin" aria-hidden="true" /> {t("connect.target.waiting")}
              </p>
            )}
            {kept && (
              <p className="connect__kept">
                <span className="muted">{t("locked.connectHint")}</span>
                <button className="btn" onClick={() => void cancelPair().then((ok) => ok && go("dang-nhan"))}>
                  {t("locked.connectOpen")}
                </button>
              </p>
            )}
          </div>
        )}

        <aside className="card connect__pair" aria-live="polite">
          {showCode ? (
            <>
              <h2 className="card__title">{t("connect.pairTitle")}</h2>
              {role === "source" && <p className="muted">{t("connect.pairWith", { name: name! })}</p>}
              {/* read digit by digit, not as one big number */}
              <p className="sr-only">{code.split("").join(" ")}</p>
              <p className="connect__code mono" aria-hidden="true">
                {code.split("").map((c, i) => (
                  <span key={i}>{c}</span>
                ))}
              </p>
              <p className="muted connect__hint">{t(`connect.${role}.pairHint`)}</p>
              {confirmed && <p className="faint">{t("connect.pairWaitPeer")}</p>}
              <div className="connect__pair-actions">
                <button className="btn" disabled={confirmed} onClick={() => confirm(false)}>
                  {t("connect.noMatch")}
                </button>
                <button className="btn btn--primary" disabled={confirmed} onClick={() => confirm(true)}>
                  {t("connect.match")}
                </button>
              </div>
              <button
                className="btn btn--plain connect__cancel"
                onClick={async () => (await cancelPair()) && restart(t("connect.cancelled"))}
              >
                {t("connect.cancelPair")}
              </button>
            </>
          ) : (
            <p className="faint connect__empty">
              {role === "target" || picked ? t("connect.pairWaitCode") : t("connect.pairEmpty")}
            </p>
          )}
          {notice && <p className="connect__notice">{notice}</p>}
        </aside>
      </div>
    </Panel>
  );
}
