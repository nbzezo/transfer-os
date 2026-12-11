import { useEffect, useId, useState } from "react";
import { Lock, PackageOpen } from "lucide-react";
import { formatDate, t } from "../../i18n";
import { call, expect, IpcFailure, useIpcEvent, type ReceivedPackage } from "../../ipc";
import { failureText } from "../../ui/failure";
import { Panel } from "../../ui/Panel";
import { isLockedOut, lockOut, openedInSession } from "./package";
import { openable, receivedName } from "./received";
import "./style.css";

/**
 * New machine: an encrypted package came over the network (`package_locked`, ADR 0015 mục 7, ADR 0016 mục 5). Not
 * opened at once: the name of the old machine and whether it is a pre-sync are only known after `unlock`.
 */
export function LockedPanel({ id }: { id: string }) {
  return (
    <Panel title={t("locked.title")}>
      <div className="locked">
        <div className="locked__intro" role="status">
          <Lock size={40} strokeWidth={1.5} className="locked__icon" aria-hidden="true" />
          <p className="locked__body">{t("locked.body")}</p>
          <p className="muted">{t("locked.later")}</p>
        </div>
        <ReceivedPackages first={id} />
      </div>
    </Panel>
  );
}

/**
 * Encrypted packages received over the network that can still be opened here (`list_received`), each with its own
 * "Mở gói". `first`: the package that just came, listed first even before the agent's list answers. Shows nothing
 * when there is none.
 */
export function ReceivedPackages({ first }: { first?: string }) {
  const [list, setList] = useState<ReceivedPackage[] | null>(null);
  const [error, setError] = useState(false);

  function load() {
    call({ method: "list_received" }).then(
      (r) => {
        setList(expect(r, "received"));
        setError(false);
      },
      () => setError(true),
    );
  }
  useEffect(load, []);
  useIpcEvent((e) => {
    if (e.event === "package_locked") load();
  });

  const rows = openable(list ?? [], openedInSession);
  const ordered = first
    ? [rows.find((p) => p.package_id === first) ?? { package_id: first }, ...rows.filter((p) => p.package_id !== first)]
    : rows;
  if (ordered.length === 0) return error ? <p className="muted">{t("locked.listError")}</p> : null;

  return (
    <section className="locked__list" aria-labelledby="locked-list-title">
      <h2 id="locked-list-title" className="card__title">
        {t("locked.earlier")}
      </h2>
      {!first && <p className="muted">{t("locked.earlierHint")}</p>}
      <ul className="list">
        {ordered.map((p) => (
          <UnlockRow key={p.package_id} pkg={p} />
        ))}
      </ul>
    </section>
  );
}

/** Name of a listed package; the one that just came before the agent's list answers has none yet. */
function name(p: ReceivedPackage | { package_id: string }) {
  if (!("received_unix" in p)) return t("locked.justNow");
  const n = receivedName(p);
  return t(n.key, { name: n.name, date: formatDate(n.at) });
}

/**
 * "Mở gói", then the password, then `unlock`. The password lives in this row's state until the call goes and is
 * cleared before it, also when the call fails (ADR 0015 mục 7). Wrong passwords and the agent's third-wrong refusal
 * show the agent's own sentence, nothing added; after that refusal this package's "Mở gói" stays off.
 */
function UnlockRow({ pkg }: { pkg: ReceivedPackage | { package_id: string } }) {
  const id = pkg.package_id;
  const field = useId();
  const [asking, setAsking] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [out, setOut] = useState(() => isLockedOut(id));
  const full = "received_unix" in pkg ? pkg : null;

  async function unlock() {
    const typed = password;
    setPassword("");
    setBusy(true);
    setError(null);
    try {
      expect(await call({ method: "unlock", params: { package_id: id, password: typed } }), "ok");
      // `package_ready` follows; Đang nhận moves on to Chọn (or the pre-sync waiting screen).
    } catch (e) {
      if (e instanceof IpcFailure && e.code === "invalid_state") {
        lockOut(id);
        setOut(true);
      }
      // The agent's own sentence for `wrong_password` and `invalid_state`; ours for the base errors.
      setError(failureText(e, t("welcome.agentError")));
      setBusy(false);
    }
  }

  return (
    <li className="row locked__row" data-package={id}>
      <PackageOpen size={20} strokeWidth={1.5} className="faint" aria-hidden="true" />
      <div className="row__main">
        <span className="row__title">{name(pkg)}</span>
        {full && (full.incremental || full.opened?.presync) && (
          <span className="row__sub">{t(full.incremental ? "locked.handover" : "locked.presync")}</span>
        )}
        {asking && (
          <form
            className="locked__form"
            onSubmit={(e) => {
              e.preventDefault();
              if (password && !busy && !out) void unlock();
            }}
          >
            <label htmlFor={field} className="export__label">
              {t("locked.password")}
            </label>
            <div className="locked__field">
              <input
                id={field}
                className="input"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={password}
                disabled={busy || out}
                onChange={(e) => setPassword(e.target.value)}
                aria-describedby={`${field}-hint`}
              />
              <button className="btn btn--primary" type="submit" disabled={busy || out || !password}>
                {busy ? t("locked.unlocking") : t("locked.unlock")}
              </button>
            </div>
            <p id={`${field}-hint`} className="faint">
              {t("locked.passwordPrompt")}
            </p>
          </form>
        )}
        {error && (
          <p className="locked__error" role="alert">
            {error}
          </p>
        )}
      </div>
      {!asking && (
        <button
          className="btn"
          disabled={out}
          onClick={() => {
            setAsking(true);
            setError(null);
          }}
        >
          {t("locked.open")}
        </button>
      )}
    </li>
  );
}
