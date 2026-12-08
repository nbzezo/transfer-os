import { t, type Key } from "../i18n";

export type TagColor = "green" | "yellow" | "red";

/** Xanh/Vàng/Đỏ compatibility tag: color plus a word, reason in the tooltip. */
export function Tag({ id, color, reason }: { id?: string; color: TagColor; reason?: string }) {
  const why = reason ? t(`tags.reason.${reason}` as Key) : undefined;
  return (
    <span id={id} className={`tag tag--${color}`} title={why}>
      {t(`tags.${color}`)}
      {why && <span className="sr-only">: {why}</span>}
    </span>
  );
}
