import { TriangleAlert } from "lucide-react";
import { t } from "../i18n";
import type { Link } from "../screens/chao-mung/role";
import "./PackageWarning.css";

/** Id of the detail, for `aria-describedby` on the button that makes this machine write the package. */
export const PACKAGE_WARNING = "package-warning-detail";

/**
 * ADR 0008 §5: the package is not encrypted yet (P6-2). Shown wherever this machine is about to write it to disk,
 * never closable, never blocking: Chọn on the old machine before writing to the drive, Kiểm tra trước on the new
 * machine that received it over the network.
 */
export function PackageWarning({ link }: { link: Link }) {
  return (
    <section className="package-warning" role="note" aria-labelledby="package-warning-title">
      <TriangleAlert size={22} strokeWidth={1.75} className="package-warning__icon" aria-hidden="true" />
      <div className="row__main">
        <h2 id="package-warning-title" className="row__title">
          {t("preflight.packageWarning.title")}
        </h2>
        <p id={PACKAGE_WARNING} className="package-warning__detail">
          {t(`preflight.packageWarning.${link}`)}
        </p>
      </div>
    </section>
  );
}
