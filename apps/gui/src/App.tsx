import { useEffect } from "react";
import { useScreen, type ScreenId } from "./nav";
import { TitleBar } from "./ui/TitleBar";
import { Welcome } from "./screens/chao-mung";
import { Connect } from "./screens/ket-noi";
import { Scan } from "./screens/quet";
import { Select } from "./screens/chon";
import { Preflight } from "./screens/kiem-tra";
import { Apply, Receive, Send } from "./screens/dang-chuyen";
// Listens for `package_ready` from app start (ADR 0011 mục 2).
import "./screens/dang-nhan/package";
import { Done } from "./screens/hoan-tat";
import { SettingsLog } from "./screens/cai-dat";

const SCREENS: Record<ScreenId, () => React.JSX.Element> = {
  "chao-mung": Welcome,
  "ket-noi": Connect,
  quet: Scan,
  chon: Select,
  "dang-gui": Send,
  "dang-nhan": Receive,
  "kiem-tra": Preflight,
  "dang-chuyen": Apply,
  "hoan-tat": Done,
  "cai-dat": SettingsLog,
};

export function App() {
  const screen = useScreen();
  const Screen = SCREENS[screen];

  // Move focus to the new screen's heading so keyboard and screen reader users land on it.
  useEffect(() => {
    document.getElementById("panel-title")?.focus({ preventScroll: true });
  }, [screen]);

  return (
    <div className="window">
      <TitleBar screen={screen} />
      <main className="stage" key={screen}>
        <Screen />
      </main>
    </div>
  );
}
