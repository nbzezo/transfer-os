import { useEffect } from "react";
import { useScreen, type ScreenId } from "./nav";
import { TitleBar } from "./ui/TitleBar";
import { Welcome } from "./screens/chao-mung";
import { Connect } from "./screens/ket-noi";
import { Scan } from "./screens/quet";
import { Select } from "./screens/chon";
import { Preflight } from "./screens/kiem-tra";
import { Transfer } from "./screens/dang-chuyen";
import { Done } from "./screens/hoan-tat";
import { SettingsLog } from "./screens/cai-dat";

const SCREENS: Record<ScreenId, () => React.JSX.Element> = {
  "chao-mung": Welcome,
  "ket-noi": Connect,
  quet: Scan,
  chon: Select,
  "kiem-tra": Preflight,
  "dang-chuyen": Transfer,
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
