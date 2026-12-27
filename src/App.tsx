import { useCallback, useEffect, useLayoutEffect, useState } from "react";
import { useNusaProtect } from "./useNusaProtect";
import { Home } from "./views/Home";
import { SettingsView } from "./views/Settings";
import { Icon } from "./components/Icon";
import { Menu } from "./components/Menu";
import { api } from "./api";

/** Where Settings opens: a search, for links from an error. */
type View = { name: "home" } | { name: "settings"; search: string };

export default function App() {
  const [view, setView] = useState<View>({ name: "home" });
  const [notice, setNotice] = useState("");
  const openSettings = useCallback((search?: unknown) => {
    setView({ name: "settings", search: typeof search === "string" ? search : "" });
  }, []);
  const goHome = useCallback(() => setView({ name: "home" }), []);
  const nusa = useNusaProtect(openSettings);
  const { theme, textSize } = nusa.settings;

  useLayoutEffect(() => {
    const root = document.documentElement;
    if (theme === "system") delete root.dataset.theme;
    else root.dataset.theme = theme;
    root.style.fontSize = `${textSize}%`;
  }, [theme, textSize]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "," && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        openSettings();
      } else if (event.key === "Escape" && !event.defaultPrevented && view.name !== "home") {
        goHome();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [goHome, openSettings, view.name]);

  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(""), 5000);
    return () => clearTimeout(timer);
  }, [notice]);

  const clearDns = async () => {
    if (await nusa.act(api.clearDns)) setNotice("Name lookups were reset.");
  };
  const signOut = async () => {
    if (await nusa.act(api.signOut)) setNotice("Signed out. The next connection asks you to sign in.");
  };

  return (
    <>
      <header className="bar">
        {view.name === "home" ? (
          <>
            <img src="/icon.svg" alt="" width="22" height="22" />
            <span className="bar-title">NusaProtect</span>
            <button type="button" className="icon-button" aria-label="Settings" title="Settings" onClick={() => openSettings()}>
              <Icon name="settings" />
            </button>
            <Menu
              label="More"
              items={[
                { label: "Reset name lookups", hint: "When a public site opens through the VPN by mistake", run: clearDns },
                { label: "Sign out", hint: "Forget this session and disconnect", run: signOut },
                { label: "Quit NusaProtect", run: () => void api.quit() },
              ]}
            />
          </>
        ) : (
          <>
            <button type="button" className="icon-button" aria-label="Back" title="Back" onClick={goHome}>
              <Icon name="back" />
            </button>
            <h1 className="bar-title">Settings</h1>
          </>
        )}
      </header>
      {view.name === "home" ? (
        <Home nusa={nusa} openSettings={openSettings} signOut={signOut} />
      ) : (
        <SettingsView nusa={nusa} initialSearch={view.search} />
      )}
      <p className="notice" role="status">
        {notice}
      </p>
    </>
  );
}
