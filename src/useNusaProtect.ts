import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { type ApiError, type Environment, type Status, type VpnState, api, toApiError } from "./api";
import { type Settings, connectOptions, loadDestination, loadSettings, storeDestination, storeSettings } from "./settings";

export const isConnected = (vpn: VpnState | null) => typeof vpn === "object" && vpn !== null && "connected" in vpn;
export const isIdle = (vpn: VpnState | null) =>
  vpn === "disconnected" ||
  (typeof vpn === "object" && vpn !== null && ("failed" in vpn || "unexpectedDisconnect" in vpn || "reconnectRequired" in vpn));

const ENVIRONMENT_GUESS = navigator.userAgent.includes("Windows")
  ? "windows"
  : navigator.userAgent.includes("Mac OS")
    ? "macos"
    : "linux";

/** State shared by the views, and what has to happen without a click. */
export function useNusaProtect(openSettings: () => void) {
  const [status, setStatus] = useState<Status | null>(null);
  const [environment, setEnvironment] = useState<Environment | null>(null);
  const [settings, setSettings] = useState(loadSettings);
  const [destination, setDestination] = useState(loadDestination);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  // Event handlers registered once still need the current values.
  const latest = useRef({ status, settings, destination, busy });
  latest.current = { status, settings, destination, busy };

  const run = useCallback(async (work: () => Promise<void>) => {
    if (latest.current.busy) return;
    latest.current.busy = true;
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (failure) {
      const problem = toApiError(failure);
      if (problem.kind !== "cancelled") setError(problem);
    } finally {
      latest.current.busy = false;
      setBusy(false);
    }
  }, []);

  const connect = useCallback(
    () =>
      run(() => {
        const { destination, settings } = latest.current;
        return api.connect(destination.portal, destination.gateway || null, connectOptions(settings));
      }),
    [run],
  );
  const switchGateway = useCallback((name: string) => run(() => api.switchGateway(name)), [run]);

  /** Actions that end quickly and only need their failure shown. */
  const act = useCallback(async (work: () => Promise<unknown>) => {
    setError(null);
    try {
      await work();
      return true;
    } catch (failure) {
      setError(toApiError(failure));
      return false;
    }
  }, []);

  const saveSettings = useCallback((change: Partial<Settings>) => {
    const next = { ...latest.current.settings, ...change };
    latest.current.settings = next;
    setSettings(next);
    storeSettings(next);
    const { hidpi, startMinimized, symbolicTrayIcon } = next;
    api.saveLaunchSettings({ hidpi, startMinimized, symbolicTrayIcon }).catch((failure) => setError(toApiError(failure)));
  }, []);

  const saveDestination = useCallback((change: Partial<ReturnType<typeof loadDestination>>) => {
    const next = { ...latest.current.destination, ...change };
    latest.current.destination = next;
    setDestination(next);
    storeDestination(next);
  }, []);

  useEffect(() => {
    let launched = false;
    let answeredReconnect = "";

    const apply = (next: Status) => {
      setStatus(next);
      const { vpn } = next;
      if (vpn === null) return;
      const { settings, destination } = latest.current;

      if (typeof vpn === "object" && "connected" in vpn) {
        const { gateways } = vpn.connected.info;
        if (gateways.length > 0 && JSON.stringify(gateways) !== JSON.stringify(destination.gateways)) {
          saveDestination({ gateways });
        }
      }
      // Decided once, on the first known state: never undo a later disconnect.
      if (!launched) {
        launched = true;
        if (vpn === "disconnected" && settings.autoConnect && destination.portal) void connect();
      }
      // The gateway ended the session. Try to come back once; the session may
      // still be good enough to need no sign-in.
      if (typeof vpn === "object" && "reconnectRequired" in vpn) {
        const { owner, attempt } = vpn.reconnectRequired;
        const request = `${owner}:${attempt}`;
        if (request !== answeredReconnect && destination.portal) {
          answeredReconnect = request;
          void connect();
        }
      }
    };

    const connectIfIdle = () => {
      if (latest.current.destination.portal && isIdle(latest.current.status?.vpn ?? null)) void connect();
    };
    const subscriptions = [
      listen<Status>("status", (event) => apply(event.payload)),
      listen("connect-requested", connectIfIdle),
      listen("resume-connection", () => {
        if (latest.current.settings.resumeOnWake) connectIfIdle();
      }),
      listen("open-settings", openSettings),
      listen("close-requested", () => {
        void (latest.current.settings.closeWindowBehavior === "quit" ? api.quit() : api.hideWindow());
      }),
    ];
    // Ask only after listening, so no change can fall in between.
    void Promise.all(subscriptions)
      .then(() => api.status())
      .then(apply)
      .catch((failure) => setError(toApiError(failure)));
    api.environment().then(setEnvironment).catch((failure) => setError(toApiError(failure)));

    return () => {
      for (const subscription of subscriptions) void subscription.then((stop) => stop());
    };
  }, [connect, openSettings, saveDestination]);

  return {
    status,
    environment,
    platform: environment?.platform ?? (ENVIRONMENT_GUESS as Environment["platform"]),
    settings,
    destination,
    error,
    busy,
    connect,
    switchGateway,
    act,
    saveSettings,
    saveDestination,
  };
}

export type NusaProtect = ReturnType<typeof useNusaProtect>;
