import type { Gateway, Platform } from "./api";

export interface Settings {
  theme: "light" | "system" | "dark";
  textSize: number;
  hidpi: boolean;
  startMinimized: boolean;
  autoConnect: boolean;
  resumeOnWake: boolean;
  symbolicTrayIcon: boolean;
  closeWindowBehavior: "minimize" | "quit";
  /** Empty: the system this runs on. */
  clientOs: Platform | "";
  osVersion: string;
  clientVersion: string;
  userAgent: string;
  vpncScript: string;
  vpnPrefixes: string;
  dnsRouteTtl: string;
  reconnectTimeout: string;
  mtu: string;
  submitHipReport: boolean;
  hipScriptPath: string;
  disableIPv6: boolean;
  noDtls: boolean;
  reuseAuthCookies: boolean;
  useExternalBrowser: boolean;
  useClientCertificate: boolean;
  clientCertificate: string;
  clientKey: string;
  keyPassphrase: string;
}

export const DEFAULT_PREFIXES = "10.0.0.0/8";

export const DEFAULT_SETTINGS: Settings = {
  theme: "system",
  textSize: 100,
  hidpi: false,
  startMinimized: false,
  autoConnect: false,
  resumeOnWake: false,
  symbolicTrayIcon: false,
  closeWindowBehavior: "minimize",
  clientOs: "",
  osVersion: "",
  clientVersion: "",
  userAgent: "",
  vpncScript: "",
  vpnPrefixes: DEFAULT_PREFIXES,
  dnsRouteTtl: "",
  reconnectTimeout: "",
  mtu: "",
  submitHipReport: true,
  hipScriptPath: "",
  disableIPv6: false,
  noDtls: false,
  reuseAuthCookies: true,
  useExternalBrowser: false,
  useClientCertificate: false,
  clientCertificate: "",
  clientKey: "",
  keyPassphrase: "",
};

// The keys of earlier versions, so an update keeps everyone's settings.
const SETTINGS_KEY = "nusaprotect_settings";
const PORTAL_KEY = "nusaprotect_last_portal";
const USERNAME_KEY = "nusaprotect_username";
const GATEWAY_KEY = "nusaprotect_gateway";
const GATEWAYS_KEY = "nusaprotect_gateways";

function readJson(key: string): unknown {
  try {
    return JSON.parse(localStorage.getItem(key) ?? "null");
  } catch {
    return null;
  }
}

/** A stored value of the wrong type falls back to its default, not to a crash. */
export function parseSettings(stored: unknown): Settings {
  const settings: Record<string, unknown> = { ...DEFAULT_SETTINGS };
  if (typeof stored === "object" && stored !== null) {
    for (const [key, value] of Object.entries(stored)) {
      if (key in settings && typeof value === typeof settings[key]) settings[key] = value;
    }
  }
  return settings as unknown as Settings;
}

export const loadSettings = () => parseSettings(readJson(SETTINGS_KEY));
export const storeSettings = (settings: Settings) => localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));

export interface Destination {
  portal: string;
  username: string;
  gateway: string;
  gateways: Gateway[];
}

export function loadDestination(): Destination {
  const gateways = readJson(GATEWAYS_KEY);
  return {
    portal: localStorage.getItem(PORTAL_KEY) ?? "",
    username: localStorage.getItem(USERNAME_KEY) ?? "",
    gateway: localStorage.getItem(GATEWAY_KEY) ?? "",
    gateways: Array.isArray(gateways) ? gateways.filter((g) => typeof g?.name === "string") : [],
  };
}

export function storeDestination(destination: Destination) {
  localStorage.setItem(PORTAL_KEY, destination.portal);
  localStorage.setItem(USERNAME_KEY, destination.username);
  localStorage.setItem(GATEWAY_KEY, destination.gateway);
  localStorage.setItem(GATEWAYS_KEY, JSON.stringify(destination.gateways));
}

const count = (text: string) => (text.trim() === "" ? null : Number.parseInt(text, 10));

/** What the backend's ConnectOptions expects. */
export function connectOptions(s: Settings) {
  const certificate = s.useClientCertificate;
  return {
    reuseSession: s.reuseAuthCookies,
    externalBrowser: s.useExternalBrowser,
    hidpi: s.hidpi,
    certificate: certificate ? s.clientCertificate : null,
    clientKey: certificate ? s.clientKey : null,
    keyPassword: certificate ? s.keyPassphrase : null,
    clientOs: s.clientOs,
    osVersion: s.osVersion,
    clientVersion: s.clientVersion,
    userAgent: s.userAgent,
    vpnPrefixes: s.vpnPrefixes,
    dnsRouteTtl: count(s.dnsRouteTtl),
    vpncScript: s.vpncScript,
    disableIpv6: s.disableIPv6,
    noDtls: s.noDtls,
    reconnectTimeout: count(s.reconnectTimeout),
    mtu: count(s.mtu),
    hipReport: s.submitHipReport,
    hipScript: s.hipScriptPath,
  };
}

const isCidr = (text: string) => {
  const [address, length, rest] = text.split("/");
  if (!address || !/^\d{1,3}$/.test(length ?? "") || rest !== undefined) return false;
  if (address.includes(":")) return /^[0-9a-f:.]+$/i.test(address) && Number(length) <= 128;
  const parts = address.split(".");
  return Number(length) <= 32 && parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
};

export const prefixList = (text: string) => {
  const prefixes = text.split(/[\s,]+/).filter(Boolean);
  return prefixes.length > 0 ? prefixes : [DEFAULT_PREFIXES];
};

const seconds = (text: string) =>
  text.trim() === "" || (/^\d{1,8}$/.test(text.trim())) ? null : "Enter a whole number of seconds.";

/** Why a value cannot be saved, per field. */
export const VALIDATORS: Partial<Record<keyof Settings, (value: string) => string | null>> = {
  vpnPrefixes: (text) => {
    const bad = prefixList(text).find((prefix) => !isCidr(prefix));
    return bad ? `"${bad}" is not a range like 10.0.0.0/8.` : null;
  },
  dnsRouteTtl: seconds,
  reconnectTimeout: seconds,
  mtu: (text) => {
    if (text.trim() === "") return null;
    const mtu = Number(text);
    return Number.isInteger(mtu) && mtu >= 576 && mtu <= 9000 ? null : "Enter a number from 576 to 9000.";
  },
};
