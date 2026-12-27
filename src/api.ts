import { invoke } from "@tauri-apps/api/core";

// These types mirror src-tauri/src/state.rs, error.rs and the serde names in
// router/crates/gpapi. Change them together.

export interface Gateway {
  name: string;
  address: string;
}

export interface ConnectInfo {
  portal: string;
  gateway: Gateway;
  gateways: Gateway[];
}

export type VpnState =
  | "disconnected"
  | "disconnecting"
  | { connecting: ConnectInfo }
  | { connected: { info: ConnectInfo; connectedAt: number } }
  | { reconnectRequired: { attempt: number; owner: string; info: ConnectInfo } }
  | { unexpectedDisconnect: { reason: string | null } }
  | { failed: string };

interface TunnelList {
  items: string[];
  totalCount: number;
}

export interface TunnelState {
  phase: "establishing" | "connected" | "reconnecting" | "ended";
  transport: "negotiating" | "ipsecEsp" | "sslTls" | "unavailable";
  configuration: {
    ipv4: { address: string } | null;
    ipv6: { address: string } | null;
    dns: TunnelList;
    includedRoutes: TunnelList;
  } | null;
}

export type ServiceStatus =
  | { state: "connecting" }
  | { state: "ready" }
  | { state: "unavailable"; detail: string };

export type Step = "contacting" | "signIn" | "browser" | "gateway" | "starting";

export type Prompt =
  | {
      id: number;
      kind: "password";
      server: string;
      message: string;
      usernameLabel: string;
      passwordLabel: string;
      rejected: string | null;
    }
  | { id: number; kind: "gateway"; gateways: Gateway[] }
  | { id: number; kind: "code"; message: string; rejected: boolean };

export interface Status {
  service: ServiceStatus;
  vpn: VpnState | null;
  tunnel: TunnelState | null;
  step: Step | null;
  prompt: Prompt | null;
  signedIn: boolean;
}

export type ErrorKind =
  | "service"
  | "unreachable"
  | "certificate"
  | "outdatedTls"
  | "clientCertificate"
  | "portal"
  | "signIn"
  | "settings"
  | "cancelled"
  | "other";

export interface ApiError {
  kind: ErrorKind;
  detail: string;
  /** The server that a certificate problem is about, and what is wrong. */
  server?: string | null;
  reason?: string | null;
}

export interface OsDefaults {
  osVersion: string;
  clientVersion: string;
  userAgent: string;
}

export type Platform = "linux" | "windows" | "macos";

export interface Environment extends Record<Platform, OsDefaults> {
  platform: Platform;
  arch: string;
}

export type Answer =
  | { kind: "password"; username: string; password: string }
  | { kind: "gateway"; name: string | null }
  | { kind: "code"; code: string };

/** A failed command always has a kind, also when it never reached our code. */
export function toApiError(error: unknown): ApiError {
  if (typeof error === "object" && error !== null && "kind" in error && "detail" in error) {
    return error as ApiError;
  }
  return { kind: "other", detail: String(error) };
}

export const api = {
  environment: () => invoke<Environment>("get_environment"),
  status: () => invoke<Status>("get_status"),
  connect: (portal: string, gateway: string | null, options: object) =>
    invoke<void>("connect", { portal, gateway, options }),
  switchGateway: (gateway: string) => invoke<void>("switch_gateway", { gateway }),
  answer: (id: number, answer: Answer) => invoke<boolean>("answer_prompt", { id, answer }),
  cancel: () => invoke<void>("cancel_connect"),
  disconnect: () => invoke<void>("disconnect"),
  signOut: () => invoke<void>("sign_out"),
  clearDns: () => invoke<void>("clear_dns"),
  saveLaunchSettings: (settings: object) => invoke<void>("save_launch_settings", { settings }),
  openUrl: (url: string) => invoke<void>("open_url", { url }),
  hideWindow: () => invoke<void>("hide_window"),
  quit: () => invoke<void>("quit"),
};
