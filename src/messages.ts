import type { ApiError, Platform, Step } from "./api";

export interface Message {
  title: string;
  help: string;
  /** Opens the settings that can fix it. */
  settings?: string;
}

export function explain(error: ApiError, portal: string): Message {
  switch (error.kind) {
    case "service":
      return {
        title: "The NusaProtect service did not accept the request",
        help: "Try again. If it keeps happening, restart the computer.",
      };
    case "unreachable":
      return {
        title: `Can't reach ${portal || "the portal"}`,
        help: "Check the address and your internet connection. Some companies only allow this from certain networks.",
      };
    case "certificate":
      return {
        title: `Can't verify ${error.server || "this server"}`,
        help: `NusaProtect sent it nothing, because of its certificate: ${error.reason || "this computer does not trust it"}. Check the address, or show this to your IT team.`,
      };
    case "outdatedTls":
      return {
        title: `${error.server || "The server"} uses outdated encryption`,
        help: "NusaProtect needs TLS 1.2 with ECDHE and AES-GCM, or TLS 1.3. Your IT team can turn that on for the portal and the gateways.",
      };
    case "clientCertificate":
      return {
        title: "A client certificate is needed",
        help: "The server asks for one, or the one in Settings can't be used. Check the files and the passphrase.",
        settings: "certificate",
      };
    case "portal":
      return {
        title: "This doesn't look like a GlobalProtect portal",
        help: "The server answered, but not the way a portal does. Check the address with your IT team.",
      };
    case "signIn":
      return {
        title: "Sign-in failed",
        help: "The server did not accept the sign-in. Try again, or ask your IT team if your account may use the VPN.",
      };
    case "settings":
      return { title: "A setting needs a fix", help: error.detail, settings: "routing" };
    default:
      return { title: "The connection failed", help: "Try again. The details below help your IT team." };
  }
}

export function connectionLost(detail: string | null): ApiError {
  // The service refuses a gateway in these words.
  const refused = /^The certificate of the gateway (\S+) could not be verified: (.+)$/s.exec(detail ?? "");
  if (refused) return { kind: "certificate", detail: refused[0], server: refused[1], reason: refused[2] };
  return { kind: "other", detail: detail ?? "" };
}

export const STEPS: Record<Step, { title: string; help: string }> = {
  contacting: { title: "Contacting the portal", help: "Checking how this server wants you to sign in." },
  browser: { title: "Sign in to continue", help: "Finish signing in in the window that just opened." },
  signIn: { title: "Signing in", help: "The portal is checking your account." },
  gateway: { title: "Joining the gateway", help: "The gateway is checking your session." },
  starting: { title: "Starting the VPN", help: "Almost there." },
};

export function serviceHelp(platform: Platform): string {
  switch (platform) {
    case "windows":
      return "Open Services from the Start menu, find NusaProtect and choose Start. If it is not in the list, install NusaProtect again.";
    case "macos":
      return "Restart the Mac. If that does not help, install NusaProtect again.";
    default:
      return "Quit NusaProtect and open it again from your application menu.";
  }
}
