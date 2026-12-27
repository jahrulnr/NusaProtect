import { type FormEvent, useEffect, useRef, useState } from "react";
import { type Status, type TunnelState, api } from "../api";
import { Crossing, type CrossingState } from "../components/Crossing";
import { Problem } from "../components/Problem";
import { STEPS, connectionLost, serviceHelp } from "../messages";
import { prefixList } from "../settings";
import { type NusaProtect, isConnected } from "../useNusaProtect";
import { PromptForm } from "./PromptForm";

interface Props {
  nusa: NusaProtect;
  openSettings: (search?: string) => void;
  signOut: () => void;
}

/** After this long a plain "please wait" starts to look like a hang. */
const SLOW_MS = 15_000;

const isPending = (status: Status) => typeof status.vpn === "object" && status.vpn !== null && "connecting" in status.vpn;

function describe(nusa: NusaProtect): { state: CrossingState; title: string; help: string } {
  const { status, busy, destination } = nusa;
  if (status === null || (status.service.state === "connecting" && status.vpn === null)) {
    return { state: "closed", title: "Starting", help: "Connecting to the NusaProtect service." };
  }
  if (status.service.state === "unavailable") {
    return { state: "broken", title: "The VPN service is not running", help: serviceHelp(nusa.platform) };
  }
  const { prompt } = status;
  if (prompt?.kind === "password") return { state: "opening", title: "Sign in", help: `Use your work account for ${prompt.server}.` };
  if (prompt) return { state: "opening", ...PROMPT_TITLES[prompt.kind] };
  if (status.step) return { state: "opening", ...STEPS[status.step] };
  const { vpn } = status;
  if (vpn === "disconnecting") return { state: "opening", title: "Disconnecting", help: "Closing the VPN." };
  if (isPending(status)) return { state: "opening", ...STEPS.starting };
  if (typeof vpn === "object" && vpn !== null) {
    if ("connected" in vpn) {
      if (status.tunnel?.phase === "reconnecting") {
        return { state: "opening", title: "Reconnecting", help: "The connection dropped. NusaProtect is trying to restore it." };
      }
      return { state: "open", title: "Connected", help: `Through ${vpn.connected.info.gateway.name}.` };
    }
    if ("unexpectedDisconnect" in vpn) return { state: "broken", title: "The connection was lost", help: "Connect again to continue." };
    if ("reconnectRequired" in vpn) return { state: "broken", title: "Your session ended", help: "Connect again to sign in." };
  }
  if (busy) return { state: "opening", ...STEPS.contacting };
  return {
    state: "closed",
    title: "Not connected",
    help: destination.portal ? "Work resources are out of reach until you connect." : "Enter the portal address your IT team gave you.",
  };
}

const PROMPT_TITLES = {
  gateway: { title: "Choose a gateway", help: "Your company has more than one way in. A nearby one is usually fastest." },
  code: { title: "Enter your code", help: "The gateway wants one more proof that it is you." },
};

export function Home({ nusa, openSettings, signOut }: Props) {
  const { status, settings, destination, error, busy } = nusa;
  const { state, title, help } = describe(nusa);
  const vpn = status?.vpn ?? null;
  const connected = isConnected(vpn);
  const serviceDown = status?.service.state === "unavailable";
  const working = busy || (status !== null && (status.step !== null || isPending(status)));
  const slow = useSlow(working && !status?.prompt, `${status?.step}`);

  // The heading names the new situation, so screen readers follow it there.
  // The first render keeps the focus where the platform put it.
  const heading = useRef<HTMLHeadingElement>(null);
  const shown = useRef(title);
  useEffect(() => {
    if (shown.current !== title && (document.activeElement === document.body || !document.activeElement)) heading.current?.focus();
    shown.current = title;
  }, [title]);

  let failure = error;
  if (!failure && typeof vpn === "object" && vpn !== null) {
    if ("failed" in vpn) failure = connectionLost(vpn.failed);
    else if ("unexpectedDisconnect" in vpn && vpn.unexpectedDisconnect.reason) {
      failure = connectionLost(vpn.unexpectedDisconnect.reason);
    }
  }

  return (
    <main className="home">
      <section className="now">
        <Crossing
          state={state}
          office="Work network"
          officeDetail={connected ? "Through the VPN" : prefixList(settings.vpnPrefixes).join(", ")}
          elsewhere="Direct, as usual"
        />
        <div className="now-text" aria-live="polite">
          <h1 ref={heading} tabIndex={-1}>
            {title}
          </h1>
          <p>{help}</p>
          {slow && <p>This is taking longer than usual. You can keep waiting or cancel.</p>}
        </div>
        {connected && typeof vpn === "object" && vpn !== null && "connected" in vpn && (
          <Since at={vpn.connected.connectedAt} />
        )}
      </section>

      <section className="act">
        {failure && !working && !connected && !serviceDown && (
          <Problem error={failure} portal={destination.portal} openSettings={openSettings} />
        )}
        {serviceDown && status.service.state === "unavailable" ? (
          <>
            <p className="quiet">NusaProtect keeps trying and continues by itself once the service is back.</p>
            <details className="quiet">
              <summary>Technical details</summary>
              <code>{status.service.detail}</code>
            </details>
          </>
        ) : status?.prompt ? (
          <PromptForm key={status.prompt.id} prompt={status.prompt} nusa={nusa} />
        ) : working ? (
          <button type="button" className="secondary" onClick={() => void nusa.act(api.cancel)}>
            Cancel
          </button>
        ) : connected ? (
          <Connected nusa={nusa} signOut={signOut} openSettings={openSettings} />
        ) : vpn === "disconnecting" || status === null || vpn === null ? null : (
          <ConnectForm nusa={nusa} />
        )}
      </section>
    </main>
  );
}

function ConnectForm({ nusa }: { nusa: NusaProtect }) {
  const { destination, saveDestination } = nusa;
  const [missing, setMissing] = useState(false);
  const portal = useRef<HTMLInputElement>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const address = destination.portal.trim();
    setMissing(!address);
    if (!address) return portal.current?.focus();
    saveDestination({ portal: address });
    void nusa.connect();
  };

  return (
    <form className="stack" onSubmit={submit} noValidate>
      <div className="field">
        <label htmlFor="portal">Portal address</label>
        <input
          ref={portal}
          id="portal"
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          placeholder="vpn.example.com"
          autoFocus={!destination.portal}
          value={destination.portal}
          aria-invalid={missing}
          aria-describedby={missing ? "portal-error" : undefined}
          onChange={(event) => {
            setMissing(false);
            // Gateways belong to the portal they came from.
            saveDestination({ portal: event.target.value, gateway: "", gateways: [] });
          }}
        />
        {missing && (
          <p id="portal-error" className="field-error">
            Enter the address first. It looks like vpn.example.com.
          </p>
        )}
      </div>
      {destination.gateways.length > 1 && (
        <GatewaySelect nusa={nusa} value={destination.gateway} onChange={(gateway) => saveDestination({ gateway })} automatic />
      )}
      <button type="submit" className="primary" autoFocus={!!destination.portal}>
        Connect
      </button>
    </form>
  );
}

interface GatewaySelectProps {
  nusa: NusaProtect;
  value: string;
  onChange: (name: string) => void;
  automatic?: boolean;
}

function GatewaySelect({ nusa, value, onChange, automatic }: GatewaySelectProps) {
  const { gateways } = nusa.destination;
  return (
    <div className="field">
      <label htmlFor="gateway">Gateway</label>
      <select id="gateway" value={value} onChange={(event) => onChange(event.target.value)}>
        {automatic && <option value="">Ask me each time</option>}
        {gateways.map((gateway) => (
          <option key={gateway.name} value={gateway.name}>
            {gateway.name}
          </option>
        ))}
      </select>
    </div>
  );
}

function Connected({ nusa, signOut, openSettings }: Props) {
  const { status, destination, error } = nusa;
  const vpn = status?.vpn;
  if (typeof vpn !== "object" || vpn === null || !("connected" in vpn)) return null;
  const { portal, gateway } = vpn.connected.info;
  return (
    <div className="stack">
      {error && <Problem error={error} portal={portal} openSettings={openSettings} />}
      <button type="button" className="secondary" onClick={() => void nusa.act(api.disconnect)}>
        Disconnect
      </button>
      {destination.gateways.length > 1 && status?.signedIn && (
        <GatewaySelect
          nusa={nusa}
          value={gateway.name}
          onChange={(name) => {
            nusa.saveDestination({ gateway: name });
            void nusa.switchGateway(name);
          }}
        />
      )}
      <Details portal={portal} gateway={gateway.address} tunnel={status?.tunnel ?? null} />
      <button type="button" className="link" onClick={signOut}>
        Sign out
      </button>
    </div>
  );
}

const TRANSPORT: Record<TunnelState["transport"], string> = {
  negotiating: "Choosing the best path",
  ipsecEsp: "IPsec, the fast path",
  sslTls: "TLS, works on strict networks",
  unavailable: "Not available",
};

function Details({ portal, gateway, tunnel }: { portal: string; gateway: string; tunnel: TunnelState | null }) {
  const configuration = tunnel?.configuration;
  const list = (items?: { items: string[]; totalCount: number }) => {
    if (!items || items.items.length === 0) return null;
    const hidden = items.totalCount - Math.min(items.items.length, 6);
    return items.items.slice(0, 6).join(", ") + (hidden > 0 ? ` and ${hidden} more` : "");
  };
  const rows: [string, string | null | undefined][] = [
    ["Portal", portal],
    ["Gateway address", gateway],
    ["Your VPN address", configuration?.ipv4?.address ?? configuration?.ipv6?.address],
    ["Path", tunnel && TRANSPORT[tunnel.transport]],
    ["Routed by the gateway", list(configuration?.includedRoutes)],
    ["VPN name servers", list(configuration?.dns)],
  ];
  return (
    <details className="panel">
      <summary>Connection details</summary>
      <dl className="rows">
        {rows.map(([name, value]) =>
          value ? (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ) : null,
        )}
      </dl>
    </details>
  );
}

function Since({ at }: { at: number }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const total = Math.max(0, Math.floor(now / 1000) - at);
  const two = (value: number) => String(value).padStart(2, "0");
  const time = `${Math.floor(total / 3600)}:${two(Math.floor(total / 60) % 60)}:${two(total % 60)}`;
  // A clock that is read out every second would drown everything else.
  return (
    <p className="since" role="timer" aria-live="off" aria-label={`Connected for ${time}`}>
      {time}
    </p>
  );
}

function useSlow(active: boolean, stage: string) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    setSlow(false);
    // The browser step waits for a person, who may take as long as they like.
    if (!active || stage === "browser") return;
    const timer = setTimeout(() => setSlow(true), SLOW_MS);
    return () => clearTimeout(timer);
  }, [active, stage]);
  return slow;
}
