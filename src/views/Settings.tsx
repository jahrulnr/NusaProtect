import { type ReactNode, useId, useMemo, useRef, useState } from "react";
import { type Platform, api } from "../api";
import { Icon } from "../components/Icon";
import { DEFAULT_PREFIXES, type Settings, VALIDATORS } from "../settings";
import type { NusaProtect } from "../useNusaProtect";

type Key<T> = { [K in keyof Settings]: Settings[K] extends T ? K : never }[keyof Settings];

interface Common {
  label: string;
  help?: string;
  /** Other words people look for. */
  words?: string;
  platforms?: Platform[];
  when?: (settings: Settings) => boolean;
}
type Item = Common &
  (
    | { kind: "switch"; id: Key<boolean> }
    | { kind: "text"; id: Key<string>; placeholder?: string; secret?: boolean; numeric?: boolean }
    | { kind: "choice"; id: "theme" | "textSize" | "clientOs" | "closeWindowBehavior"; options: [string | number, string][] }
  );
interface Group {
  id: string;
  title: string;
  intro?: string;
  items: Item[];
}

const SYSTEMS: Record<Platform, string> = { linux: "Linux", windows: "Windows", macos: "macOS" };

function groups(nusa: NusaProtect): Group[] {
  const { platform, environment, settings } = nusa;
  const reported = environment?.[settings.clientOs || platform];
  const linux: Platform[] = ["linux"];
  return [
    {
      id: "routing",
      title: "What uses the VPN",
      intro: "Only work traffic goes through the VPN. A name that public DNS can't answer is looked up at work, and its address joins the list for as long as it is needed.",
      items: [
        {
          kind: "text",
          id: "vpnPrefixes",
          label: "Address ranges",
          help: `Always go through the VPN. Separate them with spaces. Empty means ${DEFAULT_PREFIXES}.`,
          placeholder: DEFAULT_PREFIXES,
          words: "prefix cidr route subnet split tunnel",
        },
        {
          kind: "text",
          id: "dnsRouteTtl",
          label: "Check names again after",
          help: "Seconds. A name that has become public by then leaves the VPN. 0 keeps it until you disconnect.",
          placeholder: "300",
          numeric: true,
          words: "dns ttl",
        },
      ],
    },
    {
      id: "sign-in",
      title: "Sign-in",
      items: [
        {
          kind: "switch",
          id: "reuseAuthCookies",
          label: "Stay signed in",
          help: "Connect again without signing in while your company still accepts the session.",
          words: "cookie sso saml remember",
        },
        {
          kind: "switch",
          id: "useExternalBrowser",
          label: "Sign in with my browser",
          help: "Opens your browser instead of a NusaProtect window. Use it if you need a password manager or security key.",
          words: "external sso saml passkey",
        },
        {
          kind: "switch",
          id: "useClientCertificate",
          label: "Use a client certificate",
          help: "Only if your IT team gave you a certificate file.",
          words: "tls ssl pem p12 pfx",
        },
        {
          kind: "text",
          id: "clientCertificate",
          label: "Certificate file",
          help: "Full path to a .pem, .p12 or .pfx file.",
          when: (s) => s.useClientCertificate,
          words: "certificate",
        },
        {
          kind: "text",
          id: "clientKey",
          label: "Key file",
          help: "Full path to a .pem file. Leave it empty if the certificate file holds the key.",
          when: (s) => s.useClientCertificate,
          words: "certificate",
        },
        {
          kind: "text",
          id: "keyPassphrase",
          label: "Key passphrase",
          help: "Kept unencrypted in your user profile. Leave it empty if the key has none.",
          secret: true,
          when: (s) => s.useClientCertificate,
          words: "certificate password",
        },
      ],
    },
    {
      id: "app",
      title: "App",
      items: [
        {
          kind: "choice",
          id: "theme",
          label: "Appearance",
          options: [["system", "Same as the system"], ["light", "Light"], ["dark", "Dark"]],
          words: "theme dark mode color",
        },
        {
          kind: "choice",
          id: "textSize",
          label: "Text size",
          options: [[100, "Normal"], [115, "115%"], [130, "130%"], [150, "150%"], [175, "175%"]],
          words: "font zoom scale accessibility",
        },
        {
          kind: "switch",
          id: "autoConnect",
          label: "Connect when NusaProtect starts",
          words: "automatic launch",
        },
        {
          kind: "switch",
          id: "resumeOnWake",
          label: "Reconnect after sleep",
          platforms: linux,
          words: "wake resume suspend",
        },
        { kind: "switch", id: "startMinimized", label: "Start in the tray", words: "minimized hidden launch" },
        {
          kind: "choice",
          id: "closeWindowBehavior",
          label: "Closing the window",
          help: "The VPN stays connected either way.",
          options: [["minimize", "Keeps NusaProtect in the tray"], ["quit", "Quits NusaProtect"]],
          words: "close quit tray minimize",
        },
        { kind: "switch", id: "symbolicTrayIcon", label: "Gray tray icon", words: "monochrome symbolic" },
        {
          kind: "switch",
          id: "hidpi",
          label: "Double the size on very sharp screens",
          help: "Only if everything looks tiny. Takes effect the next time NusaProtect starts.",
          platforms: linux,
          words: "hidpi 4k scale",
        },
      ],
    },
    {
      id: "tunnel",
      title: "Tunnel",
      intro: "The defaults suit nearly everyone. Change these when your IT team asks you to.",
      items: [
        { kind: "switch", id: "disableIPv6", label: "Turn off IPv6 inside the VPN", words: "ip version" },
        {
          kind: "switch",
          id: "noDtls",
          label: "Always use TLS",
          help: "Slower, but gets through networks that block the faster IPsec path.",
          words: "dtls esp ipsec udp firewall",
        },
        {
          kind: "text",
          id: "mtu",
          label: "Largest packet (MTU)",
          help: "Empty lets the gateway decide.",
          placeholder: "Automatic",
          numeric: true,
        },
        {
          kind: "text",
          id: "reconnectTimeout",
          label: "Keep trying to reconnect for",
          help: "Seconds, after the network drops.",
          placeholder: "300",
          numeric: true,
          words: "timeout",
        },
        {
          kind: "text",
          id: "vpncScript",
          label: "Network script",
          help: "Empty uses NusaProtect's own. A different script replaces the routing described above.",
          platforms: linux,
          words: "vpnc-script",
        },
      ],
    },
    {
      id: "identity",
      title: "What the portal sees",
      intro: "Some companies treat systems differently. These change what this computer reports.",
      items: [
        {
          kind: "choice",
          id: "clientOs",
          label: "Report this system",
          options: [["", `This one (${SYSTEMS[platform]})`], ["linux", "Linux"], ["windows", "Windows"], ["macos", "macOS"]],
          words: "client os spoof",
        },
        { kind: "text", id: "osVersion", label: "System version", placeholder: reported?.osVersion, words: "os" },
        { kind: "text", id: "clientVersion", label: "GlobalProtect version", placeholder: reported?.clientVersion },
        { kind: "text", id: "userAgent", label: "User agent", placeholder: reported?.userAgent, words: "browser" },
        {
          kind: "switch",
          id: "submitHipReport",
          label: "Send a device report",
          help: "Tells the gateway about this computer's security software. Many gateways refuse access without it.",
          words: "hip host information profile",
        },
        {
          kind: "text",
          id: "hipScriptPath",
          label: "Device report script",
          help: "Empty lets NusaProtect write the report.",
          platforms: linux,
          when: (s) => s.submitHipReport,
          words: "hip",
        },
      ],
    },
  ];
}

const matches = (query: string, ...texts: (string | undefined)[]) =>
  query
    .toLowerCase()
    .split(/\s+/)
    .every((word) => texts.some((text) => text?.toLowerCase().includes(word)));

export function SettingsView({ nusa, initialSearch }: { nusa: NusaProtect; initialSearch: string }) {
  const [search, setSearch] = useState(initialSearch);
  const { settings, platform } = nusa;
  const all = useMemo(() => groups(nusa), [nusa.platform, nusa.environment, settings.clientOs]);
  const body = useRef<HTMLDivElement>(null);

  const query = search.trim();
  const shown = all
    .map((group) => ({
      ...group,
      items: group.items.filter(
        (item) =>
          (!item.platforms || item.platforms.includes(platform)) &&
          (!item.when || item.when(settings)) &&
          (!query || matches(query, group.title, group.id, item.label, item.help, item.words)),
      ),
    }))
    .filter((group) => group.items.length > 0);
  const showAbout = !query || matches(query, "about version license");

  const jump = (id: string) => {
    const target = body.current?.querySelector<HTMLElement>(`#${id}`);
    target?.scrollIntoView();
    target?.focus({ preventScroll: true });
  };

  return (
    <main className="settings">
      <div className="settings-side">
        <div className="search">
          <Icon name="search" />
          <input
            type="search"
            aria-label="Search settings"
            placeholder="Search settings"
            autoFocus
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>
        <nav aria-label="Sections">
          {[...shown.map(({ id, title }) => ({ id, title })), ...(showAbout ? [{ id: "about", title: "About" }] : [])].map(({ id, title }) => (
            <button key={id} type="button" onClick={() => jump(id)}>
              {title}
            </button>
          ))}
        </nav>
      </div>
      <div className="settings-body" ref={body}>
        <p className="quiet">Changes are saved as you make them. Connection settings apply the next time you connect.</p>
        {shown.map((group) => (
          <section key={group.id} aria-labelledby={group.id}>
            <h2 id={group.id} tabIndex={-1}>
              {group.title}
            </h2>
            {group.intro && !query && <p className="quiet">{group.intro}</p>}
            {group.items.map((item) => (
              <Control key={item.id} item={item} nusa={nusa} />
            ))}
          </section>
        ))}
        {shown.length === 0 && !showAbout && (
          <p>
            No setting matches "{query}".{" "}
            <button type="button" className="link" onClick={() => setSearch("")}>
              Show all settings
            </button>
          </p>
        )}
        {showAbout && <About nusa={nusa} />}
      </div>
    </main>
  );
}

function Control({ item, nusa }: { item: Item; nusa: NusaProtect }) {
  const id = useId();
  const { settings, saveSettings } = nusa;
  const help = item.help && `${id}-help`;

  if (item.kind === "switch") {
    return (
      <label className="switch">
        <span>
          {item.label}
          {item.help && <small id={help}>{item.help}</small>}
        </span>
        <input
          type="checkbox"
          role="switch"
          aria-label={item.label}
          aria-describedby={help}
          checked={settings[item.id]}
          onChange={(event) => saveSettings({ [item.id]: event.target.checked })}
        />
      </label>
    );
  }
  if (item.kind === "choice") {
    const { options } = item;
    return (
      <FieldRow id={id} label={item.label} help={item.help}>
        <select
          id={id}
          aria-describedby={help}
          value={settings[item.id]}
          onChange={(event) => saveSettings({ [item.id]: options[event.target.selectedIndex]![0] })}
        >
          {options.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </FieldRow>
    );
  }
  return <TextControl key={item.id} item={item} id={id} nusa={nusa} />;
}

/** Saved when the field is left, so half a value is never used. */
function TextControl({ item, id, nusa }: { item: Extract<Item, { kind: "text" }>; id: string; nusa: NusaProtect }) {
  const { settings, saveSettings } = nusa;
  const [draft, setDraft] = useState(settings[item.id]);
  const [problem, setProblem] = useState<string | null>(null);

  const commit = () => {
    const invalid = VALIDATORS[item.id]?.(draft) ?? null;
    setProblem(invalid);
    if (!invalid && draft !== settings[item.id]) saveSettings({ [item.id]: draft });
  };

  return (
    <FieldRow id={id} label={item.label} help={item.help} problem={problem}>
      <input
        id={id}
        type={item.secret ? "password" : "text"}
        inputMode={item.numeric ? "numeric" : undefined}
        autoComplete="off"
        spellCheck={false}
        placeholder={item.placeholder}
        value={draft}
        aria-invalid={problem !== null}
        aria-describedby={`${id}-help ${id}-problem`}
        onChange={(event) => {
          setDraft(event.target.value);
          setProblem(null);
        }}
        onBlur={commit}
        onKeyDown={(event) => event.key === "Enter" && commit()}
      />
    </FieldRow>
  );
}

function FieldRow(props: { id: string; label: string; help?: string; problem?: string | null; children: ReactNode }) {
  const { id, label, help, problem, children } = props;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
      {help && <small id={`${id}-help`}>{help}</small>}
      {problem && (
        <p id={`${id}-problem`} className="field-error" role="alert">
          {problem} Not saved yet.
        </p>
      )}
    </div>
  );
}

const LINKS = {
  "Source code": "https://github.com/jahrulnr/NusaProtect",
  "Report a problem": "https://github.com/jahrulnr/NusaProtect/issues",
  "GlobalProtect-openconnect by yuezk": "https://github.com/yuezk/GlobalProtect-openconnect",
  "Why free software?": "https://www.fsf.org/about/what-is-free-software",
};

function About({ nusa }: { nusa: NusaProtect }) {
  const { environment, platform } = nusa;
  return (
    <section aria-labelledby="about" className="about">
      <h2 id="about" tabIndex={-1}>
        About
      </h2>
      <p>
        NusaProtect {import.meta.env.VITE_APP_VERSION} for {SYSTEMS[platform]}
        {environment && ` (${environment.arch})`}
      </p>
      <p>
        A free GlobalProtect VPN client. It is not made or endorsed by Palo Alto Networks; GlobalProtect is their registered
        trademark.
      </p>
      <p>
        By Jahrulnr, forked from GP OpenUI by Elane Faisal-Sage. Built on GlobalProtect-openconnect (GPL-3.0), OpenConnect
        (LGPL-2.1), Tauri (MIT or Apache-2.0) and React (MIT){platform === "windows" && ", with Wintun by WireGuard LLC"}.
      </p>
      <p>
        You may use, study, share and change it under the GNU General Public License, version 3 or later. It comes without any
        warranty.
      </p>
      <ul className="links">
        {Object.entries(LINKS).map(([label, url]) => (
          <li key={url}>
            <button type="button" className="link" onClick={() => void nusa.act(() => api.openUrl(url))}>
              {label}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
