import { type FormEvent, useState } from "react";
import { type Answer, type Prompt, api } from "../api";
import type { NusaProtect } from "../useNusaProtect";

/** A question the portal or gateway asks in the middle of connecting. */
export function PromptForm({ prompt, nusa }: { prompt: Prompt; nusa: NusaProtect }) {
  const { destination, saveDestination } = nusa;
  const [username, setUsername] = useState(destination.username);
  const [secret, setSecret] = useState("");
  const [sent, setSent] = useState(false);

  const answer = async (value: Answer) => {
    setSent(true);
    if (!(await nusa.act(() => api.answer(prompt.id, value)))) setSent(false);
  };
  const cancel = (
    <button type="button" className="secondary" onClick={() => void nusa.act(api.cancel)}>
      Cancel
    </button>
  );

  if (prompt.kind === "gateway") {
    return (
      <div className="stack">
        <button type="button" className="primary" autoFocus disabled={sent} onClick={() => void answer({ kind: "gateway", name: null })}>
          Use the recommended one
        </button>
        <ul className="choices" aria-label="Gateways">
          {prompt.gateways.map((gateway) => (
            <li key={gateway.name}>
              <button type="button" disabled={sent} onClick={() => void answer({ kind: "gateway", name: gateway.name })}>
                {gateway.name}
                <small>{gateway.address}</small>
              </button>
            </li>
          ))}
        </ul>
        {cancel}
      </div>
    );
  }

  const isPassword = prompt.kind === "password";
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!isPassword) return void answer({ kind: "code", code: secret });
    saveDestination({ username: username.trim() });
    void answer({ kind: "password", username, password: secret });
  };
  const rejected = isPassword ? prompt.rejected !== null : prompt.rejected;

  return (
    <form className="stack" onSubmit={submit}>
      {prompt.message && <p>{prompt.message}</p>}
      {rejected && (
        <div className="problem" role="alert">
          <strong>{isPassword ? "That didn't work" : "That code was not accepted"}</strong>
          <p>
            {isPassword
              ? "Check the user name and password and try again. Several wrong tries can lock a work account."
              : "Codes expire quickly. Use the newest one."}
          </p>
          {isPassword && prompt.rejected && (
            <details>
              <summary>Technical details</summary>
              <code>{prompt.rejected}</code>
            </details>
          )}
        </div>
      )}
      {isPassword && (
        <div className="field">
          <label htmlFor="username">{prompt.usernameLabel || "User name"}</label>
          <input
            id="username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            autoFocus={!username}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
          />
        </div>
      )}
      <div className="field">
        <label htmlFor="secret">{isPassword ? prompt.passwordLabel || "Password" : "Code"}</label>
        <input
          id="secret"
          type={isPassword ? "password" : "text"}
          autoComplete={isPassword ? "current-password" : "one-time-code"}
          spellCheck={false}
          required
          autoFocus={!isPassword || !!username}
          value={secret}
          onChange={(event) => setSecret(event.target.value)}
        />
      </div>
      <button type="submit" className="primary" disabled={sent || !secret || (isPassword && !username.trim())}>
        {isPassword ? "Sign in" : "Continue"}
      </button>
      {cancel}
    </form>
  );
}
