import type { ApiError } from "../api";
import { type Message, explain } from "../messages";

interface Props {
  error: ApiError;
  portal: string;
  message?: Message;
  openSettings: (search?: string) => void;
}

export function Problem({ error, portal, message = explain(error, portal), openSettings }: Props) {
  return (
    <div className="problem" role="alert">
      <strong>{message.title}</strong>
      <p>{message.help}</p>
      {message.settings && (
        <button type="button" className="link" onClick={() => openSettings(message.settings)}>
          Open this setting
        </button>
      )}
      {error.detail && error.detail !== message.help && (
        <details>
          <summary>Technical details</summary>
          <code>{error.detail}</code>
        </details>
      )}
    </div>
  );
}
