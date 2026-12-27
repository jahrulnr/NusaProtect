export type CrossingState = "closed" | "opening" | "open" | "broken";

interface Props {
  state: CrossingState;
  office: string;
  officeDetail: string;
  elsewhere: string;
}

/**
 * The two ways traffic can go. This is what NusaProtect does and a padlock
 * does not say: work traffic crosses through the VPN, the rest never enters it.
 */
export function Crossing({ state, office, officeDetail, elsewhere }: Props) {
  return (
    <div className="crossing" data-state={state}>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
        <path className="crossing-direct" d="M0 50 C45 50 45 78 100 78" />
        <path className="crossing-vpn" d="M0 50 C45 50 45 22 100 22" />
      </svg>
      <span className="crossing-here" aria-hidden="true" />
      <dl>
        <div>
          <dt>{office}</dt>
          <dd>{officeDetail}</dd>
        </div>
        <div>
          <dt>Everything else</dt>
          <dd>{elsewhere}</dd>
        </div>
      </dl>
    </div>
  );
}
