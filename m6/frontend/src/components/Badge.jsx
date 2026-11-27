import Icon from './Icon.jsx'

// One status-tag component for the whole console. Every status word maps to exactly one tone here,
// so the same status always looks the same, and unrelated statuses never share a colour.
//   tone  -> colours (see .tag.* in app.css)      icon -> optional glyph where it genuinely helps
const STATUS = {
  // severity
  Critical: { tone: 'crit' }, High: { tone: 'high' }, Medium: { tone: 'med' }, Unrated: { tone: 'stub' },
  // response state
  Frozen: { tone: 'cool' }, Verifying: { tone: 'info' }, Isolated: { tone: 'dark' }, Thawed: { tone: 'teal' }, 'Not assessed': { tone: 'stub' },
  // alert status
  Open: { tone: 'gr' }, Acknowledged: { tone: 'ok' }, Active: { tone: 'active' },
  // threat intelligence reputation / category
  Malicious: { tone: 'mal' }, Malware: { tone: 'mal' }, Suspicious: { tone: 'high' }, Clean: { tone: 'ok' }, Unknown: { tone: 'stub' },
  // honey files
  Triggered: { tone: 'crit', text: 'TRIGGERED' }, Protected: { tone: 'ok' },
  // integrations
  Connected: { tone: 'ok', icon: 'check' }, Stubbed: { tone: 'stub' }, Warning: { tone: 'amber', icon: 'warn2' }, Failed: { tone: 'danger', icon: 'xc' },
}

export function Badge({ tone, label, icon }) {
  return <span className={`tag ${tone}`}>{icon && <Icon name={icon} />}{label}</span>
}

export function StatusTag({ status }) {
  const s = STATUS[status] || { tone: 'stub' }
  return <Badge tone={s.tone} label={s.text || status} icon={s.icon} />
}

// Severity is shown as a coloured bar (never as a pill): Critical red, High orange, Medium amber.
// Tables use only the row's left edge (see AlertTable); everywhere else this mark pairs the bar with the word.
export const SEV_CLASS = { Critical: 'sev-crit', High: 'sev-high', Medium: 'sev-med' }
export const SeverityBadge = ({ severity }) => (
  <span className="sevmark"><i className={`sevbar ${SEV_CLASS[severity] || 'sev-gr'}`} aria-hidden="true" />{severity}</span>
)
export const SeverityLegend = () => (
  <span className="legend" role="group" aria-label="Severity colours">
    {['Critical', 'High', 'Medium'].map((s) => <span key={s}><i className={`sevbar ${SEV_CLASS[s]}`} aria-hidden="true" />{s}</span>)}
  </span>
)
export const responseLabel = (a) => (a.response_state === 'Frozen' && a.verification_state === 'Verifying' ? 'Frozen · verifying' : a.response_state)
// A frozen process that is still being verified shows both facts as two tags, each with its own meaning.
export const ResponseBadge = ({ alert }) => (alert.response_state === 'Frozen' && alert.verification_state === 'Verifying'
  ? <span className="tagset"><StatusTag status="Frozen" /><StatusTag status="Verifying" /></span>
  : <StatusTag status={alert.response_state} />)
export const StatusBadge = ({ status }) => <StatusTag status={status} />
export const ReputationBadge = ({ reputation }) => <StatusTag status={reputation} />
export const HoneyBadge = ({ status }) => <StatusTag status={status} />
export const IntegrationBadge = ({ status }) => <StatusTag status={status} />
