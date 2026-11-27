import { useState } from 'react'
import ExperiencePicker from '../components/ExperiencePicker.jsx'
import Icon from '../components/Icon.jsx'
import { useGuidance } from '../components/Onboarding.jsx'
import { Badge } from '../components/Badge.jsx'
import PageHeader from '../components/PageHeader.jsx'
import Toggle from '../components/Toggle.jsx'
import { useToast } from '../components/Toast.jsx'
import { PROFILE } from '../config.js'
import { displayName, initialOf, setPrefs, usePrefs } from '../utils/prefs.js'

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// Analyst profile and settings. There is no profile or sign-in API, so this page keeps everything in the browser:
// appearance switches take effect immediately, profile fields are stored with "Save changes".
export default function ProfilePage() {
  const toast = useToast()
  const prefs = usePrefs()
  const [draft, setDraft] = useState({ fullName: prefs.fullName, role: prefs.role, email: prefs.email })
  const guide = useGuidance()
  const edit = (k) => (e) => setDraft((d) => ({ ...d, [k]: e.target.value }))

  const save = () => {
    const next = { fullName: draft.fullName.trim(), role: draft.role.trim(), email: draft.email.trim() }
    if (!next.fullName) return toast('Full name is required')
    if (!next.role) return toast('Role is required')
    if (!EMAIL.test(next.email)) return toast('Enter a valid email address')
    setPrefs(next)
    setDraft(next)
    toast('Profile saved in this browser')
  }
  const row = (label, control) => <div className="setrow"><span>{label}</span>{control}</div>
  const sw = (label, key) => row(label, <Toggle label={label} checked={prefs[key]} onChange={(v) => setPrefs({ [key]: v })} />)
  const dirty = draft.fullName !== prefs.fullName || draft.role !== prefs.role || draft.email !== prefs.email

  return (
    <section className="screen">
      <PageHeader title="Analyst Profile and Settings" sub="Manage your analyst profile and preferences" />
      <div className="pf">
        <div className="pf-col">
          <div className="card">
            <div className="ident">
              <div className="big-av" aria-hidden="true">{initialOf(prefs.fullName)}</div>
              <div className="who">
                <h3>{displayName(prefs.fullName)}</h3>
                <span className="role">{prefs.role.replace(/ Tier (\d)/, ' · Tier $1')}</span>
                <span className="mail">{prefs.email}</span>
              </div>
            </div>
            <h3 className="rule sub">Profile details<span>Editable · saved in this browser</span></h3>
            <div className="pad fields">
              <div className="field"><label htmlFor="pf-name">Full name</label><input id="pf-name" value={draft.fullName} onChange={edit('fullName')} autoComplete="name" /></div>
              <div className="field"><label htmlFor="pf-role">Role</label><input id="pf-role" value={draft.role} onChange={edit('role')} /></div>
              <div className="field wide"><label htmlFor="pf-email">Email</label><input id="pf-email" type="email" value={draft.email} onChange={edit('email')} autoComplete="email" /></div>
            </div>
            <div className="cardfoot">
              {dirty && <button className="btn" onClick={() => setDraft({ fullName: prefs.fullName, role: prefs.role, email: prefs.email })}>Discard</button>}
              <button className="btn p" onClick={save}>Save changes</button>
            </div>
          </div>

          <div className="card"><h3 className="rule">Appearance</h3>
            {sw('Dark appearance', 'dark')}
            {sw('Compact tables', 'compact')}
            {row('Language', <span className="val">{PROFILE.language}</span>)}
          </div>
          <div className="card"><h3 className="rule">Notifications</h3>
            {sw('Critical alerts', 'notifyCritical')}
            {sw('Honey-file triggers', 'notifyHoney')}
            {sw('Daily email digest', 'digest')}
            <div className="setfoot">Choices are saved in this browser. Notification delivery is not connected yet.</div>
          </div>
        </div>

        <div className="pf-col">
          <div className="card"><h3 className="rule">Account<span>Read only</span></h3>
            {row('Last sign-in', <span className="val mono">{PROFILE.lastSignIn}</span>)}
            {row('Alerts handled', <span className="val">{PROFILE.alertsHandled}</span>)}
            {row('Two-factor authentication', <Badge tone="ok" label={PROFILE.twoFactor} />)}
            {row('Session timeout', <span className="val">{PROFILE.sessionTimeout}</span>)}
            <div className="cardfoot start">
              <button className="btn logout" disabled title="Sign-in is not part of this build, so there is no session to end"><Icon name="logout" />Log Out</button>
            </div>
          </div>
          <div className="card" data-tour="experience"><h3 className="rule">Guidance</h3>
            <div className="pad">
              <ExperiencePicker value={guide.level} onChange={guide.setLevel} name="profile-experience" />
              <div className="acts" style={{ marginTop: 16 }}><button className="btn" onClick={guide.replay}>Replay tour</button></div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
