import { useState } from 'react'
import { Link } from 'react-router-dom'
import ExperiencePicker from '../components/ExperiencePicker.jsx'
import InstallDialog from '../components/InstallDialog.jsx'
import PageHeader from '../components/PageHeader.jsx'
import { useGuidance } from '../components/Onboarding.jsx'
import { reducedMotion } from '../utils/motion.js'
import { promptInstall, usePwa } from '../utils/pwa.js'

const SECTIONS = [
  ['about', 'What AI-RDR is'], ['console', 'The M6 analyst console'], ['dashboard', 'Dashboard'], ['alerts', 'Alerts and alert details'],
  ['workflow', 'Response workflow'], ['honey', 'Honey Files'], ['intel', 'Threat Intelligence'], ['shap', 'SHAP explanations'],
  ['integrations', 'Integrations'], ['app', 'Installing and offline use'], ['trouble', 'Troubleshooting'],
]

const Sec = ({ id, title, children }) => <section id={id} className="help-sec"><h3>{title}</h3>{children}</section>

export default function HelpPage() {
  const { level, setLevel, replay } = useGuidance()
  const pwa = usePwa()
  const [installOpen, setInstallOpen] = useState(false)
  const jump = (id) => document.getElementById(id)?.scrollIntoView?.({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' })

  return (
    <section className="screen">
      <PageHeader title="Help" sub="What each part of the console does, and what to do when something is unavailable" />
      <div className="help">
        <nav className="help-toc" aria-label="Help topics">
          {SECTIONS.map(([id, label]) => <button key={id} onClick={() => jump(id)}>{label}</button>)}
        </nav>
        <div className="help-body">
          <div className="card pad help-guide">
            <div>
              <b>Guided tour</b>
              <p className="mut">Replay the walkthrough of the real screens, or change how much guidance you get.</p>
            </div>
            <ExperiencePicker value={level} onChange={setLevel} name="help-experience" />
            <div className="acts"><button className="btn p" onClick={replay}>Replay tour</button></div>
          </div>

          <Sec id="about" title="What AI-RDR is">
            <p>AI-RDR is a ransomware detection and response project. It watches Linux hosts for signs of ransomware, responds automatically to contain a suspicious process, and gives a human analyst the evidence needed to confirm or reverse that response.</p>
          </Sec>
          <Sec id="console" title="The M6 analyst console">
            <p>M6 is the analyst-facing module. It does not detect anything by itself: it shows alerts and context produced by the other AI-RDR modules and lets you act on them. You can acknowledge an alert, override an automatic response, review the SHAP explanation for an ML detection, and check the status of the connections between modules.</p>
            <p>The console talks to the AI-RDR backend. When the backend cannot be reached, the console says so instead of showing old data.</p>
          </Sec>
          <Sec id="dashboard" title="Dashboard">
            <p>The dashboard is the starting point. The four figures at the top (active alerts, critical alerts, honey files, systems monitored) each open the matching list when selected. Below them:</p>
            <ul>
              <li><b>Live Alert Feed</b> lists the latest alerts. Select a row to open the alert.</li>
              <li><b>Monitored honey files</b> shows the decoy files and whether any has been triggered.</li>
              <li><b>Threat Intelligence Context</b> lists recent indicators. It is enrichment only.</li>
              <li><b>Recent Response Activity</b> is the log of automatic and analyst actions.</li>
            </ul>
          </Sec>
          <Sec id="alerts" title="Alerts and alert details">
            <p>The Alerts page lists every alert. Use the filters (severity, detection type, response state, host, time range) or the search box. Selecting a row opens a quick summary; <b>Investigate</b> opens the full alert.</p>
            <p>The alert detail page shows the severity, detection method, affected host and process, evidence, a timeline, the supporting signals behind the detection, the current response status, and the actions you can take.</p>
          </Sec>
          <Sec id="workflow" title="Response workflow">
            <p>The automatic response is <b>Freeze → Verify → Kill or Isolate</b>. The suspicious process is frozen first, verification runs, and then the process is killed and the host isolated. If the alert is a false positive, the response is <b>Thaw</b>: the process is released.</p>
            <ul>
              <li><b>Acknowledge</b> confirms you have seen the alert. The automatic response carries on unchanged.</li>
              <li><b>Override response</b> replaces the current action with Thaw. It needs a written reason and a confirmation, and is recorded against your account.</li>
              <li><b>Confirm Kill / Isolate</b> confirms that the process should be killed and the host isolated.</li>
            </ul>
            <p>Once a response is final (Isolated or Thawed) it can no longer be changed from the console.</p>
          </Sec>
          <Sec id="honey" title="Honey Files">
            <p>Honey files are decoy files placed on monitored hosts. No legitimate process should open them, so any interaction is treated as a high-confidence alert. The Honey Files page shows the watcher status, how many decoys exist, how many have been triggered, and the latest interaction.</p>
            <p><b>Protected</b> means the decoy has not been touched. <b>TRIGGERED</b> means something interacted with it; a linked alert is available from that row.</p>
          </Sec>
          <Sec id="intel" title="Threat Intelligence">
            <p>Threat Intelligence gives context about indicators found in alerts (IP addresses, file hashes, domains): their reputation (Malicious, Suspicious, Clean or Unknown), where the information came from, and which alert they relate to. It enriches an alert for the analyst and is not used to make the detection decision.</p>
            <p>Long file hashes are shown shortened (for example 9f2c…e41a). Hover over one to see the full value, or search the full value in the search box.</p>
          </Sec>
          <Sec id="shap" title="SHAP explanations">
            <p>For ML behavioural detections, the SHAP page shows which behaviours pushed the model towards its ransomware score. Red bars increased the likelihood, grey bars reduced it, and longer bars mean a bigger effect. Honey-file alerts skip the ML stage, so they have no SHAP explanation, and the console says so.</p>
          </Sec>
          <Sec id="integrations" title="Integrations">
            <p>Integration Status shows the interface between each module and the console, and lets you run a contract check on a module or on all of them. The status the backend reports is one of:</p>
            <dl className="states">
              <dt>Connected</dt><dd>The check passed against the real module.</dd>
              <dt>Stubbed</dt><dd>The module is represented by mock, provisional data. It is not live and is not a fault.</dd>
              <dt>Warning</dt><dd>The module responded, but the check found something that needs attention.</dd>
              <dt>Failed</dt><dd>The check failed or the module could not be reached.</dd>
            </dl>
            <p>A Stubbed integration is never shown as Connected. Treat Stubbed data as a stand-in until the real module is connected.</p>
          </Sec>
          <Sec id="app" title="Installing and offline use">
            <p>You can install the console as an app so it opens in its own window. It is the same console and still needs the backend.</p>
            <div className="acts">
              {pwa.installed
                ? <span className="mut">AI-RDR is running as an installed app.</span>
                : <button className="btn" onClick={() => (pwa.canPrompt ? promptInstall() : setInstallOpen(true))}>{pwa.canPrompt ? 'Install app' : 'How to install'}</button>}
            </div>
            <p>Only the app’s own files (pages, icons, scripts) are stored on your device. Alerts, threat intelligence, honey-file data and settings from the backend are never stored for offline use, and live monitoring and response actions do not work offline. When you are offline the console says so.</p>
            <p>When a new version is available, a notice appears at the top of the console. Refresh when it suits you; it never reloads while you are working.</p>
          </Sec>
          <Sec id="trouble" title="Troubleshooting">
            <details><summary>“API unreachable” or “Request timed out”</summary>
              <p>The console could not reach the AI-RDR backend. Check your connection, make sure the backend is running, then select Retry. In local development the backend is expected on port 5001, and the dev server forwards <code>/api</code> to it.</p></details>
            <details><summary>The console says I am offline</summary>
              <p>Your device has no network connection. Live data and response actions return when it reconnects. Nothing needs to be done in the console.</p></details>
            <details><summary>An integration shows Stubbed</summary>
              <p>That module is using mock data. It is expected until the real module is connected. Run Check to confirm its current state.</p></details>
            <details><summary>An integration shows Warning or Failed</summary>
              <p>Run Check on that row again. If it persists, the module or its interface needs attention outside the console; the endpoint shown in the table is the one that was tested.</p></details>
            <details><summary>No SHAP explanation for an alert</summary>
              <p>SHAP exists only for ML behavioural detections. Honey-file alerts do not use the ML stage.</p></details>
            <details><summary>No alerts are listed</summary>
              <p>Reset the filters and clear the search box. If the list is still empty, no alerts have been received.</p></details>
            <details><summary>The page looks out of date after an update</summary>
              <p>Use the Refresh to update notice, or close and reopen the app. If it persists, reload the page.</p></details>
            <details><summary>My settings disappeared</summary>
              <p>Your name, appearance and guidance choices are saved in this browser only. Clearing site data or using another browser starts from the defaults.</p></details>
          </Sec>
          <p className="mut small"><Link to="/welcome">About the AI-RDR console</Link></p>
        </div>
      </div>
      <InstallDialog open={installOpen} onClose={() => setInstallOpen(false)} />
    </section>
  )
}
