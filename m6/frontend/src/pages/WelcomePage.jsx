import { useState } from 'react'
import { Link } from 'react-router-dom'
import InstallDialog from '../components/InstallDialog.jsx'
import Logo from '../components/Logo.jsx'
import { promptInstall, usePwa } from '../utils/pwa.js'

// Public entry page: introduces the product and leads to the console. The console itself lives at the existing routes.
export default function WelcomePage() {
  const pwa = usePwa()
  const [open, setOpen] = useState(false)
  return (
    <div className="landing">
      <header><Logo size={30} wordmark /></header>
      <main className="landing-main">
        <p className="eyebrow">M6 Analyst Console</p>
        <h1>See what AI-RDR detected. Decide what happens next.</h1>
        <p className="lede">AI-RDR detects and contains ransomware automatically. The console is where an analyst reviews each alert, checks the evidence, and confirms or reverses the response.</p>
        <div className="acts">
          <Link to="/" className="btn p lg">Launch console</Link>
          {!pwa.installed && <button className="btn lg" onClick={() => (pwa.canPrompt ? promptInstall() : setOpen(true))}>Install app</button>}
        </div>
        <dl className="landing-list">
          <div><dt>Alerts and response</dt><dd>A live feed, full evidence, and the Freeze → Verify → Kill or Isolate workflow, with Thaw for false positives.</dd></div>
          <div><dt>Honey files</dt><dd>Decoy files that turn any interaction into a high-confidence alert.</dd></div>
          <div><dt>Context and explanation</dt><dd>Threat intelligence for each indicator, and SHAP explanations for ML detections.</dd></div>
        </dl>
        <p className="mut small">The console connects to your AI-RDR backend, so live monitoring and response need a connection. Installing adds a launcher; it does not run the backend or work offline.</p>
      </main>
      <InstallDialog open={open} onClose={() => setOpen(false)} />
    </div>
  )
}
