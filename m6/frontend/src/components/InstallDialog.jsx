import Modal from './Modal.jsx'
import { installGuide, promptInstall, usePwa } from '../utils/pwa.js'

// Install flow: uses the browser's own install prompt where it exists, and shows platform instructions otherwise.
export default function InstallDialog({ open, onClose }) {
  const pwa = usePwa()
  const guide = installGuide()
  const install = async () => { await promptInstall(); onClose() }
  return (
    <Modal open={open} title="Install AI-RDR" onClose={onClose}>
      <p className="mut">Installing adds AI-RDR to your apps so it opens in its own window. It is the same analyst console and still needs a connection to the AI-RDR backend.</p>
      {pwa.canPrompt ? (
        <div className="acts"><button className="btn" onClick={onClose}>Not now</button><button className="btn p" onClick={install}>Install</button></div>
      ) : (
        <>
          <h4 className="mini">{guide.name}</h4>
          <ol className="guide">{guide.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          {guide.note && <p className="mut small">{guide.note}</p>}
          <div className="acts"><button className="btn p" onClick={onClose}>Done</button></div>
        </>
      )}
    </Modal>
  )
}
