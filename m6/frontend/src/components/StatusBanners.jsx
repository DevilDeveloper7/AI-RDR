import Icon from './Icon.jsx'
import { applyUpdate, useOnline, usePwa } from '../utils/pwa.js'

// Offline notice and "new version" notice shown at the top of the console.
export default function StatusBanners() {
  const online = useOnline()
  const pwa = usePwa()
  return (
    <>
      {!online && (
        <div className="banner warn" role="status">
          <Icon name="wifioff" />
          <span><b>You are offline.</b> Live monitoring and response actions are unavailable until the connection returns. No alert data is stored on this device.</span>
        </div>
      )}
      {pwa.updateReady && (
        <div className="banner" role="status">
          <Icon name="refresh" />
          <span>A new version of the console is ready.</span>
          <button className="link" onClick={applyUpdate}>Refresh to update</button>
        </div>
      )}
    </>
  )
}
