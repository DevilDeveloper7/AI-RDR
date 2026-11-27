import { useEffect, useRef } from 'react'

export default function Modal({ open, title, onClose, children }) {
  const box = useRef(null)
  useEffect(() => {
    if (!open) return undefined
    const previous = document.activeElement
    box.current?.focus()
    const onKey = (e) => e.key === 'Escape' && onClose()
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey); previous?.focus?.() }
  }, [open, onClose])
  return (
    <div id="ov" className={open ? 'on' : undefined} onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="mt" tabIndex={-1} ref={box}>
        {open && (<><h3 id="mt">{title}</h3>{children}</>)}
      </div>
    </div>
  )
}
