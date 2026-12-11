import { useEffect, useRef } from 'react'
import { Keyboard, X } from 'lucide-react'
import { SHORTCUT_ROWS } from '../../lib/shortcuts'

/** The list of keyboard shortcuts, opened with "?". Esc or the close button dismisses it. */
export default function ShortcutsDialog({ onClose }: { onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    closeRef.current?.focus()
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <section
        className="confirmation-modal shortcuts-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="shortcuts-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button ref={closeRef} className="modal-close" type="button" aria-label="Close shortcuts" onClick={onClose}>
          <X size={17} />
        </button>
        <div className="modal-icon">
          <Keyboard size={20} />
        </div>
        <p className="eyebrow">Work faster</p>
        <h2 id="shortcuts-title">Keyboard shortcuts</h2>
        <table className="shortcuts-table">
          <tbody>
            {SHORTCUT_ROWS.map((row) => (
              <tr key={row.description}>
                <td>
                  {row.keys.map((key, index) => (
                    <span key={index}>
                      {index > 0 && <span className="shortcut-then"> then </span>}
                      <kbd>{key}</kbd>
                    </span>
                  ))}
                </td>
                <td>{row.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="shortcuts-note">Shortcuts are off while you type in a field.</p>
      </section>
    </div>
  )
}
