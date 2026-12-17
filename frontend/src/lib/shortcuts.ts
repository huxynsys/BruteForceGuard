/**
 * Keyboard shortcuts for frequent actions (NN/g heuristic 7: flexibility and
 * efficiency of use). They follow the familiar "g then letter" pattern used by
 * GitHub and Gmail. Shortcuts never fire while the user is typing in a field.
 */
export const GO_TO: Record<string, { path: string; label: string }> = {
  d: { path: '/', label: 'Dashboard' },
  e: { path: '/events', label: 'Events' },
  a: { path: '/alerts', label: 'Alerts' },
  s: { path: '/sessions', label: 'Attack Sessions' },
  i: { path: '/ip-management', label: 'IP Management' },
  n: { path: '/analytics', label: 'Analytics' },
  p: { path: '/systems', label: 'Protected Systems' },
  u: { path: '/audit', label: 'Audit Log' },
  h: { path: '/status', label: 'System Status' },
  c: { path: '/settings', label: 'Settings' },
}

export interface ShortcutRow {
  keys: string[]
  description: string
}

export const SHORTCUT_ROWS: ShortcutRow[] = [
  { keys: ['/'], description: 'Focus the search box on this page' },
  { keys: ['?'], description: 'Show this list of shortcuts' },
  { keys: ['Esc'], description: 'Close a panel or dialog' },
  ...Object.entries(GO_TO).map(([key, { label }]) => ({
    keys: ['g', key],
    description: `Go to ${label}`,
  })),
]

/** True when the key press came from somewhere the user is typing. */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  if (target.isContentEditable) return true
  return ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)
}

export interface ShortcutHandlers {
  navigate: (path: string) => void
  openHelp: () => void
  focusSearch: () => boolean
}

/**
 * Creates a key handler. Pressing `g` arms navigation for one second; the next
 * letter picks the page. Returns the handler plus a reset for cleanup.
 */
export function createShortcutHandler(handlers: ShortcutHandlers, now: () => number = Date.now) {
  let armedAt = 0
  return function onKeyDown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return
    if (isTypingTarget(event.target)) return
    // An open dialog owns the keyboard (Esc closes it); do not navigate behind it.
    if (document.querySelector('[role="dialog"][aria-modal="true"]') && event.key !== '?') return

    const key = event.key
    if (armedAt && now() - armedAt < 1000) {
      armedAt = 0
      const target = GO_TO[key.toLowerCase()]
      if (target) {
        event.preventDefault()
        handlers.navigate(target.path)
        return
      }
    }
    if (key === 'g') {
      armedAt = now()
      return
    }
    if (key === '/') {
      if (handlers.focusSearch()) event.preventDefault()
      return
    }
    if (key === '?') {
      event.preventDefault()
      handlers.openHelp()
    }
  }
}
