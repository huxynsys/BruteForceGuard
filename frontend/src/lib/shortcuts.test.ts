import { afterEach, describe, expect, it, vi } from 'vitest'
import { createShortcutHandler, isTypingTarget } from './shortcuts'

function press(handler: (e: KeyboardEvent) => void, key: string, target?: HTMLElement, init: KeyboardEventInit = {}) {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init })
  Object.defineProperty(event, 'target', { value: target ?? document.body })
  handler(event)
  return event
}

function setup() {
  const handlers = { navigate: vi.fn(), openHelp: vi.fn(), focusSearch: vi.fn(() => true) }
  let t = 1000
  const onKey = createShortcutHandler(handlers, () => t)
  return { handlers, onKey, advance: (ms: number) => (t += ms) }
}

afterEach(() => {
  document.body.innerHTML = ''
})

describe('keyboard shortcuts', () => {
  it('goes to a page with g then a letter', () => {
    const { handlers, onKey } = setup()
    press(onKey, 'g')
    press(onKey, 'a')
    expect(handlers.navigate).toHaveBeenCalledWith('/alerts')
  })
  it('forgets a lone g after a second', () => {
    const { handlers, onKey, advance } = setup()
    press(onKey, 'g')
    advance(1500)
    press(onKey, 'a')
    expect(handlers.navigate).not.toHaveBeenCalled()
  })
  it('ignores shortcuts while typing in a field', () => {
    const { handlers, onKey } = setup()
    const input = document.createElement('input')
    document.body.append(input)
    press(onKey, 'g', input)
    press(onKey, 'a', input)
    press(onKey, '?', input)
    expect(handlers.navigate).not.toHaveBeenCalled()
    expect(handlers.openHelp).not.toHaveBeenCalled()
    expect(isTypingTarget(input)).toBe(true)
  })
  it('does not hijack browser shortcuts with Ctrl or Cmd', () => {
    const { handlers, onKey } = setup()
    press(onKey, 'g', undefined, { ctrlKey: true })
    press(onKey, 'a', undefined, { ctrlKey: true })
    expect(handlers.navigate).not.toHaveBeenCalled()
  })
  it('focuses search on / and only prevents the key when there is a search box', () => {
    const { handlers, onKey } = setup()
    expect(press(onKey, '/').defaultPrevented).toBe(true)
    handlers.focusSearch.mockReturnValue(false)
    expect(press(onKey, '/').defaultPrevented).toBe(false)
  })
  it('opens the help dialog on ?', () => {
    const { handlers, onKey } = setup()
    press(onKey, '?')
    expect(handlers.openHelp).toHaveBeenCalledOnce()
  })
  it('does not navigate behind an open dialog', () => {
    const { handlers, onKey } = setup()
    const dialog = document.createElement('div')
    dialog.setAttribute('role', 'dialog')
    dialog.setAttribute('aria-modal', 'true')
    document.body.append(dialog)
    press(onKey, 'g')
    press(onKey, 'a')
    expect(handlers.navigate).not.toHaveBeenCalled()
  })
})
