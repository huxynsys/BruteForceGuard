import { useEffect, useRef, useSyncExternalStore } from 'react'
import { liveConnection, type LiveChange, type LiveState } from '../lib/liveConnection'
import type { LiveSection } from '../types/live'

/**
 * Live-connection React bindings.
 *
 * `useLiveStatus` mirrors the shared connection's state into a component via
 * `useSyncExternalStore` (the connection is started once in `Layout`, so every
 * page reads the same instance).  `useLiveRefresh` wires a page's existing
 * refresh callback to the feed: when a section the page cares about changes,
 * it re-reads its authoritative endpoint - never a full-page reload, and never
 * data rendered from the slim feed alone.
 */

/** Subscribe a component to the shared connection's status. */
export function useLiveStatus(): LiveState {
  return useSyncExternalStore(
    liveConnection.subscribeStatus,
    liveConnection.getSnapshot,
    liveConnection.getSnapshot,
  )
}

export interface UseLiveRefreshOptions {
  /**
   * Sections that should trigger `onChange`. Defaults to every section, so a
   * page that shows several streams refreshes when any of them moves.
   */
  sections?: LiveSection[]
  /** Ignore deltas that only touched sections outside `sections`. */
  onChange: (change: LiveChange) => void
}

/**
 * Call `onChange` whenever the shared feed reports a relevant change.
 *
 * The subscription is stable across renders (the callback is read from a ref),
 * so a changing `sections` list does not churn the store, and a re-render
 * never re-subscribes.
 */
export function useLiveRefresh({
  sections,
  onChange,
}: UseLiveRefreshOptions): void {
  const onChangeRef = useRef(onChange)
  const sectionsRef = useRef(sections)

  // Keep refs current without touching them during render.
  useEffect(() => {
    onChangeRef.current = onChange
    sectionsRef.current = sections
  })

  useEffect(
    () =>
      liveConnection.onChange((change) => {
        // The store already folds truncated sections into `change.sections`,
        // so a watched section that was cut off still triggers a refresh.
        const watched = sectionsRef.current
        if (watched && !change.sections.some((s) => watched.includes(s))) {
          return
        }
        onChangeRef.current(change)
      }),
    [],
  )
}
