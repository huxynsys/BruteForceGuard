import { describe, expect, it } from 'vitest'

import {
  cloneConfig,
  configsEqual,
  deferredSectionLabel,
  deferredSectionReason,
  getConfigFieldValue,
  listConfigFields,
  validateConfigDraft,
  withFieldValue,
} from './config'
import { runtimeConfigFixture } from '../test/fixtures'

// Pure helpers behind the Settings-page configuration editor. The bounds
// mirror the backend schema (`app/schemas/system_config.py`), so these tests
// pin both the shape of the editable surface and the validation contract the
// editor shows before a save round-trip.

describe('configuration field surface', () => {
  it('lists every engine-consumable number exactly once', () => {
    const fields = listConfigFields(runtimeConfigFixture)

    // 4 services x 6 thresholds + 6 rule windows + 1 correlation window.
    expect(fields).toHaveLength(4 * 6 + 6 + 1)
    expect(new Set(fields.map((f) => f.path)).size).toBe(fields.length)

    expect(fields.map((f) => f.path)).toContain('services.ssh.failure_threshold')
    expect(fields.map((f) => f.path)).toContain('rules.low_and_slow_window_seconds')
    expect(fields.map((f) => f.path)).toContain('session_correlation_timeout_seconds')
  })

  it('reads values back by dot-path', () => {
    expect(
      getConfigFieldValue(runtimeConfigFixture, 'services.api.failure_threshold'),
    ).toBe(20)
    expect(
      getConfigFieldValue(runtimeConfigFixture, 'session_correlation_timeout_seconds'),
    ).toBe(600)
    expect(
      getConfigFieldValue(runtimeConfigFixture, 'services.ssh.does_not_exist'),
    ).toBeNaN()
  })
})

describe('validateConfigDraft', () => {
  it('accepts the engine defaults', () => {
    expect(validateConfigDraft(runtimeConfigFixture)).toEqual({})
  })

  it('rejects a value below the server-side minimum', () => {
    const draft = withFieldValue(
      runtimeConfigFixture,
      'services.ssh.failure_threshold',
      '0',
    )
    expect(validateConfigDraft(draft)).toEqual({
      'services.ssh.failure_threshold': 'Must be between 1 and 1,000.',
    })
  })

  it('rejects a value above the server-side maximum', () => {
    const draft = withFieldValue(
      runtimeConfigFixture,
      'session_correlation_timeout_seconds',
      '59',
    )
    expect(validateConfigDraft(draft)).toEqual({
      session_correlation_timeout_seconds: 'Must be between 60 and 2,592,000.',
    })
  })

  it('rejects non-integer and empty input', () => {
    const fractional = withFieldValue(
      runtimeConfigFixture,
      'rules.failed_then_success_minimum_failures',
      '2.5',
    )
    expect(validateConfigDraft(fractional)).toEqual({
      'rules.failed_then_success_minimum_failures': 'Enter a whole number.',
    })

    const empty = withFieldValue(
      runtimeConfigFixture,
      'rules.failed_then_success_minimum_failures',
      '',
    )
    expect(validateConfigDraft(empty)).toEqual({
      'rules.failed_then_success_minimum_failures': 'Enter a whole number.',
    })
  })

  it('reports only the offending field', () => {
    const draft = withFieldValue(
      runtimeConfigFixture,
      'services.rdp.window_seconds',
      '3000000',
    )
    expect(Object.keys(validateConfigDraft(draft))).toEqual([
      'services.rdp.window_seconds',
    ])
  })
})

describe('draft mutation and equality', () => {
  it('withFieldValue replaces the parsed number without touching siblings', () => {
    const draft = withFieldValue(
      runtimeConfigFixture,
      'services.ssh.failure_threshold',
      '8',
    )
    expect(
      draft.detection.services.ssh.failure_threshold,
    ).toBe(8)
    expect(draft.detection.services.ssh.window_seconds).toBe(300)
    expect(runtimeConfigFixture.detection.services.ssh.failure_threshold).toBe(5)
  })

  it('cloneConfig detaches the copy from the source', () => {
    const clone = cloneConfig(runtimeConfigFixture)
    clone.detection.session_correlation_timeout_seconds = 999
    expect(
      runtimeConfigFixture.detection.session_correlation_timeout_seconds,
    ).toBe(600)
  })

  it('configsEqual ignores key order but not values', () => {
    const reordered = JSON.parse(
      JSON.stringify(runtimeConfigFixture),
    ) as typeof runtimeConfigFixture
    expect(configsEqual(runtimeConfigFixture, reordered)).toBe(true)

    const changed = withFieldValue(
      runtimeConfigFixture,
      'services.web.failure_threshold',
      '11',
    )
    expect(configsEqual(runtimeConfigFixture, changed)).toBe(false)
    expect(configsEqual(runtimeConfigFixture, null)).toBe(false)
  })
})

describe('deferred sections', () => {
  it('labels and explains every category the engine cannot consume', () => {
    expect(deferredSectionLabel('notifications.email')).toBe('Email notifications')
    expect(
      deferredSectionReason('detection.alert_lockout_duration'),
    ).toMatch(/never locks accounts/)
    expect(
      deferredSectionReason('event_processing.polling_interval'),
    ).toMatch(/nothing is polled/)
  })

  it('falls back to the raw key for unknown sections', () => {
    expect(deferredSectionLabel('future.thing')).toBe('future.thing')
    expect(deferredSectionReason('future.thing')).toMatch(/no consumer/)
  })
})
