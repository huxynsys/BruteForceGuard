import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'

import ConfigEditor from './ConfigEditor'
import {
  runtimeConfigFixture,
  savedSystemConfigFixture,
  systemConfigFixture,
} from '../../test/fixtures'

// Mock at the API boundary so the test exercises the full flow:
// load -> draft edits -> client validation -> versioned save / reset.
vi.mock('../../api/config', () => ({
  fetchRuntimeConfig: vi.fn(),
  saveRuntimeConfig: vi.fn(),
  resetRuntimeConfig: vi.fn(),
}))

import {
  fetchRuntimeConfig,
  saveRuntimeConfig,
  resetRuntimeConfig,
} from '../../api/config'

const mocked = {
  fetchRuntimeConfig: vi.mocked(fetchRuntimeConfig),
  saveRuntimeConfig: vi.mocked(saveRuntimeConfig),
  resetRuntimeConfig: vi.mocked(resetRuntimeConfig),
}

function sshThresholdInput(): HTMLInputElement {
  return screen.getByLabelText(
    'SSH · Failed-attempt threshold',
  ) as HTMLInputElement
}

beforeEach(() => {
  vi.clearAllMocks()
  mocked.fetchRuntimeConfig.mockResolvedValue(systemConfigFixture)
})

describe('detection configuration editor', () => {
  it('renders the effective configuration with its version metadata', async () => {
    render(<ConfigEditor />)

    expect(await screen.findByText(/Version 1/)).toBeInTheDocument()
    expect(sshThresholdInput().value).toBe('5')
    expect(screen.getByLabelText('API · Detection window (seconds)')).toHaveValue(300)
    expect(
      screen.getByLabelText('Session correlation window (seconds)'),
    ).toHaveValue(600)

    // Never-saved deployments say so explicitly.
    expect(screen.getByText(/built-in defaults \(never saved\)/)).toBeInTheDocument()

    // Save is inert until something actually changes.
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    expect(screen.getByText('All changes saved.')).toBeInTheDocument()
  })

  it('surfaces the categories the engine cannot consume as explicit rows', async () => {
    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    expect(screen.getByText('Account lockout duration')).toBeInTheDocument()
    expect(screen.getByText('Event polling interval')).toBeInTheDocument()
    expect(screen.getByText('Email notifications')).toBeInTheDocument()
    expect(screen.getByText(/never locks accounts/)).toBeInTheDocument()
    expect(
      screen.getByText('notifications.slack_or_webhook'),
    ).toBeInTheDocument()
  })

  it('blocks saving an out-of-range value with an inline error', async () => {
    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    fireEvent.change(sshThresholdInput(), { target: { value: '0' } })

    await waitFor(() => {
      expect(
        screen.getByText('Must be between 1 and 1,000.'),
      ).toBeInTheDocument()
    })
    expect(sshThresholdInput()).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    expect(mocked.saveRuntimeConfig).not.toHaveBeenCalled()
  })

  it('saves the edited profile through the versioned PUT and rebaselines', async () => {
    mocked.saveRuntimeConfig.mockResolvedValue(savedSystemConfigFixture)
    // First load serves the current document; the post-save reload serves
    // the server's saved version 2.
    mocked.fetchRuntimeConfig
      .mockResolvedValueOnce(systemConfigFixture)
      .mockResolvedValue(savedSystemConfigFixture)

    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    const saveButton = screen.getByRole('button', { name: 'Save changes' })
    expect(saveButton).toBeDisabled()

    fireEvent.change(sshThresholdInput(), { target: { value: '8' } })
    await waitFor(() => expect(saveButton).toBeEnabled())

    fireEvent.click(saveButton)

    await waitFor(() => {
      expect(mocked.saveRuntimeConfig).toHaveBeenCalledWith(
        1,
        expect.objectContaining({
          detection: expect.objectContaining({
            services: expect.objectContaining({
              ssh: expect.objectContaining({ failure_threshold: 8 }),
            }),
            // Untouched values travel unchanged (whole-document replace).
            rules: runtimeConfigFixture.detection.rules,
          }),
        }),
      )
    })

    expect(
      await screen.findByText(/saved as version 2/),
    ).toBeInTheDocument()

    // Rebaselined against the saved document: clean state, new version.
    await waitFor(() => expect(screen.getByText(/Version 2/)).toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    expect(sshThresholdInput().value).toBe('8')
    expect(
      screen.getByText(/updated by admin \(admin\)/),
    ).toBeInTheDocument()
  })


  it('discloses a save conflict instead of silently overwriting', async () => {
    mocked.saveRuntimeConfig.mockRejectedValue(
      new Error(
        'The configuration changed on the server while you were editing. Reload the latest version and try again.',
      ),
    )

    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    fireEvent.change(sshThresholdInput(), { target: { value: '9' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /changed on the server/,
      )
    })
    // The operator's edits survive the rejection for retry.
    expect(sshThresholdInput().value).toBe('9')
  })

  it('cancels back to the last saved values', async () => {
    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    fireEvent.change(sshThresholdInput(), { target: { value: '42' } })
    await waitFor(() =>
      expect(
        screen.getByText(
          'Unsaved changes — the engine still runs the saved version.',
        ),
      ).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))

    await waitFor(() => expect(sshThresholdInput().value).toBe('5'))
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
  })

  it('resets to defaults only after an explicit confirmation', async () => {
    mocked.resetRuntimeConfig.mockResolvedValue(systemConfigFixture)

    render(<ConfigEditor />)
    await screen.findByText(/Version 1/)

    fireEvent.click(screen.getByRole('button', { name: 'Reset to defaults' }))

    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('Reset detection configuration?')
    expect(mocked.resetRuntimeConfig).not.toHaveBeenCalled()

    fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm reset' }))

    await waitFor(() => {
      expect(mocked.resetRuntimeConfig).toHaveBeenCalledTimes(1)
    })
    expect(
      await screen.findByText(/Built-in defaults restored as version/),
    ).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('explains the admin-role requirement when the load is rejected', async () => {
    mocked.fetchRuntimeConfig.mockRejectedValue(
      new Error(
        'Changing the system configuration requires the admin role. Configure VITE_ALERT_TRIAGE_TOKEN with an admin token (ALERT_TRIAGE_API_TOKENS on the server).',
      ),
    )

    render(<ConfigEditor />)

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument()
    })
    expect(screen.getByText('Unable to load data')).toBeInTheDocument()
    expect(screen.getByText(/requires the admin role/)).toBeInTheDocument()
  })
})
