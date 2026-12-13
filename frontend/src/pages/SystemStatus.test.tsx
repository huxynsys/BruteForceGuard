import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import SystemStatus from './SystemStatus'
import {
  healthFixture,
  notReadyFixture,
  readinessFixture,
  systemStatusFixture,
} from '../test/fixtures'

// Mock the API boundary (not the hooks) so fetch -> useApi -> page is the
// full path under test, matching the DashboardPage convention.
vi.mock('../api/dashboard', () => ({
  fetchHealth: vi.fn(),
  fetchReadiness: vi.fn(),
  fetchSystemStatus: vi.fn(),
}))

import { fetchHealth, fetchReadiness, fetchSystemStatus } from '../api/dashboard'

const mocked = {
  fetchHealth: vi.mocked(fetchHealth),
  fetchReadiness: vi.mocked(fetchReadiness),
  fetchSystemStatus: vi.mocked(fetchSystemStatus),
}

const SUBSYSTEM_NAMES = [
  'Backend API',
  'Database',
  'Detection Engine',
  'Event Collector',
  'Real-time Connection',
  'Notifications',
]

beforeEach(() => {
  vi.clearAllMocks()
  mocked.fetchHealth.mockResolvedValue(healthFixture)
  mocked.fetchReadiness.mockResolvedValue(readinessFixture)
  mocked.fetchSystemStatus.mockResolvedValue(systemStatusFixture)
})

describe('SystemStatus page', () => {
  it('renders every subsystem with the tri-state verdict from the backend', async () => {
    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByText('Backend API')).toBeInTheDocument()
    })

    for (const name of SUBSYSTEM_NAMES) {
      expect(screen.getByText(name)).toBeInTheDocument()
    }

    // Notifications is honestly UNAVAILABLE because no notifier exists...
    const notificationsRow = screen
      .getByText('Notifications')
      .closest('li') as HTMLElement
    expect(within(notificationsRow).getByText('UNAVAILABLE')).toBeInTheDocument()

    // ...while each required subsystem carries its backend verdict verbatim.
    for (const name of ['Backend API', 'Database', 'Detection Engine']) {
      const row = screen.getByText(name).closest('li') as HTMLElement
      expect(within(row).getByText('HEALTHY')).toBeInTheDocument()
    }

    expect(
      screen.getByText('All required subsystems operational'),
    ).toBeInTheDocument()
  })

  it('shows the operational metrics, honestly including queue depth', async () => {
    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByText('Events processed')).toBeInTheDocument()
    })

    expect(screen.getByText('12874')).toBeInTheDocument()
    expect(screen.getByText('2.35')).toBeInTheDocument()
    expect(screen.getByText('132')).toBeInTheDocument()

    const queueRow = screen.getByText('Queue depth').closest('div') as HTMLElement
    expect(within(queueRow).getByText('0 — no queue')).toBeInTheDocument()

    const errorRow = screen
      .getByText('Processing errors')
      .closest('div') as HTMLElement
    expect(within(errorRow).getByText('0')).toBeInTheDocument()
  })

  it('separates the liveness probe from the readiness probe', async () => {
    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByText('Liveness — GET /health')).toBeInTheDocument()
    })

    expect(screen.getByText('Readiness — GET /health/ready')).toBeInTheDocument()
    expect(mocked.fetchHealth).toHaveBeenCalled()
    expect(mocked.fetchReadiness).toHaveBeenCalled()

    // The page states what each probe actually asks (the phrase appears in
    // the intro and in the liveness row).
    expect(
      screen.getAllByText(/never touches the database/).length,
    ).toBeGreaterThan(0)
    expect(
      screen.getByText(/can actually perform its required work/),
    ).toBeInTheDocument()

    const livenessRow = screen
      .getByText('Liveness — GET /health')
      .closest('li') as HTMLElement
    expect(within(livenessRow).getByText('ALIVE')).toBeInTheDocument()

    const readinessRow = screen
      .getByText('Readiness — GET /health/ready')
      .closest('li') as HTMLElement
    expect(within(readinessRow).getByText('READY')).toBeInTheDocument()
  })

  it('reports a failing readiness check without claiming READY', async () => {
    mocked.fetchReadiness.mockResolvedValue(notReadyFixture)

    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByText('NOT READY')).toBeInTheDocument()
    })
    expect(screen.getByText(/Failing: database/)).toBeInTheDocument()
    expect(screen.queryByText('READY')).not.toBeInTheDocument()
  })

  it('reports this browser’s live connection state as observed', async () => {
    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByText(/This browser:/)).toBeInTheDocument()
    })
    expect(
      screen.getByText(
        /^This browser: (poll loop not started|connecting|receiving updates|reconnecting|disconnected)/,
      ),
    ).toBeInTheDocument()
  })

  it('surfaces an unreachable status API without inventing health', async () => {
    mocked.fetchSystemStatus.mockRejectedValue(new Error('status unreachable'))

    render(<SystemStatus />)

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument()
    })
    expect(screen.getByText('status unreachable')).toBeInTheDocument()
    expect(screen.queryByText('Backend API')).not.toBeInTheDocument()
    expect(screen.queryByText('HEALTHY')).not.toBeInTheDocument()
  })
})