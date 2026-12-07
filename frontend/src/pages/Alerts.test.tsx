import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Alerts from './Alerts'
import { alertFixture } from '../test/fixtures'

vi.mock('../api/alerts', () => ({
  fetchAlertsPage: vi.fn(),
  updateAlertStatus: vi.fn(),
  exportAlertsCsv: vi.fn(),
  fetchAlert: vi.fn(),
  fetchAlertHistory: vi.fn(),
}))
vi.mock('../lib/download', () => ({ saveBlob: vi.fn() }))

import { exportAlertsCsv, fetchAlertsPage } from '../api/alerts'
import { saveBlob } from '../lib/download'

const page = {
  items: [alertFixture],
  total: 1,
  stats: { total: 1, by_status: {}, by_severity: {}, by_alert_type: {} },
}

function renderPage() {
  return render(
    <MemoryRouter>
      <Alerts />
    </MemoryRouter>,
  )
}

describe('Alerts export', () => {
  beforeEach(() => {
    vi.mocked(fetchAlertsPage).mockResolvedValue(page)
    vi.mocked(exportAlertsCsv).mockReset()
    vi.mocked(saveBlob).mockReset()
  })

  it('exports the current filters and saves the file', async () => {
    vi.mocked(exportAlertsCsv).mockResolvedValue(new Blob(['id']))
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: 'Export alerts as CSV' }))
    await waitFor(() => expect(saveBlob).toHaveBeenCalledOnce())
    expect(exportAlertsCsv).toHaveBeenCalledOnce()
    expect(vi.mocked(saveBlob).mock.calls[0][1]).toBe('bruteforceguard-alerts.csv')
  })

  it('shows an error and keeps the page usable when the export fails', async () => {
    vi.mocked(exportAlertsCsv).mockRejectedValue(new Error('boom'))
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: 'Export alerts as CSV' }))
    expect(await screen.findByText('Could not export alerts. Please try again.')).toBeInTheDocument()
    expect(saveBlob).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Export alerts as CSV' })).toBeEnabled()
  })
})
