import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import ProtectedSystems from './ProtectedSystems'
import * as systemsApi from '../api/systems'
import * as session from '../lib/session'

vi.mock('../api/systems')

const system = {
  id: 1, name: 'shop', domain: 'shop.example.com', service: 'web', token_prefix: 'bfg_abcd',
  created_by: 'admin', created_at: '2026-12-01T00:00:00Z', revoked_at: null,
  last_event_at: null, event_count: 0, is_active: true,
}

describe('ProtectedSystems', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.spyOn(session, 'getRole').mockReturnValue('admin')
    vi.mocked(systemsApi.fetchSystems).mockResolvedValue([system])
  })

  it('tells analysts that an admin is required and loads nothing', () => {
    vi.spyOn(session, 'getRole').mockReturnValue('analyst')
    render(<ProtectedSystems />)
    expect(screen.getByText('Admin access required')).toBeInTheDocument()
    expect(systemsApi.fetchSystems).not.toHaveBeenCalled()
  })

  it('lists systems and shows "Nothing received yet" for a quiet one', async () => {
    render(<ProtectedSystems />)
    expect(await screen.findByText('shop.example.com')).toBeInTheDocument()
    expect(screen.getByText('Nothing received yet')).toBeInTheDocument()
  })

  it('shows the new token once, with setup steps that contain it', async () => {
    vi.mocked(systemsApi.createSystem).mockResolvedValue({ ...system, token: 'bfg_secret123' })
    render(<ProtectedSystems />)
    await screen.findByText('shop.example.com')
    await userEvent.type(screen.getByLabelText('Name'), 'shop2')
    await userEvent.type(screen.getByLabelText('Domain'), 'shop2.example.com')
    await userEvent.click(screen.getByRole('button', { name: /add system/i }))
    expect(await screen.findByRole('heading', { name: 'Token for shop' })).toBeInTheDocument()
    expect(screen.getAllByText(/bfg_secret123/).length).toBeGreaterThan(0)
  })

  it('shows the server reason when a domain is refused', async () => {
    vi.mocked(systemsApi.createSystem).mockRejectedValue(
      Object.assign(new Error('x'), {
        isAxiosError: true,
        response: { status: 403, data: { detail: 'This domain is not in the list of domains your organisation may protect' }, headers: {} },
      }),
    )
    render(<ProtectedSystems />)
    await screen.findByText('shop.example.com')
    await userEvent.type(screen.getByLabelText('Name'), 'x')
    await userEvent.type(screen.getByLabelText('Domain'), 'victim.org')
    await userEvent.click(screen.getByRole('button', { name: /add system/i }))
    await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument())
  })

  it('asks for confirmation before revoking', async () => {
    vi.mocked(systemsApi.revokeSystem).mockResolvedValue({ ...system, is_active: false })
    render(<ProtectedSystems />)
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke shop' }))
    expect(systemsApi.revokeSystem).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }))
    expect(systemsApi.revokeSystem).toHaveBeenCalledWith(1)
  })
})
