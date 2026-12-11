import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import Layout from './Layout'

vi.mock('../../api/dashboard', () => ({
  fetchHealth: vi.fn().mockResolvedValue({ status: 'healthy' }),
}))
vi.mock('../../api/auth', () => ({ logout: vi.fn() }))
vi.mock('../../lib/liveConnection', () => ({
  liveConnection: { start: vi.fn(), stop: vi.fn(), subscribe: vi.fn(() => () => {}), getSnapshot: vi.fn(() => ({})) },
}))
vi.mock('./LiveStatusIndicator', () => ({ default: () => <span>live</span> }))

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<p>dashboard page</p>} />
          <Route path="/alerts" element={<input type="search" aria-label="page search" />} />
          <Route path="/help" element={<p>help page</p>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )
}

describe('Layout', () => {
  beforeEach(() => {
    sessionStorage.setItem(
      'bfg.session',
      JSON.stringify({
        token: 't',
        username: 'alice',
        role: 'analyst',
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      }),
    )
  })

  it('names the page in the browser tab', () => {
    renderAt('/alerts')
    expect(document.title).toBe('Alerts · BruteForceGuard')
  })

  it('shows who is signed in and a separate, labelled Sign out', () => {
    renderAt('/')
    expect(screen.getByText('alice')).toBeInTheDocument()
    expect(screen.getByText('analyst')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign out' })).toHaveTextContent('Sign out')
  })

  it('links to Help in the sidebar', () => {
    renderAt('/')
    expect(screen.getByRole('link', { name: 'Help' })).toHaveAttribute('href', '/help')
  })

  it('opens the shortcuts list with ? and closes it with Escape', async () => {
    renderAt('/')
    fireEvent.keyDown(document.body, { key: '?' })
    expect(await screen.findByRole('dialog', { name: 'Keyboard shortcuts' })).toBeInTheDocument()
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('goes to Alerts with g then a', async () => {
    renderAt('/')
    fireEvent.keyDown(document.body, { key: 'g' })
    fireEvent.keyDown(document.body, { key: 'a' })
    await waitFor(() => expect(document.title).toBe('Alerts · BruteForceGuard'))
  })

  it('focuses the page search box with /', async () => {
    renderAt('/alerts')
    fireEvent.keyDown(document.body, { key: '/' })
    await waitFor(() => expect(screen.getByLabelText('page search')).toHaveFocus())
  })
})
