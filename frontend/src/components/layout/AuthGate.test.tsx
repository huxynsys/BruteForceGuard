import { beforeEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import AuthGate from './AuthGate'
import { saveSession } from '../../lib/session'

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/login" element={<div>Login page</div>} />
        <Route element={<AuthGate />}>
          <Route path="/alerts" element={<div>Alerts page</div>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )
}

describe('AuthGate', () => {
  beforeEach(() => sessionStorage.clear())

  it('redirects to login when there is no session', () => {
    renderAt('/alerts')
    expect(screen.getByText('Login page')).toBeInTheDocument()
  })

  it('shows the page when a valid session exists', () => {
    saveSession({
      token: 't',
      username: 'a',
      role: 'analyst',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    })
    renderAt('/alerts')
    expect(screen.getByText('Alerts page')).toBeInTheDocument()
  })
})
