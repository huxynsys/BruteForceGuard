import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import Login from './Login'
import { getSession } from '../lib/session'

vi.mock('../api/auth', () => ({ login: vi.fn() }))
import { login } from '../api/auth'

const mockedLogin = vi.mocked(login)

function renderLogin() {
  return render(
    <MemoryRouter initialEntries={['/login']}>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/" element={<div>Dashboard</div>} />
      </Routes>
    </MemoryRouter>,
  )
}

function fill(username: string, password: string) {
  fireEvent.change(screen.getByLabelText('Username'), { target: { value: username } })
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: password } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

describe('Login page', () => {
  beforeEach(() => {
    sessionStorage.clear()
    mockedLogin.mockReset()
  })

  it('stores the session and opens the dashboard on success', async () => {
    mockedLogin.mockResolvedValue({
      token: 't',
      username: 'admin',
      role: 'admin',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    })
    renderLogin()
    fill(' admin ', 'pw')
    await screen.findByText('Dashboard')
    expect(mockedLogin).toHaveBeenCalledWith('admin', 'pw')
    expect(getSession()?.username).toBe('admin')
  })

  it('shows the error and stays on the page when login fails', async () => {
    mockedLogin.mockRejectedValue(new Error('Invalid username or password.'))
    renderLogin()
    fill('admin', 'bad')
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password.')
    expect(getSession()).toBeNull()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled()
  })

  it('disables the button while signing in', async () => {
    let resolve: (v: never) => void = () => {}
    mockedLogin.mockReturnValue(new Promise((r) => { resolve = r as never }))
    renderLogin()
    fill('admin', 'pw')
    await waitFor(() => expect(screen.getByRole('button')).toBeDisabled())
    expect(resolve).toBeTypeOf('function')
  })

  it('skips the form when already logged in', () => {
    sessionStorage.setItem(
      'bfg.session',
      JSON.stringify({
        token: 't',
        username: 'a',
        role: 'analyst',
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      }),
    )
    renderLogin()
    expect(screen.getByText('Dashboard')).toBeInTheDocument()
  })
})
