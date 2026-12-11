import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Help from './Help'

describe('Help page', () => {
  it('explains statuses, severities, detections, connecting an app and shortcuts', () => {
    render(
      <MemoryRouter>
        <Help />
      </MemoryRouter>,
    )
    expect(screen.getByRole('heading', { name: 'What each status means' })).toBeInTheDocument()
    expect(screen.getByText(/^false positive$/i)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Severity' })).toBeInTheDocument()
    expect(screen.getByText('Password Spray')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Send each login attempt' })).toBeInTheDocument()
    expect(screen.getByText('Go to Alerts')).toBeInTheDocument()
  })

  it('never states a numeric threshold (those come from Settings)', () => {
    const { container } = render(
      <MemoryRouter>
        <Help />
      </MemoryRouter>,
    )
    const text = container.textContent ?? ''
    expect(text).not.toMatch(/\b\d+\s+(failed|failures|attempts|minutes|seconds)\b/i)
  })
})
