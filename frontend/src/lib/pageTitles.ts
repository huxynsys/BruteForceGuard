export interface PageTitle {
  title: string
  subtitle: string
}

const PAGE_TITLES: Record<string, PageTitle> = {
  '/': { title: 'Security Overview', subtitle: 'Real-time authentication threat monitoring' },
  '/events': { title: 'Authentication Events', subtitle: 'Raw authentication activity' },
  '/alerts': { title: 'Alerts', subtitle: 'Detection engine output' },
  '/sessions': { title: 'Attack Sessions', subtitle: 'Correlated attack activity' },
  '/ip-management': { title: 'IP Management', subtitle: 'Blocklist and whitelist controls' },
  '/analytics': { title: 'Analytics', subtitle: 'Visual threat analysis' },
  '/systems': { title: 'Protected Systems', subtitle: 'Connect and manage the systems and domains you monitor' },
  '/audit': { title: 'Security Audit Log', subtitle: 'Immutable trail of security-sensitive actions' },
  '/status': { title: 'System Status', subtitle: 'Subsystem health and operational metrics' },
  '/settings': { title: 'Settings', subtitle: 'Dashboard configuration' },
  '/help': { title: 'Help', subtitle: 'How BruteForceGuard works and how to use it' },
}

/** Title for a route, including detail pages such as `/alerts/42`. */
export function pageTitleFor(pathname: string): PageTitle {
  if (PAGE_TITLES[pathname]) return PAGE_TITLES[pathname]
  if (pathname.startsWith('/alerts/')) {
    return { title: 'Alert Details', subtitle: 'Investigation, risk and response' }
  }
  return { title: 'Session Details', subtitle: 'Attack session forensics' }
}
