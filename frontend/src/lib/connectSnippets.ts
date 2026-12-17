/**
 * Copy-paste instructions for connecting a registered system. The token is
 * either the real one (shown once, right after creating or rotating) or the
 * placeholder, so a saved token is never rebuilt or stored in the browser.
 */
export const TOKEN_PLACEHOLDER = '<YOUR_TOKEN>'

export interface SnippetInput {
  baseUrl: string
  name: string
  domain: string
  service: string
  token?: string
}

export interface Snippet {
  id: string
  title: string
  hint: string
  code: string
}

/** Origin of the API as the monitored system sees it, without a trailing slash. */
export function resolveBaseUrl(apiBase: string, origin: string): string {
  return (apiBase || origin).replace(/\/+$/, '')
}

export function buildSnippets(input: SnippetInput): Snippet[] {
  const { baseUrl, name, domain, service } = input
  const token = input.token ?? TOKEN_PLACEHOLDER
  return [
    {
      id: 'curl',
      title: 'Test it with curl',
      hint: `Send one failed login for ${domain}. An alert needs several failures, so repeat it to see one.`,
      code: `curl -X POST ${baseUrl}/api/v1/events/ \\
  -H "Authorization: Bearer ${token}" \\
  -H "Content-Type: application/json" \\
  -d '{"timestamp":"'"$(date -u +%FT%TZ)"'","source":"${name}","source_ip":"203.0.113.50","username":"alice","result":"failure","service":"${service}"}'`,
    },
    {
      id: 'python',
      title: 'Your app (Python)',
      hint: 'Copy collectors/agent/bfg_client.py into your project. It never raises, so a monitoring outage cannot block logins.',
      code: `export BFG_URL=${baseUrl}
export BFG_TOKEN=${token}
export BFG_SOURCE=${name}

from bfg_client import BFGClient, client_ip
bfg = BFGClient()
ip = client_ip(request.remote_addr, request.headers, trusted_proxies={"<your proxy IP>"})
bfg.report(source_ip=ip, username=username, success=login_ok)`,
    },
    {
      id: 'ssh',
      title: 'SSH server or website log (agent)',
      hint: 'Follows a log file and reports each login attempt. It remembers its position and retries during outages.',
      code: `# /etc/bfg-agent.env (chmod 600)
BFG_URL=${baseUrl}
BFG_TOKEN=${token}
BFG_SOURCE=${name}

python3 bfg_agent.py ssh /var/log/auth.log
python3 bfg_agent.py web /var/log/nginx/access.log --login-path /login`,
    },
    {
      id: 'firewall',
      title: 'Enforce blocks on this system',
      hint: `Pull the blocklist for ${domain} into nginx on a schedule, then reload. Or ask per request with auth_request.`,
      code: `# cron: refresh the list every minute
curl -fsS -H "Authorization: Bearer ${token}" \\
  "${baseUrl}/api/v1/feed/blocklist?format=nginx" > /etc/nginx/bfg-deny.conf \\
  && nginx -s reload

# nginx: include /etc/nginx/bfg-deny.conf;   (inside server { })`,
    },
  ]
}
