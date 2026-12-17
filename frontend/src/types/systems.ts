/** One registered system, from `GET /api/v1/systems/`. The token is never included. */
export interface ProtectedSystem {
  id: number
  name: string
  domain: string
  service: string
  token_prefix: string
  created_by: string
  created_at: string
  revoked_at: string | null
  last_event_at: string | null
  event_count: number
  is_active: boolean
}

/** Returned once, when a system is created or its token is rotated. */
export interface ProtectedSystemWithToken extends ProtectedSystem {
  token: string
}

export interface ProtectedSystemCreate {
  name: string
  domain: string
  service: string
}
