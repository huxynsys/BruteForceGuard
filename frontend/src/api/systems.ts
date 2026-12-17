import { api } from './client'
import type {
  ProtectedSystem,
  ProtectedSystemCreate,
  ProtectedSystemWithToken,
} from '../types/systems'

/** Admin-only endpoints under `/api/v1/systems/`. */
export async function fetchSystems(): Promise<ProtectedSystem[]> {
  const response = await api.get<ProtectedSystem[]>('/api/v1/systems/')
  return response.data
}

export async function createSystem(
  payload: ProtectedSystemCreate,
): Promise<ProtectedSystemWithToken> {
  const response = await api.post<ProtectedSystemWithToken>('/api/v1/systems/', payload)
  return response.data
}

export async function rotateSystemToken(id: number): Promise<ProtectedSystemWithToken> {
  const response = await api.post<ProtectedSystemWithToken>(`/api/v1/systems/${id}/rotate`)
  return response.data
}

export async function revokeSystem(id: number): Promise<ProtectedSystem> {
  const response = await api.post<ProtectedSystem>(`/api/v1/systems/${id}/revoke`)
  return response.data
}
