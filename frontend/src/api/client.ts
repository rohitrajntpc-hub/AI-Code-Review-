import type { Session } from '../types/review'

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

let session: Session | null = null
let refreshing: Promise<Session | null> | null = null
const listeners = new Set<() => void>()

export const authStore = {
  get: () => session,
  subscribe: (listener: () => void) => {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  },
  set: (value: Session | null) => {
    session = value
    listeners.forEach(listener => listener())
  },
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('X-Review-Client', '1')
  if (session && !path.startsWith('/auth/')) headers.set('Authorization', 'Bearer ' + session.access_token)
  if (session && path === '/auth/me') headers.set('Authorization', 'Bearer ' + session.access_token)
  if (typeof init.body === 'string') headers.set('Content-Type', 'application/json')
  return fetch('/api' + path, { ...init, headers, credentials: 'include' })
}

export function refresh(): Promise<Session | null> {
  if (!refreshing) {
    refreshing = send('/auth/refresh', { method: 'POST' }).then(async response => {
      if (response.ok) {
        const value = await response.json() as Session
        authStore.set(value)
        return value
      }
      if (response.status === 401) {
        authStore.set(null)
        return null
      }
      throw new ApiError(response.status, 'Session could not be restored. Try again.')
    }).finally(() => { refreshing = null })
  }
  return refreshing
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const token = session?.access_token
  let response = await send(path, init)
  if (response.status === 401 && (!path.startsWith('/auth/') || path === '/auth/me')) {
    if ((session && session.access_token !== token) || await refresh()) response = await send(path, init)
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    const detail = typeof body?.detail === 'string' ? body.detail : 'The request could not be completed.'
    throw new ApiError(response.status, detail)
  }
  return response
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init)
  return response.status === 204 ? undefined as T : response.json()
}

export async function signOut() {
  if (refreshing) await refreshing.catch(() => null)
  await api('/auth/logout', { method: 'POST' })
  authStore.set(null)
}

export function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function downloadReport(id: string, format: string) {
  const response = await request('/reviews/' + encodeURIComponent(id) + '/reports/' + format)
  download(await response.blob(), 'review-' + id + '.' + format)
}
