// Shared API client for the backend. Every page uses this file: do not call fetch() directly.
// Owner: Habiba (frontend lead). Endpoints: docs/interface_contract.md, section 9.
//
// - Adds `Authorization: Bearer <token>` to every request when logged in.
// - Turns error responses ({detail, error}) into an ApiError you can show to the user.
// - On 401 (expired / logged-out token) it clears the session and AuthContext
//   sends the user back to the login page.
//
// Usage in a page:
//   import { api, ApiError } from '../services/api'
//   try { const inbox = await api.getInbox() } catch (e) { setError(e.message) }

const API_BASE = '/api' // forwarded to FastAPI by the Vite proxy (vite.config.js)
const TOKEN_KEY = 'scs.session'

// ---------------------------------------------------------------------------
// Session storage
// ---------------------------------------------------------------------------
// sessionStorage (not localStorage): the session ends when the tab is closed.

export function loadSession() {
  try {
    const session = JSON.parse(sessionStorage.getItem(TOKEN_KEY))
    if (session && session.token && session.expiresAt > Date.now()) return session
  } catch {
    /* ignore corrupted value */
  }
  sessionStorage.removeItem(TOKEN_KEY)
  return null
}

export function saveSession(session) {
  sessionStorage.setItem(TOKEN_KEY, JSON.stringify(session))
}

export function clearSession() {
  sessionStorage.removeItem(TOKEN_KEY)
}

function currentToken() {
  return loadSession()?.token ?? null
}

let unauthorizedHandler = null

/** AuthContext registers a callback here to react to 401 responses. */
export function onUnauthorized(handler) {
  unauthorizedHandler = handler
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class ApiError extends Error {
  /**
   * @param {number} status  HTTP status (0 = network error)
   * @param {string} message text from the backend's "detail", safe to show
   * @param {string|null} error  exception name, e.g. "InvalidSignatureError"
   * @param {number} retryAfter  seconds from the Retry-After header (login lockout), else 0
   */
  constructor(status, message, error = null, retryAfter = 0) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.error = error
    this.retryAfter = retryAfter
  }
}

function describe(detail) {
  // FastAPI validation errors (422) send a list of problems instead of a string.
  if (Array.isArray(detail)) {
    return detail
      .map((d) => `${(d.loc || []).filter((p) => p !== 'body').join('.')}: ${d.msg}`)
      .join('; ')
  }
  return typeof detail === 'string' ? detail : 'Request failed.'
}

// ---------------------------------------------------------------------------
// Core request function
// ---------------------------------------------------------------------------

/**
 * Send a request to the backend and return the parsed JSON.
 * @param {string} path  e.g. '/messages/inbox'
 * @param {{method?: string, body?: any, auth?: boolean}} options
 */
export async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const token = auth ? currentToken() : null
  if (token) headers.Authorization = `Bearer ${token}`

  let response
  try {
    response = await fetch(API_BASE + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new ApiError(0, 'Cannot reach the server. Is the backend running?')
  }

  const data = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && token) {
      clearSession()
      unauthorizedHandler?.()
    }
    const retryAfter = Number.parseInt(response.headers.get('Retry-After'), 10) || 0
    throw new ApiError(response.status, describe(data?.detail), data?.error ?? null, retryAfter)
  }
  return data
}

// ---------------------------------------------------------------------------
// Endpoints (one helper per route in the contract)
// ---------------------------------------------------------------------------

export const api = {
  // --- Authentication (Habiba) ---
  register: (username, password) =>
    request('/auth/register', { method: 'POST', body: { username, password }, auth: false }),
  login: (username, password) =>
    request('/auth/login', { method: 'POST', body: { username, password }, auth: false }),
  logout: () => request('/auth/logout', { method: 'POST' }),
  me: () => request('/auth/me'),

  // --- Key management (Jana) ---
  getPublicKey: (username) => request(`/keys/${encodeURIComponent(username)}`),
  rotateKeys: (password) => request('/keys/rotate', { method: 'POST', body: { password } }),

  // --- Messaging (Nada) ---
  sendMessage: (recipient, plaintext) =>
    request('/messages/send', { method: 'POST', body: { recipient, plaintext } }),
  getInbox: () => request('/messages/inbox'),
  // { encrypted, decrypted | null, error | null } for the message details panel (Mariam Tarek)
  getMessage: (messageId) => request(`/messages/${encodeURIComponent(messageId)}`),
  // Envelope, fingerprints and the result of each receive step (Mariam Tarek's details panel)
  getMessageDetails: (messageId) => request(`/messages/${encodeURIComponent(messageId)}/details`),
  // [{ username, fingerprint, online, last_message_at }] for the chat's contact list
  getContacts: () => request('/messages/contacts'),
  // [{ encrypted, decrypted | null, error | null }] exchanged with one user, oldest first
  getConversation: (username) => request(`/messages/conversation/${encodeURIComponent(username)}`),

  // --- Security dashboard (Lujy) ---
  getStats: () => request('/dashboard/stats'),
  getAttacks: () => request('/dashboard/attacks'),
  // Runs one simulated attack on a demo message: { accepted, error, detected_by, ... }
  runTamperDemo: (attack) => request('/dashboard/tamper-demo', { method: 'POST', body: { attack } }),

  // --- Crypto playground (throwaway DEMO keys only, never a user's real keys) ---
  playgroundAesKeygen: () => request('/playground/aes/keygen', { method: 'POST' }),
  playgroundAesEncrypt: (plaintext, key) =>
    request('/playground/aes/encrypt', { method: 'POST', body: key ? { plaintext, key } : { plaintext } }),
  // { key, nonce, ciphertext, tag } -> { plaintext, ... }; 400 DecryptionError if the tag fails
  playgroundAesDecrypt: (fields) => request('/playground/aes/decrypt', { method: 'POST', body: fields }),
  playgroundHkdf: ({ secret, salt, labels, length }) =>
    request('/playground/hkdf', { method: 'POST', body: { secret, salt, labels, length } }),
  playgroundSha256: (text) => request('/playground/sha256', { method: 'POST', body: { text } }),
  playgroundHmac: (message, key) =>
    request('/playground/hmac', { method: 'POST', body: key ? { message, key } : { message } }),
  playgroundHmacVerify: (message, key, tag) =>
    request('/playground/hmac/verify', { method: 'POST', body: { message, key, tag } }),
  playgroundRsaPublicKey: () => request('/playground/rsa/public-key'),
  playgroundRsaEncrypt: (plaintext) => request('/playground/rsa/encrypt', { method: 'POST', body: { plaintext } }),
  playgroundRsaDecrypt: (ciphertext) => request('/playground/rsa/decrypt', { method: 'POST', body: { ciphertext } }),
  playgroundRsaSign: (message) => request('/playground/rsa/sign', { method: 'POST', body: { message } }),
  playgroundRsaVerify: (message, signature) =>
    request('/playground/rsa/verify', { method: 'POST', body: { message, signature } }),
  playgroundBenchmark: () => request('/playground/benchmark', { method: 'POST' }),

  health: () => request('/health', { auth: false }),
}

// ---------------------------------------------------------------------------
// WebSocket (Nada): real-time message delivery
// ---------------------------------------------------------------------------

/**
 * Open the live connection. New EncryptedMessage objects arrive in onMessage.
 * Returns the WebSocket; call .close() when the page unmounts.
 *
 *   useEffect(() => {
 *     const ws = openSocket((msg) => setMessages((m) => [...m, msg]))
 *     return () => ws.close()
 *   }, [])
 */
export function openSocket(onMessage, { onOpen, onClose } = {}) {
  const token = currentToken()
  if (!token) throw new ApiError(401, 'Not logged in.')
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
  const ws = new WebSocket(`${scheme}://${window.location.host}/ws?token=${encodeURIComponent(token)}`)
  ws.onmessage = (event) => {
    try {
      onMessage(JSON.parse(event.data))
    } catch {
      /* ignore non-JSON frames */
    }
  }
  if (onOpen) ws.onopen = onOpen
  ws.onclose = (event) => {
    if (event.code === 1008 || event.code === 4401) unauthorizedHandler?.() // policy violation = bad token
    onClose?.(event)
  }
  return ws
}
