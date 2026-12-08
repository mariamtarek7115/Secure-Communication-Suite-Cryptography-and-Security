// Who is logged in, shared by every page.
// Owner: Habiba (frontend lead).
//
//   const { user, login, logout } = useAuth()
//   user -> { username } or null

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, clearSession, loadSession, onUnauthorized, saveSession } from '../services/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const navigate = useNavigate()
  const [session, setSession] = useState(() => loadSession())

  const endSession = useCallback(
    (reason) => {
      clearSession()
      setSession(null)
      navigate('/login', { replace: true, state: reason ? { notice: reason } : undefined })
    },
    [navigate],
  )

  // Any 401 from the API (expired or revoked token) ends the session.
  useEffect(() => {
    onUnauthorized(() => endSession('Your session has expired. Please log in again.'))
    return () => onUnauthorized(null)
  }, [endSession])

  // Log out automatically when the token expires, even if the user is idle.
  useEffect(() => {
    if (!session) return undefined
    const timer = setTimeout(
      () => endSession('Your session has expired. Please log in again.'),
      Math.max(0, session.expiresAt - Date.now()),
    )
    return () => clearTimeout(timer)
  }, [session, endSession])

  // On page reload: check the stored token is still accepted by the server.
  useEffect(() => {
    if (session) api.me().catch(() => {}) // a 401 triggers endSession via onUnauthorized
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const login = useCallback(async (username, password) => {
    const data = await api.login(username, password)
    const next = {
      token: data.access_token,
      username: data.username,
      expiresAt: Date.now() + data.expires_in * 1000,
    }
    saveSession(next)
    setSession(next)
    return next
  }, [])

  const register = useCallback((username, password) => api.register(username, password), [])

  const logout = useCallback(async () => {
    try {
      await api.logout() // revokes the token and wipes the private key on the server
    } catch {
      /* already logged out on the server: still clear locally */
    }
    endSession('You have been logged out.')
  }, [endSession])

  const value = useMemo(
    () => ({ user: session ? { username: session.username } : null, login, register, logout }),
    [session, login, register, logout],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used inside <AuthProvider>')
  return context
}
