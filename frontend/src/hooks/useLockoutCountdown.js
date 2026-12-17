// Live countdown for the login lockout ("Too many failed login attempts. Try again in N seconds.").
// Owner: Habiba.
//
// The backend sends the seconds left in the standard Retry-After header (ApiError.retryAfter),
// so the countdown never depends on the wording of the message. Every second the number in the
// message is replaced by the seconds still left; at 0 the lock is over.
//
// Usage:
//   const lockout = useLockoutCountdown()
//   catch (e) { if (!lockout.start(e)) setError(e.message) }
//   <Alert type="error">{lockout.message || error}</Alert>
//   <Button disabled={lockout.locked}>...</Button>
import { useEffect, useState } from 'react'

export default function useLockoutCountdown() {
  const [lock, setLock] = useState(null) // { message, seconds, until } or null
  const [now, setNow] = useState(() => Date.now())

  const secondsLeft = lock ? Math.max(0, Math.ceil((lock.until - now) / 1000)) : 0
  const ended = lock !== null && secondsLeft === 0

  useEffect(() => {
    if (!lock || ended) return undefined
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [lock, ended])

  /** Start counting if the error is a lockout. Returns true if it was one. */
  const start = (error) => {
    const seconds = error?.retryAfter
    if (!seconds) return false
    const t = Date.now()
    setNow(t)
    setLock({ message: error.message, seconds, until: t + seconds * 1000 })
    return true
  }

  const clear = () => setLock(null)

  // Replace the server's number (as a whole number only) with the live one.
  const message = secondsLeft > 0
    ? lock.message.replace(new RegExp(`\\b${lock.seconds}\\b`), String(secondsLeft))
    : ''

  return { locked: secondsLeft > 0, ended, secondsLeft, message, start, clear }
}
