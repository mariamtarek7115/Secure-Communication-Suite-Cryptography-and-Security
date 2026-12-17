// Registration page. Owner: Habiba.
// POST /api/auth/register -> the server stores an Argon2id hash of the password and creates the
// user's RSA-2048 key pair (private key encrypted with the password). We show the fingerprint
// of the new public key so the user can compare it with contacts out of band.
import { useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { Alert, AuthLayout, Button, Fingerprint, Input, PasswordRules, passwordIsValid } from '../components'
import { useAuth } from '../context/AuthContext'

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/

export default function RegisterPage() {
  const { user, register } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [created, setCreated] = useState(null) // { username, fingerprint }

  if (user) return <Navigate to="/chat" replace />

  const usernameError = username && !USERNAME_RE.test(username)
    ? '3-32 characters: letters, digits, "_", "." or "-".'
    : ''
  const confirmError = confirm && confirm !== password ? 'Passwords do not match.' : ''
  const canSubmit = USERNAME_RE.test(username) && passwordIsValid(password) && confirm === password

  const onSubmit = async (event) => {
    event.preventDefault()
    if (!canSubmit) return
    setError('')
    setLoading(true)
    try {
      setCreated(await register(username, password))
      setPassword('')
      setConfirm('')
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  if (created) {
    return (
      <AuthLayout title="Account created" subtitle={`Your RSA-2048 key pair is ready, ${created.username}.`}>
        <p>Your public key fingerprint:</p>
        <Fingerprint value={created.fingerprint} />
        <p className="muted small">
          Contacts can compare this fingerprint with what they see for you, to be sure nobody
          swapped your public key. Your private key is stored encrypted with your password; if you
          forget the password, the key cannot be recovered.
        </p>
        <Button
          block
          onClick={() => navigate('/login', {
            state: { username: created.username, registered: 'Account created. Please log in.' },
          })}
        >
          Continue to log in
        </Button>
      </AuthLayout>
    )
  }

  return (
    <AuthLayout
      title="Create your account"
      subtitle="A key pair is generated for you when you register."
      footer={<>Already registered? <Link to="/login">Log in</Link></>}
    >
      <Alert type="error">{error}</Alert>
      <form onSubmit={onSubmit} className="form" noValidate>
        <Input
          label="Username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          error={usernameError}
          autoFocus
          required
        />
        <Input
          label="Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          required
        />
        <PasswordRules password={password} />
        <Input
          label="Confirm password"
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
          error={confirmError}
          required
        />
        <Button type="submit" block loading={loading} disabled={!canSubmit}>
          {loading ? 'Generating keys…' : 'Create account'}
        </Button>
      </form>
    </AuthLayout>
  )
}
