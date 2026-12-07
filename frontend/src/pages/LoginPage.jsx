// Login page. Owner: Habiba.
// POST /api/auth/login -> token; the server also unlocks the user's private key for this session.
import { useState } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Alert, AuthLayout, Button, Input } from '../components'
import { useAuth } from '../context/AuthContext'

export default function LoginPage() {
  const { user, login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [username, setUsername] = useState(location.state?.username ?? '')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const goTo = location.state?.from && location.state.from !== '/login' ? location.state.from : '/chat'
  if (user) return <Navigate to={goTo} replace />

  const onSubmit = async (event) => {
    event.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username.trim(), password)
      navigate(goTo, { replace: true })
    } catch (e) {
      setError(e.message) // "Invalid credentials." or the lockout message
      setPassword('')
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthLayout
      title="Welcome back"
      subtitle="Log in to unlock your keys and read your messages."
      footer={<>No account yet? <Link to="/register">Create one</Link></>}
    >
      <Alert type="success">{location.state?.registered}</Alert>
      <Alert type="info">{!location.state?.registered && location.state?.notice}</Alert>
      <Alert type="error">{error}</Alert>
      <form onSubmit={onSubmit} className="form" noValidate>
        <Input
          label="Username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          autoFocus={!username}
          required
        />
        <Input
          label="Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          autoFocus={!!username}
          required
        />
        <Button type="submit" block loading={loading} disabled={!username.trim() || !password}>
          Log in
        </Button>
      </form>
    </AuthLayout>
  )
}
