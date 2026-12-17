// My Keys page. Owner: Jana.
// Shows the logged-in user's active public key and fingerprint, and rotates the key pair.
// Backend: GET /api/keys/{username} and POST /api/keys/rotate (interface contract, section 9).
import { useEffect, useState } from 'react'
import { Alert, Badge, Button, Card, Fingerprint, Input, KeyIcon, ShieldIcon, Spinner } from '../components'
import { useAuth } from '../context/AuthContext'
import useLockoutCountdown from '../hooks/useLockoutCountdown'
import { api } from '../services/api'

export default function KeysPage() {
  const { user } = useAuth()
  const [key, setKey] = useState(null)              // { public_key_pem, fingerprint }
  const [loadError, setLoadError] = useState('')
  const [password, setPassword] = useState('')
  const [rotating, setRotating] = useState(false)
  const [rotateError, setRotateError] = useState('')
  const [rotated, setRotated] = useState('')
  const lockout = useLockoutCountdown() // live "Try again in N seconds" after too many failures

  // Load the user's active public key when the page opens.
  useEffect(() => {
    let cancelled = false
    api.getPublicKey(user.username)
      .then((data) => { if (!cancelled) setKey(data) })
      .catch((e) => { if (!cancelled) setLoadError(e.message) })
    return () => { cancelled = true }
  }, [user.username])

  const onRotate = async (event) => {
    event.preventDefault()
    setRotateError('')
    setRotated('')
    lockout.clear()
    setRotating(true)
    try {
      const data = await api.rotateKeys(password)
      setKey(data)
      setRotated('New key pair created. Share your new fingerprint with your contacts.')
    } catch (e) {
      if (!lockout.start(e)) setRotateError(e.message)
    } finally {
      setPassword('')
      setRotating(false)
    }
  }

  return (
    <div className="page">
      <h1 className="page-title">My keys</h1>

      <Card
        title="Your public key"
        icon={<KeyIcon />}
        actions={key && <Badge status="ok">Active</Badge>}
      >
        {!key && !loadError && <Spinner />}
        <Alert type="error">{loadError}</Alert>
        {key && (
          <>
            <p className="muted small">
              Fingerprint (SHA-256). Compare it with your contacts in person or by phone to make
              sure nobody has replaced your key.
            </p>
            <Fingerprint value={key.fingerprint} />
            <details className="keys-pem">
              <summary>Show public key (PEM)</summary>
              <pre>{key.public_key_pem}</pre>
            </details>
          </>
        )}
      </Card>

      <Card title="Rotate keys" icon={<ShieldIcon />}>
        <p className="muted small">
          Creates a new RSA-2048 key pair and makes it your active key. Your old key is kept, so
          messages you received before the rotation can still be opened. Your password encrypts
          the new private key on the server.
        </p>
        <Alert type="success">{rotated}</Alert>
        <Alert type="error">{lockout.message || rotateError}</Alert>
        <Alert type="info">{lockout.ended && 'You can try again now.'}</Alert>
        <form onSubmit={onRotate} className="form keys-rotate-form" noValidate>
          <Input
            label="Current password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
          <Button type="submit" variant="secondary" loading={rotating} disabled={!password || lockout.locked}>
            Rotate keys
          </Button>
        </form>
      </Card>
    </div>
  )
}
