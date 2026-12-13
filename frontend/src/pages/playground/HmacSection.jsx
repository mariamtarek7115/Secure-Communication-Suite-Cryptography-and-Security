// HMAC-SHA-256: message authentication with a shared key. Owner: Mariam Tarek.
// Endpoints: POST /api/playground/hmac, /hmac/verify (and /aes/keygen for a second random key).
import { useState } from 'react'
import { Alert, Button, Card, KeyIcon } from '../../components'
import { api } from '../../services/api'
import { Outcome, Proves, TextArea, Value, flipByte, useRunner } from './shared'

const CHECKS = [
  { id: 'genuine', label: 'Verify', title: 'Same key, same message', expected: true },
  { id: 'wrongKey', label: 'Verify with a wrong key', title: 'Different key', expected: false },
  { id: 'message', label: 'Verify a modified message', title: 'Message changed', expected: false },
  { id: 'tag', label: 'Verify a modified tag', title: 'Tag changed (1 byte)', expected: false },
]

export default function HmacSection() {
  const [message, setMessage] = useState('Pay Nada 50 EGP')
  const [made, setMade] = useState(null)       // /hmac response, for `madeFor`
  const [madeFor, setMadeFor] = useState('')   // the message the tag was computed for
  const [checks, setChecks] = useState({})     // id -> { valid, detail }
  const { busy, error, setError, run } = useRunner()

  const compute = () => run('compute', async () => {
    setMade(await api.playgroundHmac(message, made?.key))
    setMadeFor(message)
    setChecks({})
  })

  const newKey = () => run('newKey', async () => {
    setMade(await api.playgroundHmac(message))
    setMadeFor(message)
    setChecks({})
  })

  const check = (id) => run(id, async () => {
    let key = made.key
    let text = madeFor
    let tag = made.tag
    let detail = ''
    if (id === 'wrongKey') {
      key = (await api.playgroundAesKeygen()).key
      detail = 'A different random 256-bit key was used.'
    }
    if (id === 'message') {
      text = `${madeFor}0`
      detail = `Checked against "${text}".`
    }
    if (id === 'tag') tag = flipByte(made.tag)
    const { valid } = await api.playgroundHmacVerify(text, key, tag)
    setChecks((c) => ({ ...c, [id]: { valid, detail } }))
  })

  return (
    <Card title="HMAC-SHA-256" icon={<KeyIcon />}>
      <Proves>
        Only someone with the secret key can produce a valid tag: a wrong key, a changed message or
        a changed tag all fail verification.
      </Proves>

      <TextArea label="Message" value={message} maxLength={10000} onChange={(e) => setMessage(e.target.value)} />
      <div className="pg-actions">
        <Button onClick={compute} loading={busy === 'compute'} disabled={!!busy}>
          {made ? 'Compute tag (same key)' : 'Compute tag'}
        </Button>
        {made && (
          <Button variant="secondary" onClick={newKey} loading={busy === 'newKey'} disabled={!!busy}>
            New demo key
          </Button>
        )}
      </div>

      {made && (
        <>
          <div className="pg-grid">
            <Value label="Key (demo)" value={made.key} bytes={made.key_bytes} hint="Shared secret: sender and receiver both need it." />
            <Value label="Tag" value={made.tag} bytes={made.tag_bytes} hint={`HMAC-SHA-256 of "${madeFor}".`} />
          </div>
          <h3 className="pg-subheading">Verify</h3>
          <div className="pg-actions">
            {CHECKS.map((c) => (
              <Button key={c.id} variant={c.id === 'genuine' ? 'primary' : 'secondary'}
                onClick={() => check(c.id)} loading={busy === c.id} disabled={!!busy}>
                {c.label}
              </Button>
            ))}
          </div>
          {CHECKS.filter((c) => checks[c.id]).map((c) => (
            <Outcome key={c.id} title={c.title} accepted={checks[c.id].valid} expected={c.expected}>
              {checks[c.id].valid ? 'The recomputed tag matches.' : 'The recomputed tag does not match (compared in constant time).'}
              {checks[c.id].detail && ` ${checks[c.id].detail}`}
            </Outcome>
          ))}
          <p className="small muted">
            In this suite HMAC signs login tokens. Messages use RSA signatures instead: with HMAC,
            anyone who can verify a tag could also forge one.
          </p>
        </>
      )}

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
