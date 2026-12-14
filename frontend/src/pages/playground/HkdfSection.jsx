// HKDF-SHA-256: several independent keys from one secret. Owner: Mariam Tarek.
// Endpoint: POST /api/playground/hkdf (Mariam Ibrahim).
import { useState } from 'react'
import { Alert, Badge, Button, Card, Input, KeyIcon } from '../../components'
import { api } from '../../services/api'
import { Outcome, Proves, Value, textToB64, useRunner } from './shared'

const DEFAULT_LABELS = ['securesuite/v1/aes', 'securesuite/v1/hmac', 'securesuite/v1/chat']

export default function HkdfSection() {
  const [labels, setLabels] = useState(DEFAULT_LABELS)
  const [salt, setSalt] = useState('playground-salt')
  const [length, setLength] = useState(32)
  const [secret, setSecret] = useState('')        // demo secret, reused by "derive again"
  const [result, setResult] = useState(null)      // last /hkdf response; cleared when an input changes
  const [repeated, setRepeated] = useState(null)  // true/false after "derive again" with unchanged inputs
  const { busy, error, setError, run } = useRunner()

  const request = (secret) => ({
    secret,
    salt: salt ? textToB64(salt) : undefined,
    labels: labels.map((l) => l.trim()).filter(Boolean),
    length: Number(length),
  })

  const derive = (newSecret) => run(newSecret ? 'derive' : 'again', async () => {
    const data = await api.playgroundHkdf(request(newSecret ? undefined : secret))
    // Compare only when nothing but the run changed: same secret, salt, labels and length.
    setRepeated(!newSecret && result ? data.keys.every((k, i) => k.key === result.keys[i]?.key) : null)
    setSecret(data.secret)
    setResult(data)
  })

  const inputChanged = () => { setResult(null); setRepeated(null) }

  const keys = result?.keys ?? []
  const allDifferent = new Set(keys.map((k) => k.key)).size === keys.length
  const setLabel = (i, value) => { setLabels((ls) => ls.map((l, j) => (j === i ? value : l))); inputChanged() }

  return (
    <Card title="HKDF-SHA-256" icon={<KeyIcon />}>
      <Proves>
        One secret can safely produce many keys: each &quot;info&quot; label gives an independent key,
        and the same inputs always give the same keys.
      </Proves>

      <div className="pg-grid">
        <div className="pg-column">
          {labels.map((label, i) => (
            <Input key={i} label={`Info label ${i + 1}`} value={label} maxLength={64}
              onChange={(e) => setLabel(i, e.target.value)} />
          ))}
        </div>
        <div className="pg-column">
          <Input label="Salt (text)" value={salt} maxLength={256} hint="Optional. Sent as UTF-8 bytes."
            onChange={(e) => { setSalt(e.target.value); inputChanged() }} />
          <Input label="Key length (bytes)" type="number" min={1} max={64} value={length}
            onChange={(e) => { setLength(e.target.value); inputChanged() }} />
        </div>
      </div>
      <div className="pg-actions">
        <Button onClick={() => derive(true)} loading={busy === 'derive'} disabled={!!busy}>
          {secret ? 'Derive with a new secret' : 'Derive keys'}
        </Button>
        {secret && (
          <Button variant="secondary" onClick={() => derive(false)} loading={busy === 'again'} disabled={!!busy}>
            Derive again with the same secret
          </Button>
        )}
      </div>

      {result && (
        <>
          <Value label="Secret (demo input key material)" value={result.secret}
            bytes={result.secret ? atob(result.secret).length : 0}
            hint={result.secret_was_generated ? 'Random, generated for this demo.' : 'Reused from the previous run.'} />
          <div className="dash-table-wrap">
            <table className="dash-table pg-table">
              <thead><tr><th>Info label</th><th>Derived key ({result.key_bytes} bytes, base64)</th></tr></thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.label}><td><code>{k.label}</code></td><td><code className="pg-break">{k.key}</code></td></tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="pg-summary">
            {allDifferent
              ? <><Badge status="ok">All {keys.length} keys differ</Badge> Knowing one key reveals nothing about the others.</>
              : <><Badge status="fail">Some keys are equal</Badge> Unexpected.</>}
          </p>
          {repeated !== null && (
            <Outcome title="Same secret, salt and labels" accepted={repeated} expected>
              {repeated
                ? 'Deterministic: exactly the same keys again, so both sides of a connection can derive them independently.'
                : 'Unexpected: the keys changed.'}
            </Outcome>
          )}
        </>
      )}

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
