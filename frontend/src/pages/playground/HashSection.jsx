// SHA-256 and the avalanche effect. Owner: Mariam Tarek.
// Endpoint: POST /api/playground/sha256.
import { useState } from 'react'
import { Alert, Badge, Button, Card, FileIcon } from '../../components'
import { api } from '../../services/api'
import { Proves, TextArea, differingBits, useRunner } from './shared'

/** Replace the last character with a different one ("transfer 100" -> "transfer 101"). */
function changeOneCharacter(text) {
  if (!text) return 'a'
  const last = text.at(-1)
  const replacement = last === 'a' ? 'b' : /\d/.test(last) ? String((Number(last) + 1) % 10) : 'a'
  return text.slice(0, -1) + replacement
}

/** The digest in 8 groups, with the hex digits that differ from `other` highlighted. */
function Digest({ hex, other }) {
  const groups = hex.match(/.{1,8}/g) ?? []
  return (
    <code className="pg-digest">
      {groups.map((group, g) => (
        <span key={g}>
          {[...group].map((ch, i) => {
            const index = g * 8 + i
            const diff = other && other[index] !== ch
            return <span key={i} className={diff ? 'pg-diff' : undefined}>{ch}</span>
          })}
        </span>
      ))}
    </code>
  )
}

export default function HashSection() {
  const [original, setOriginal] = useState('transfer 100 EGP to Lujy')
  const [modified, setModified] = useState(changeOneCharacter('transfer 100 EGP to Lujy'))
  const [hashes, setHashes] = useState(null)   // { a, b } responses
  const { busy, error, setError, run } = useRunner()

  const hashBoth = () => run('hash', async () => {
    const [a, b] = await Promise.all([api.playgroundSha256(original), api.playgroundSha256(modified)])
    setHashes({ a, b })
  })

  const bits = hashes ? differingBits(hashes.a.digest_hex, hashes.b.digest_hex) : 0
  const same = hashes && hashes.a.digest_hex === hashes.b.digest_hex

  return (
    <Card title="SHA-256" icon={<FileIcon />}>
      <Proves>
        A hash is a fixed-size fingerprint of data: changing even one character changes about
        half of the 256 output bits, so any change to a message is visible.
      </Proves>

      <div className="pg-grid">
        <TextArea label="Original text" value={original} maxLength={10000}
          onChange={(e) => { setOriginal(e.target.value); setHashes(null) }} />
        <TextArea label="Modified text" value={modified} maxLength={10000}
          hint="Starts as the original with one character changed. Edit it freely."
          onChange={(e) => { setModified(e.target.value); setHashes(null) }} />
      </div>
      <div className="pg-actions">
        <Button onClick={hashBoth} loading={busy === 'hash'} disabled={!!busy}>Hash both</Button>
        <Button variant="ghost" className="btn-small" disabled={!!busy}
          onClick={() => { setModified(changeOneCharacter(original)); setHashes(null) }}>
          Reset to a one-character change
        </Button>
      </div>

      {hashes && (
        <div className="pg-hashes">
          <div className="pg-value">
            <div className="pg-value-head">
              <span className="pg-value-label">SHA-256(original)</span>
              <span className="small muted">{hashes.a.digest_bytes} bytes · input {hashes.a.input_bytes} bytes</span>
            </div>
            <div className="pg-value-box"><Digest hex={hashes.a.digest_hex} /></div>
          </div>
          <div className="pg-value">
            <div className="pg-value-head">
              <span className="pg-value-label">SHA-256(modified)</span>
              <span className="small muted">{hashes.b.digest_bytes} bytes · input {hashes.b.input_bytes} bytes</span>
            </div>
            <div className="pg-value-box"><Digest hex={hashes.b.digest_hex} other={hashes.a.digest_hex} /></div>
          </div>
          <p className="pg-summary">
            {same ? (
              <><Badge status="info">Identical</Badge> The two texts are the same, so the hashes are too.</>
            ) : (
              <>
                <Badge status="ok">{bits} of 256 bits differ</Badge>{' '}
                ({Math.round((bits / 256) * 100)}%). Highlighted hex digits changed. Nothing in the
                new hash hints at how small the change was.
              </>
            )}
          </p>
        </div>
      )}

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
