// AES-256-GCM: authenticated encryption. Owner: Mariam Tarek.
// Endpoints: POST /api/playground/aes/keygen, /aes/encrypt, /aes/decrypt (Mariam Ibrahim).
import { useState } from 'react'
import { Alert, Button, Card, LockIcon } from '../../components'
import { api } from '../../services/api'
import { Outcome, Proves, TextArea, Value, b64ByteLength, flipByte, useRunner } from './shared'

const ATTACKS = [
  {
    id: 'wrongKey',
    label: 'Decrypt with a wrong key',
    title: 'Wrong key',
    why: 'The tag is computed with the key, so a different key cannot reproduce it.',
  },
  {
    id: 'ciphertext',
    label: 'Tamper with one ciphertext byte',
    title: 'Ciphertext changed (1 byte)',
    why: 'The tag covers every byte of the ciphertext, so any change is detected.',
  },
  {
    id: 'tag',
    label: 'Tamper with one tag byte',
    title: 'Tag changed (1 byte)',
    why: 'The modified tag no longer matches the ciphertext and key.',
  },
]

export default function AesSection() {
  const [plaintext, setPlaintext] = useState('Meet me at 10:00 by the library.')
  const [key, setKey] = useState('')
  const [encrypted, setEncrypted] = useState(null)   // last /aes/encrypt response
  const [previous, setPrevious] = useState(null)     // the one before, for "encrypt again"
  const [decrypted, setDecrypted] = useState(null)
  const [attacks, setAttacks] = useState({})         // id -> { accepted, detail }
  const { busy, error, setError, run } = useRunner()

  const generateKey = () => run('keygen', async () => {
    const data = await api.playgroundAesKeygen()
    setKey(data.key)
    setEncrypted(null)
    setPrevious(null)
    setDecrypted(null)
    setAttacks({})
  })

  const encrypt = (again = false) => run(again ? 'again' : 'encrypt', async () => {
    const data = await api.playgroundAesEncrypt(plaintext, key || undefined)
    setKey(data.key)
    setPrevious(again ? encrypted : null)
    setEncrypted(data)
    setDecrypted(null)
    setAttacks({})
  })

  const fields = (overrides = {}) => ({
    key: encrypted.key, nonce: encrypted.nonce, ciphertext: encrypted.ciphertext, tag: encrypted.tag, ...overrides,
  })

  const decrypt = () => run('decrypt', async () => {
    setDecrypted(await api.playgroundAesDecrypt(fields()))
  })

  const attack = (id) => run(id, async () => {
    let tampered
    if (id === 'wrongKey') tampered = fields({ key: (await api.playgroundAesKeygen()).key })
    if (id === 'ciphertext') tampered = fields({ ciphertext: flipByte(encrypted.ciphertext) })
    if (id === 'tag') tampered = fields({ tag: flipByte(encrypted.tag) })
    try {
      const data = await api.playgroundAesDecrypt(tampered)
      setAttacks((a) => ({ ...a, [id]: { accepted: true, detail: `Decrypted to: ${data.plaintext}` } }))
    } catch (e) {
      if (e.status !== 400) throw e   // only a rejected decryption is an expected outcome
      setAttacks((a) => ({ ...a, [id]: { accepted: false, detail: `${e.error ?? 'Error'}: ${e.message}` } }))
    }
  })

  const emptyCiphertext = encrypted && b64ByteLength(encrypted.ciphertext) === 0

  return (
    <Card title="AES-256-GCM" icon={<LockIcon />}>
      <Proves>
        AES-GCM keeps a message secret <em>and</em> detects any change to it: a wrong key or one
        altered byte is rejected before anything is decrypted.
      </Proves>

      <div className="pg-grid">
        <div className="pg-column">
          <TextArea
            label="Plaintext"
            value={plaintext}
            maxLength={10000}
            onChange={(e) => { setPlaintext(e.target.value); setEncrypted(null); setPrevious(null); setDecrypted(null); setAttacks({}) }}
          />
          <div className="pg-actions">
            <Button variant="secondary" onClick={generateKey} loading={busy === 'keygen'} disabled={!!busy}>
              Generate demo key
            </Button>
            <Button onClick={() => encrypt(false)} loading={busy === 'encrypt'} disabled={!!busy}>
              Encrypt
            </Button>
          </div>
          {key ? (
            <Value label="Key (demo)" value={key} bytes={b64ByteLength(key)} hint="256-bit random key, generated for this demo only." />
          ) : (
            <p className="small muted">No key yet: Encrypt generates one, or click Generate demo key.</p>
          )}
        </div>

        <div className="pg-column">
          {!encrypted ? (
            <p className="pg-empty muted small">Encrypt the text to see the nonce, ciphertext and tag.</p>
          ) : (
            <>
              <Value label="Nonce" value={encrypted.nonce} bytes={b64ByteLength(encrypted.nonce)}
                hint="96 bits, random for every encryption. Never reused with the same key."
                changed={!!previous && previous.nonce !== encrypted.nonce} />
              <Value label="Ciphertext" value={encrypted.ciphertext} bytes={encrypted.ciphertext_bytes}
                hint={`Same length as the plaintext (${encrypted.plaintext_bytes} bytes): GCM is a stream mode.`}
                changed={!!previous && previous.ciphertext !== encrypted.ciphertext} />
              <Value label="Authentication tag" value={encrypted.tag} bytes={b64ByteLength(encrypted.tag)}
                hint="128-bit tag over the ciphertext, checked before decrypting."
                changed={!!previous && previous.tag !== encrypted.tag} />
            </>
          )}
        </div>
      </div>

      {encrypted && (
        <>
          <h3 className="pg-subheading">Decrypt</h3>
          <div className="pg-actions">
            <Button onClick={decrypt} loading={busy === 'decrypt'} disabled={!!busy}>Decrypt</Button>
            <Button variant="secondary" onClick={() => encrypt(true)} loading={busy === 'again'} disabled={!!busy}>
              Encrypt the same text again
            </Button>
          </div>
          {decrypted && (
            <Outcome title="Correct key, untouched data" accepted expected>
              Tag verified, then decrypted to: <strong>{decrypted.plaintext ?? '(not UTF-8 text)'}</strong>
            </Outcome>
          )}
          {previous && (
            <Outcome title="Same text, same key, encrypted twice" accepted expected>
              {previous.ciphertext !== encrypted.ciphertext || previous.nonce !== encrypted.nonce
                ? 'A new random nonce was used, so the nonce, ciphertext and tag all changed (marked above). An eavesdropper cannot tell that the same message was sent twice.'
                : 'Unexpected: the ciphertext did not change.'}
            </Outcome>
          )}

          <h3 className="pg-subheading">Attack it</h3>
          <div className="pg-actions">
            {ATTACKS.map((a) => (
              <Button
                key={a.id}
                variant="secondary"
                onClick={() => attack(a.id)}
                loading={busy === a.id}
                disabled={!!busy || (a.id === 'ciphertext' && emptyCiphertext)}
              >
                {a.label}
              </Button>
            ))}
          </div>
          {emptyCiphertext && <p className="small muted">Type some text to tamper with the ciphertext.</p>}
          {ATTACKS.filter((a) => attacks[a.id]).map((a) => (
            <Outcome key={a.id} title={a.title} accepted={attacks[a.id].accepted} expected={false}>
              {attacks[a.id].accepted ? attacks[a.id].detail : <>{a.why} {attacks[a.id].detail}. Nothing was decrypted.</>}
            </Outcome>
          ))}
        </>
      )}

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
