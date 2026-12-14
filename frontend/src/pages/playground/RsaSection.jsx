// RSA-2048: OAEP encryption and PSS signatures with the playground's demo key pair.
// Owner: Mariam Tarek. Endpoints: /api/playground/rsa/{public-key, encrypt, decrypt, sign, verify}.
//
// The demo key pair lives only in server memory and is used only by the playground: it is not
// your key, not the dashboard's demo keys, and its private key is never sent to the browser.
import { useEffect, useState } from 'react'
import { Alert, Button, Card, Fingerprint, ShieldIcon, Spinner } from '../../components'
import { api } from '../../services/api'
import { Outcome, Proves, TextArea, Value, flipByte, useRunner, utf8Length } from './shared'

const SIGN_CHECKS = [
  { id: 'genuine', label: 'Verify', title: 'Untouched message and signature', expected: true },
  { id: 'signature', label: 'Verify a tampered signature', title: 'Signature changed (1 byte)', expected: false },
  { id: 'message', label: 'Verify a modified message', title: 'Message changed', expected: false },
]

export default function RsaSection() {
  const [publicKey, setPublicKey] = useState(null)
  const [showPem, setShowPem] = useState(false)

  const [plaintext, setPlaintext] = useState('A 256-bit AES session key fits here.')
  const [encrypted, setEncrypted] = useState(null)
  const [previousCiphertext, setPreviousCiphertext] = useState(null)
  const [decryptions, setDecryptions] = useState({})   // genuine | tampered -> { accepted, detail }

  const [message, setMessage] = useState('I, demo-alice, owe Bob 10 EGP.')
  const [signed, setSigned] = useState(null)            // { signature, signature_bytes, for }
  const [checks, setChecks] = useState({})

  const { busy, error, setError, run } = useRunner()

  useEffect(() => {
    run('load', async () => setPublicKey(await api.playgroundRsaPublicKey()))
  }, [run])

  const max = publicKey?.max_plaintext_bytes ?? 190
  const size = utf8Length(plaintext)

  const encrypt = () => run('encrypt', async () => {
    const data = await api.playgroundRsaEncrypt(plaintext)
    setPreviousCiphertext(encrypted && encrypted.for === plaintext ? encrypted.ciphertext : null)
    setEncrypted({ ...data, for: plaintext })
    setDecryptions({})
  })

  const decrypt = (tamper) => run(tamper ? 'tampered' : 'genuine', async () => {
    const id = tamper ? 'tampered' : 'genuine'
    const ciphertext = tamper ? flipByte(encrypted.ciphertext, 100) : encrypted.ciphertext
    try {
      const data = await api.playgroundRsaDecrypt(ciphertext)
      setDecryptions((d) => ({ ...d, [id]: { accepted: true, detail: `Decrypted to: ${data.plaintext ?? '(not UTF-8 text)'}` } }))
    } catch (e) {
      if (e.status !== 400) throw e
      setDecryptions((d) => ({
        ...d,
        [id]: { accepted: false, detail: `OAEP padding check failed (${e.error ?? 'Error'}). Nothing was returned.` },
      }))
    }
  })

  const sign = () => run('sign', async () => {
    const data = await api.playgroundRsaSign(message)
    setSigned({ ...data, for: message })
    setChecks({})
  })

  const verify = (id) => run(id, async () => {
    const text = id === 'message' ? `${signed.for} ` : signed.for
    const signature = id === 'signature' ? flipByte(signed.signature, 100) : signed.signature
    const { valid } = await api.playgroundRsaVerify(text, signature)
    setChecks((c) => ({ ...c, [id]: { valid, detail: id === 'message' ? 'One space was added to the message.' : '' } }))
  })

  return (
    <Card title="RSA-2048" icon={<ShieldIcon />}>
      <Proves>
        Public-key cryptography: anyone can encrypt to the public key or check a signature, but
        only the private key can decrypt or sign, and any tampering is detected.
      </Proves>

      <h3 className="pg-subheading">Demo key pair</h3>
      {!publicKey ? (
        busy === 'load' ? <Spinner /> : null
      ) : (
        <>
          <p className="small muted">
            A throwaway {publicKey.key_bits}-bit key pair, created in server memory for this playground
            only. It is not your key, and its private key never leaves the server.
          </p>
          <Fingerprint value={publicKey.fingerprint} />
          <Button variant="ghost" className="btn-small" onClick={() => setShowPem((s) => !s)} aria-expanded={showPem}>
            {showPem ? 'Hide public key' : 'Show public key (PEM)'}
          </Button>
          {showPem && <pre className="pg-pem"><code>{publicKey.public_key_pem}</code></pre>}
        </>
      )}

      <div className="pg-grid pg-rsa">
        <div className="pg-column">
          <h3 className="pg-subheading">Encrypt (RSA-OAEP-SHA256)</h3>
          <TextArea label="Plaintext" value={plaintext}
            hint={`${size} / ${max} bytes. OAEP padding limits a 2048-bit key to ${max} bytes, which is why messages use AES and RSA only wraps the AES key.`}
            onChange={(e) => { setPlaintext(e.target.value); setDecryptions({}) }} />
          <div className="pg-actions">
            <Button onClick={encrypt} loading={busy === 'encrypt'} disabled={!!busy || size > max || !publicKey}>
              Encrypt with the public key
            </Button>
          </div>
          {size > max && <p className="small field-error">Too long for RSA-OAEP: {size} bytes (max {max}).</p>}
          {encrypted && (
            <>
              <Value label="Ciphertext" value={encrypted.ciphertext} bytes={encrypted.ciphertext_bytes}
                hint="Always 256 bytes, whatever the input size."
                changed={previousCiphertext !== null && previousCiphertext !== encrypted.ciphertext} />
              {previousCiphertext !== null && (
                <p className="small muted">Encrypting the same text again gave a different ciphertext: OAEP adds random padding.</p>
              )}
              <div className="pg-actions">
                <Button onClick={() => decrypt(false)} loading={busy === 'genuine'} disabled={!!busy}>Decrypt</Button>
                <Button variant="secondary" onClick={() => decrypt(true)} loading={busy === 'tampered'} disabled={!!busy}>
                  Decrypt a tampered ciphertext
                </Button>
              </div>
              {decryptions.genuine && (
                <Outcome title="Untouched ciphertext" accepted={decryptions.genuine.accepted} expected>
                  {decryptions.genuine.detail}
                </Outcome>
              )}
              {decryptions.tampered && (
                <Outcome title="Ciphertext changed (1 byte)" accepted={decryptions.tampered.accepted} expected={false}>
                  {decryptions.tampered.detail}
                </Outcome>
              )}
            </>
          )}
        </div>

        <div className="pg-column">
          <h3 className="pg-subheading">Sign (RSA-PSS-SHA256)</h3>
          <TextArea label="Message" value={message} maxLength={10000} onChange={(e) => setMessage(e.target.value)} />
          <div className="pg-actions">
            <Button onClick={sign} loading={busy === 'sign'} disabled={!!busy || !publicKey}>Sign with the private key</Button>
          </div>
          {signed && (
            <>
              <Value label="Signature" value={signed.signature} bytes={signed.signature_bytes}
                hint={`Over SHA-256("${signed.for.length > 40 ? `${signed.for.slice(0, 40)}…` : signed.for}"), with a random salt.`} />
              <div className="pg-actions">
                {SIGN_CHECKS.map((c) => (
                  <Button key={c.id} variant={c.id === 'genuine' ? 'primary' : 'secondary'}
                    onClick={() => verify(c.id)} loading={busy === c.id} disabled={!!busy}>
                    {c.label}
                  </Button>
                ))}
              </div>
              {SIGN_CHECKS.filter((c) => checks[c.id]).map((c) => (
                <Outcome key={c.id} title={c.title} accepted={checks[c.id].valid} expected={c.expected}>
                  {checks[c.id].valid
                    ? 'The signature matches the message and the public key.'
                    : 'The signature does not match: the message or signature was changed, or another key signed it.'}
                  {checks[c.id].detail && ` ${checks[c.id].detail}`}
                </Outcome>
              ))}
            </>
          )}
        </div>
      </div>

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
