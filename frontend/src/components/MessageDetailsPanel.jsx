// Message details panel. Owner: Mariam Tarek.
//
// Shows how one message is protected: the algorithms it declares, the result of each
// receive-pipeline step (in the order the server runs them), who sent it to whom, the
// sender's key fingerprint, the envelope fields and the raw stored JSON.
// Data: api.getMessageDetails(id) -> GET /api/messages/{id}/details. The response holds
// only public and encrypted data: never the plaintext, private keys or session keys.
//
// Encrypt to self (protocol v2): the session key is wrapped twice, for the recipient
// (encrypted_key) and for the sender (encrypted_key_sender). `key_copy` says which copy the
// viewer opened. A v1 message has no sender copy: its sender sees steps 4-5 as recipient-only.
//
// Used in two places:
//   <MessageDetailsPanel messageId={id} variant="drawer" onClose={...} />  chat page, right side
//   <MessageDetailsPanel messageId={id} />                                /messages/:messageId
import { useEffect, useState } from 'react'
import { api } from '../services/api'
import Alert from './Alert'
import Badge from './Badge'
import Button from './Button'
import Fingerprint from './Fingerprint'
import Spinner from './Spinner'
import { CheckIcon, LockIcon, ShieldIcon, XIcon } from './Icons'
import './MessageDetailsPanel.css'

// Which envelope field holds each key copy.
const KEY_COPY_FIELD = { recipient: 'encrypted_key', sender: 'encrypted_key_sender' }

// Plain-language names for the checks, keyed by exception name.
const ERROR_LABELS = {
  CryptoError: 'unsupported protocol or algorithms',
  IntegrityError: 'content hash mismatch',
  InvalidSignatureError: 'invalid signature',
  ReplayError: 'replayed message',
  ExpiredMessageError: 'timestamp outside the allowed window',
  DecryptionError: 'decryption failed',
}

const STEP_STATUS = {
  passed: { icon: CheckIcon, text: 'Passed' },
  failed: { icon: XIcon, text: 'Failed' },
  not_run: { icon: null, text: 'Not run' },
  recipient_only: { icon: LockIcon, text: 'Recipient only' },
}

const ALGORITHM_ROWS = [
  ['symmetric', 'Message encryption'],
  ['key_transport', 'Session key exchange'],
  ['signature', 'Digital signature'],
  ['hash', 'Content hash'],
]

const ENVELOPE_ROWS = [
  ['ciphertext', 'Ciphertext', 'The message body, encrypted with the one-time session key.'],
  ['encrypted_key', 'Encrypted session key (recipient copy)', "The one-time AES key, encrypted with the recipient's RSA public key."],
  ['encrypted_key_sender', 'Encrypted session key (sender copy)', "The same AES key, encrypted with the sender's RSA public key, so the sender can reread the message."],
  ['nonce', 'Nonce', 'Unique per message; AES-GCM never reuses it with the same key.'],
  ['tag', 'Authentication tag', 'AES-GCM tag: any change to the ciphertext makes it fail.'],
  ['content_hash', 'Content hash', 'SHA-256 over every signed field (hex).'],
  ['signature', 'Signature', "RSA-PSS signature by the sender's private key."],
]

const formatDateTime = (unixSeconds) => new Date(unixSeconds * 1000).toLocaleString()

const truncate = (value, head = 20, tail = 8) =>
  value.length <= head + tail + 1 ? value : `${value.slice(0, head)}…${value.slice(-tail)}`

export default function MessageDetailsPanel({ messageId, variant = 'page', onClose }) {
  const [details, setDetails] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showRaw, setShowRaw] = useState(false)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')
    setDetails(null)
    setShowRaw(false)
    api.getMessageDetails(messageId)
      .then((data) => { if (!cancelled) setDetails(data) })
      .catch((e) => { if (!cancelled) setError(e.message) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [messageId])

  // Escape closes the drawer.
  useEffect(() => {
    if (!onClose) return undefined
    const onKey = (event) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <aside className={`mdp mdp-${variant}`} aria-label="Message details">
      <header className="mdp-header">
        <div>
          <h2 className="mdp-title"><ShieldIcon /> Message details</h2>
          <p className="small muted mdp-subtitle">Encrypted in transit and at rest</p>
        </div>
        {onClose && (
          <button type="button" className="btn btn-ghost btn-small mdp-close" onClick={onClose} aria-label="Close details">
            <XIcon />
          </button>
        )}
      </header>

      {loading && <div className="mdp-loading"><Spinner /></div>}
      <Alert type="error">{error}</Alert>

      {details && (
        <div className="mdp-body">
          <Outcome verification={details.verification} keyCopy={details.key_copy} />
          <Checklist steps={details.verification.steps} />
          <Participants details={details} />
          <Algorithms algorithms={details.algorithms} />
          <EnvelopeFields envelope={details.envelope} sizes={details.sizes} keyCopy={details.key_copy} />

          <section className="mdp-section">
            <Button variant="secondary" className="btn-small" onClick={() => setShowRaw((s) => !s)} aria-expanded={showRaw}>
              {showRaw ? 'Hide raw envelope' : 'Show raw envelope'}
            </Button>
            {showRaw && (
              <div className="mdp-raw">
                <p className="small muted">
                  Exactly what the server stores for this message: ciphertext and public data only.
                </p>
                <div className="mdp-raw-box">
                  <CopyButton value={JSON.stringify(details.raw_envelope, null, 2)} />
                  <pre><code>{JSON.stringify(details.raw_envelope, null, 2)}</code></pre>
                </div>
              </div>
            )}
          </section>
        </div>
      )}
    </aside>
  )
}

function Outcome({ verification, keyCopy }) {
  const { outcome, error } = verification
  if (outcome === 'verified') {
    return (
      <div className="mdp-outcome ok">
        <Badge status="ok"><CheckIcon /> Verified</Badge>
        <span className="small">
          Every check passed before the message was decrypted with your {keyCopy} key copy.
        </span>
      </div>
    )
  }
  if (outcome === 'sender_checked') {
    return (
      <div className="mdp-outcome info">
        <Badge status="info"><LockIcon /> Sent by you</Badge>
        <span className="small">
          Sent before sender copies were added. Integrity and signature checked with public keys;
          only the recipient can decrypt it.
        </span>
      </div>
    )
  }
  return (
    <div className="mdp-outcome fail">
      <Badge status="fail"><XIcon /> Rejected</Badge>
      <span className="small">
        {ERROR_LABELS[error] ?? error}. The message was not decrypted.
      </span>
    </div>
  )
}

function Checklist({ steps }) {
  return (
    <section className="mdp-section">
      <h3 className="mdp-heading">Verification checklist</h3>
      <p className="small muted mdp-hint">In the order the server runs them. The first failure stops the rest.</p>
      <ol className="mdp-steps">
        {steps.map((step, index) => {
          const { icon: Icon, text } = STEP_STATUS[step.status]
          return (
            <li key={step.id} className={`mdp-step ${step.status}`}>
              <span className="mdp-step-icon" aria-hidden="true">{Icon ? <Icon /> : index}</span>
              <span className="mdp-step-text">
                <span className="mdp-step-label">{step.label}</span>
                <code className="mdp-step-algorithm">{step.algorithm}</code>
                {step.detail && <span className="mdp-step-detail">{step.detail}</span>}
              </span>
              <span className="mdp-step-status">{text}</span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}

function Participants({ details }) {
  return (
    <section className="mdp-section">
      <h3 className="mdp-heading">Message</h3>
      <dl className="mdp-facts">
        <dt>From</dt><dd>{details.sender}</dd>
        <dt>To</dt><dd>{details.recipient}</dd>
        <dt>Signed at</dt><dd>{formatDateTime(details.timestamp)}</dd>
        <dt>Stored at</dt><dd>{formatDateTime(details.received_at)}</dd>
        <dt>Message ID</dt><dd><code>{details.message_id}</code></dd>
      </dl>
      <h4 className="mdp-subheading">Sender&apos;s public key fingerprint</h4>
      <p className="small muted mdp-hint">
        Compare it with the one {details.sender} sees on their My keys page.
      </p>
      <Fingerprint value={details.sender_fingerprint} />
    </section>
  )
}

function Algorithms({ algorithms }) {
  return (
    <section className="mdp-section">
      <h3 className="mdp-heading">Algorithms used</h3>
      <dl className="mdp-facts">
        {ALGORITHM_ROWS.map(([key, label]) => (
          <div key={key} className="mdp-fact-row">
            <dt>{label}</dt>
            <dd><Badge status="info">{algorithms[key]}</Badge></dd>
          </div>
        ))}
      </dl>
      <p className="small muted mdp-note">
        Used elsewhere in the suite: <strong>HMAC-SHA-256</strong> signs login tokens, and
        {' '}<strong>HKDF-SHA-256</strong> derives keys in the Crypto playground. Neither is part
        of a message.
      </p>
    </section>
  )
}

function EnvelopeFields({ envelope, sizes, keyCopy }) {
  const usedField = KEY_COPY_FIELD[keyCopy]
  return (
    <section className="mdp-section">
      <h3 className="mdp-heading">Envelope</h3>
      <ul className="mdp-fields">
        {ENVELOPE_ROWS.map(([key, label, hint]) => (
          <li key={key} className="mdp-field">
            <div className="mdp-field-head">
              <span className="mdp-field-label">
                {label}
                {key === usedField && <Badge status="ok">opened with your key</Badge>}
              </span>
              {envelope[key] != null && <span className="small muted">{sizes[key]} bytes</span>}
            </div>
            {envelope[key] != null ? (
              <div className="mdp-field-value">
                <code title={envelope[key]}>{truncate(envelope[key])}</code>
                <CopyButton value={envelope[key]} />
              </div>
            ) : (
              <p className="small muted mdp-field-missing">
                Not present: sent before sender copies were added (protocol v1).
              </p>
            )}
            <span className="mdp-field-hint">{hint}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}

function CopyButton({ value }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard not available */
    }
  }
  return (
    <button type="button" className="btn btn-ghost btn-small mdp-copy" onClick={copy}>
      {copied ? 'Copied' : 'Copy'}
    </button>
  )
}
