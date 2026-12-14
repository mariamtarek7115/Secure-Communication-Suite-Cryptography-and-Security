// Shared pieces of the Crypto playground sections. Owner: Mariam Tarek.
//
// No cryptography happens in the browser: every operation is a call to the backend
// (/api/playground/...). The helpers below only convert between text, bytes and base64,
// and flip one byte to simulate an attacker changing data in transit.
import { useCallback, useId, useState } from 'react'
import Badge from '../../components/Badge'
import { CheckIcon, XIcon } from '../../components/Icons'

// ---------------------------------------------------------------- encoding helpers

export function b64ToBytes(b64) {
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function bytesToB64(bytes) {
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary)
}

export const textToB64 = (text) => bytesToB64(new TextEncoder().encode(text))

export const utf8Length = (text) => new TextEncoder().encode(text).length

export const b64ByteLength = (b64) => (b64 ? b64ToBytes(b64).length : 0)

/** Flip the lowest bit of one byte: what an attacker changing data in transit would do. */
export function flipByte(b64, index = 0) {
  const bytes = b64ToBytes(b64)
  if (bytes.length === 0) return b64
  bytes[Math.min(index, bytes.length - 1)] ^= 0x01
  return bytesToB64(bytes)
}

/** Number of bits that differ between two hex strings of the same length. */
export function differingBits(hexA, hexB) {
  let bits = 0
  for (let i = 0; i < Math.min(hexA.length, hexB.length); i += 1) {
    let x = parseInt(hexA[i], 16) ^ parseInt(hexB[i], 16)
    while (x) { bits += x & 1; x >>= 1 }
  }
  return bits
}

export const formatMs = (ms) => (ms < 0.1 ? `${(ms * 1000).toFixed(1)} µs` : `${ms.toFixed(ms < 10 ? 2 : 1)} ms`)

// ---------------------------------------------------------------- state helper

/**
 * Runs one backend call at a time for a section and remembers which button is busy.
 * run('encrypt', async () => { ... }) sets busy='encrypt' while it runs; errors go to `error`.
 */
export function useRunner() {
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState('')
  const run = useCallback(async (name, action) => {
    setBusy(name)
    setError('')
    try {
      return await action()
    } catch (e) {
      setError(e.message)
      return undefined
    } finally {
      setBusy(null)
    }
  }, [])
  return { busy, error, setError, run }
}

// ---------------------------------------------------------------- display pieces

/** One-line statement of what a section demonstrates. */
export function Proves({ children }) {
  return <p className="pg-proves"><strong>What this proves:</strong> {children}</p>
}

export function CopyButton({ value }) {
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
    <button type="button" className="btn btn-ghost btn-small pg-copy" onClick={copy}>
      {copied ? 'Copied' : 'Copy'}
    </button>
  )
}

/** A labelled value (base64 / hex) with its size in bytes and a copy button. */
export function Value({ label, value, bytes, hint, changed = false }) {
  return (
    <div className={`pg-value${changed ? ' pg-value-changed' : ''}`}>
      <div className="pg-value-head">
        <span className="pg-value-label">{label}</span>
        <span className="small muted">
          {bytes !== undefined && `${bytes} bytes`}
          {changed && <> · <span className="pg-changed-text">changed</span></>}
        </span>
      </div>
      <div className="pg-value-box">
        <code>{value === '' ? <span className="muted">(empty)</span> : value}</code>
        {value !== '' && <CopyButton value={value} />}
      </div>
      {hint && <span className="pg-value-hint">{hint}</span>}
    </div>
  )
}

/** A labelled multi-line text input, styled like the shared <Input>. */
export function TextArea({ label, hint, rows = 2, ...props }) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <textarea id={id} className="input pg-textarea" rows={rows} {...props} />
      {hint && <small className="field-hint">{hint}</small>}
    </div>
  )
}

/**
 * The outcome of one demonstration step: accepted (green) or rejected (red), with why.
 * `expected` says what should happen; an unexpected outcome is flagged.
 */
export function Outcome({ title, accepted, expected, children }) {
  const asExpected = expected === undefined || expected === accepted
  return (
    <div className={`pg-outcome ${accepted ? 'ok' : 'fail'}`} role="status">
      <div className="pg-outcome-head">
        <span className="pg-outcome-title">{title}</span>
        {accepted
          ? <Badge status="ok"><CheckIcon /> Accepted</Badge>
          : <Badge status="fail"><XIcon /> Rejected</Badge>}
        {!asExpected && <Badge status="info">Unexpected</Badge>}
      </div>
      {children && <p className="pg-outcome-detail">{children}</p>}
    </div>
  )
}
