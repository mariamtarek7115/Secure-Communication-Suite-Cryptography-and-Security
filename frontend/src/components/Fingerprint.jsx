/**
 * Shows a public key fingerprint ("3A:F1:...") in readable groups, with a copy button.
 * Used after registration and on the My Keys page.
 */
import { useState } from 'react'

export default function Fingerprint({ value }) {
  const [copied, setCopied] = useState(false)
  if (!value) return null
  const pairs = value.split(':')
  const rows = []
  for (let i = 0; i < pairs.length; i += 8) rows.push(pairs.slice(i, i + 8).join(':'))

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
    <div className="fingerprint">
      <code>{rows.map((row) => <span key={row}>{row}</span>)}</code>
      <button type="button" className="btn btn-ghost btn-small" onClick={copy}>
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}
