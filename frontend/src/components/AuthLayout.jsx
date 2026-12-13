/** Centered frame for the login and registration pages. */
import { ShieldIcon } from './Icons'

export default function AuthLayout({ title, subtitle, children, footer }) {
  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-brand"><ShieldIcon className="brand-icon" /> SecureComm</div>
        <h1>{title}</h1>
        {subtitle && <p className="muted">{subtitle}</p>}
        {children}
        {footer && <div className="auth-footer">{footer}</div>}
      </div>
      <p className="auth-note">
        Encrypted in transit and at rest with AES-256-GCM, RSA-2048 (OAEP + PSS) and SHA-256.
      </p>
    </div>
  )
}
