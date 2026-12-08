/**
 * Live checklist of the password policy (same rules as the backend,
 * auth_module.validate_password_strength). The server always re-checks.
 */
import { CheckIcon, XIcon } from './Icons'

const encoder = new TextEncoder()

export const PASSWORD_RULES = [
  { label: 'At least 8 characters', test: (p) => p.length >= 8 },
  { label: 'At least one letter', test: (p) => /\p{L}/u.test(p) },
  { label: 'At least one digit', test: (p) => /\p{Nd}/u.test(p) },
  { label: 'At most 72 bytes (bcrypt limit)', test: (p) => encoder.encode(p).length <= 72 },
]

export const passwordIsValid = (password) => PASSWORD_RULES.every((rule) => rule.test(password))

export default function PasswordRules({ password }) {
  return (
    <ul className="rules" aria-label="Password requirements">
      {PASSWORD_RULES.map((rule) => {
        const ok = rule.test(password)
        return (
          <li key={rule.label} className={ok ? 'rule-ok' : 'rule-pending'}>
            {ok ? <CheckIcon /> : <XIcon />} {rule.label}
          </li>
        )
      })}
    </ul>
  )
}
