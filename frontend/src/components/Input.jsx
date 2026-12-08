import { useId } from 'react'

/**
 * Labelled text input. <Input label="Username" value={v} onChange={e => setV(e.target.value)} />
 * `hint` shows grey help text under the field; `error` shows it in red instead.
 */
export default function Input({ label, hint, error, id, className = '', ...props }) {
  const autoId = useId()
  const inputId = id || autoId
  const helpId = `${inputId}-help`
  return (
    <div className={`field ${className}`}>
      {label && <label htmlFor={inputId}>{label}</label>}
      <input
        id={inputId}
        className={`input${error ? ' input-error' : ''}`}
        aria-invalid={error ? true : undefined}
        aria-describedby={hint || error ? helpId : undefined}
        {...props}
      />
      {(error || hint) && (
        <small id={helpId} className={error ? 'field-error' : 'field-hint'}>{error || hint}</small>
      )}
    </div>
  )
}
