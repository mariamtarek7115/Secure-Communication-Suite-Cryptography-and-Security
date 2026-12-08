import Spinner from './Spinner'

/**
 * <Button variant="primary|secondary|danger|ghost" loading={bool}>Send</Button>
 * Any other prop (onClick, type, disabled...) is passed to <button>.
 */
export default function Button({ variant = 'primary', loading = false, block = false, children, className = '', ...props }) {
  return (
    <button
      className={`btn btn-${variant}${block ? ' btn-block' : ''} ${className}`}
      disabled={loading || props.disabled}
      {...props}
    >
      {loading && <Spinner small />}
      {children}
    </button>
  )
}
