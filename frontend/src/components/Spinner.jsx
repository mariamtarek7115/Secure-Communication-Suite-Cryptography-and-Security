/** Loading indicator. <Spinner /> or <Spinner small /> inside buttons. */
export default function Spinner({ small = false, label = 'Loading' }) {
  return <span className={`spinner${small ? ' spinner-small' : ''}`} role="status" aria-label={label} />
}
