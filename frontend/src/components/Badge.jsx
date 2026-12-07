/**
 * Small status pill for security results.
 * <Badge status="ok">Integrity verified</Badge>   green
 * <Badge status="fail">Signature invalid</Badge>  red
 * <Badge status="info">AES-256-GCM</Badge>        blue/grey
 */
export default function Badge({ status = 'info', children }) {
  return <span className={`badge badge-${status}`}>{children}</span>
}
