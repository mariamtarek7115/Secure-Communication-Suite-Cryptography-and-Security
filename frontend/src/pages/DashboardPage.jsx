// Security dashboard. Owner: Lujy.
// - Statistics: messages verified / rejected, users, keys (GET /api/dashboard/stats)
//   Real traffic and the tampering demo are counted separately: the tiles and "Blocked by check"
//   are real messages and logins only; demo runs have their own tally (stats.demo).
//   All counts are kept in server memory and reset when the server restarts.
// - Tampering demo: run one attack, or all of them, against a real encrypted demo message and
//   see which check catches it (GET /api/dashboard/attacks, POST /api/dashboard/tamper-demo)
// - Security log: the logged-in user's recent security events
import { useCallback, useEffect, useState } from 'react'
import { ActivityIcon, Alert, Badge, Button, Card, CheckIcon, FileIcon, ShieldIcon, Spinner, XIcon } from '../components'
import { api } from '../services/api'

// How each event type from app/security_log.py is shown.
const EVENTS = {
  message_verified: { label: 'Message verified', status: 'ok' },
  integrity_failed: { label: 'Integrity check failed', status: 'fail' },
  signature_failed: { label: 'Invalid signature', status: 'fail' },
  replay_blocked: { label: 'Replay blocked', status: 'fail' },
  expired_blocked: { label: 'Expired message blocked', status: 'fail' },
  decryption_failed: { label: 'Decryption failed', status: 'fail' },
  crypto_error: { label: 'Protocol error', status: 'fail' },
  login_success: { label: 'Login', status: 'ok' },
  login_failed: { label: 'Failed login', status: 'fail' },
  key_rotated: { label: 'Key rotated', status: 'info' },
  tamper_demo: { label: 'Tampering demo', status: 'info' },
}

// Rejections shown in the "Blocked by check" card, in pipeline order.
const REJECTIONS = ['integrity_failed', 'signature_failed', 'replay_blocked', 'expired_blocked', 'decryption_failed', 'crypto_error']

const formatTime = (unixSeconds) => new Date(unixSeconds * 1000).toLocaleString()
const show = (n) => (n === null || n === undefined ? '—' : n)

export default function DashboardPage() {
  const [stats, setStats] = useState(null)
  const [attacks, setAttacks] = useState([])
  const [selected, setSelected] = useState('ciphertext')
  const [result, setResult] = useState(null)       // last single-attack result
  const [allResults, setAllResults] = useState([]) // "Run all attacks" results
  const [running, setRunning] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadStats = useCallback(async () => {
    try {
      setStats(await api.getStats())
    } catch (e) {
      setError(e.message)
    }
  }, [])

  useEffect(() => {
    Promise.all([loadStats(), api.getAttacks().then(setAttacks).catch((e) => setError(e.message))])
      .finally(() => setLoading(false))
  }, [loadStats])

  const runOne = async () => {
    setError('')
    setRunning(true)
    try {
      setResult(await api.runTamperDemo(selected))
      await loadStats()
    } catch (e) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  const runAll = async () => {
    setError('')
    setRunning(true)
    setAllResults([])
    try {
      const results = []
      for (const attack of attacks) {
        results.push(await api.runTamperDemo(attack.attack))
        setAllResults([...results])
      }
      await loadStats()
    } catch (e) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  if (loading) {
    return <div className="page"><h1 className="page-title">Security dashboard</h1><Spinner /></div>
  }

  const selectedAttack = attacks.find((a) => a.attack === selected)
  const passedAll = allResults.length === attacks.length && allResults.every((r) => r.behaved_as_expected)

  return (
    <div className="page">
      <div className="dash-header">
        <h1 className="page-title">Security dashboard</h1>
        <Button variant="secondary" onClick={loadStats} disabled={running}>Refresh</Button>
      </div>

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>

      {/* ---------- Statistics ---------- */}
      {stats && (
        <p className="muted small">
          <strong>Real traffic</strong> since the server started: real messages and logins only.
          Counts are kept in memory and reset when the server restarts. Tampering-demo runs are
          counted separately, below.
        </p>
      )}
      {stats && (
        <div className="dash-tiles">
          <StatTile label="Messages verified" value={stats.messages_verified} status="ok" hint="real traffic" />
          <StatTile label="Rejections" value={stats.messages_rejected} status="fail" hint="real messages, per viewer" />
          <StatTile label="Users" value={show(stats.database.users)} />
          <StatTile label="Active keys" value={show(stats.database.active_keys)} />
          <StatTile label="Stored messages" value={show(stats.database.messages)} hint="ciphertext only" />
        </div>
      )}

      {/* ---------- Tampering demo ---------- */}
      <Card title="Tampering demo" icon={<ShieldIcon />}>
        <p className="muted small">
          A real message is encrypted, hashed and signed from <code>demo-alice</code> to{' '}
          <code>demo-bob</code>. The attack is applied in transit, then the receiver runs every
          check: content hash → signature → replay guard → decryption.
        </p>
        {stats?.demo && <DemoTally demo={stats.demo} />}

        <div className="dash-demo">
          <ul className="dash-attacks" role="listbox" aria-label="Attacks">
            {attacks.map((a) => (
              <li key={a.attack}>
                <button
                  type="button"
                  role="option"
                  aria-selected={a.attack === selected}
                  className={`dash-attack${a.attack === selected ? ' selected' : ''}`}
                  onClick={() => { setSelected(a.attack); setResult(null) }}
                >
                  {a.title}
                </button>
              </li>
            ))}
          </ul>

          <div className="dash-detail">
            {selectedAttack && (
              <>
                <h3>{selectedAttack.title}</h3>
                <p>{selectedAttack.description}</p>
                <p className="small muted">
                  Expected result:{' '}
                  {selectedAttack.expected_check
                    ? <>rejected by <strong>{selectedAttack.expected_check}</strong></>
                    : <strong>accepted</strong>}
                </p>
                <div className="dash-actions">
                  <Button onClick={runOne} loading={running}>Run attack</Button>
                  <Button variant="secondary" onClick={runAll} disabled={running}>Run all attacks</Button>
                </div>
              </>
            )}
            {result && result.attack === selected && <DemoResult result={result} />}
          </div>
        </div>

        {allResults.length > 0 && (
          <>
            <div className="dash-subheader">
              <h3>All attacks</h3>
              {passedAll && <Badge status="ok"><CheckIcon /> Every attack handled as expected</Badge>}
            </div>
            <div className="dash-table-wrap">
              <table className="dash-table">
                <thead>
                  <tr><th>Attack</th><th>Result</th><th>Caught by</th><th>As expected</th></tr>
                </thead>
                <tbody>
                  {allResults.map((r) => (
                    <tr key={r.attack}>
                      <td>{r.title}</td>
                      <td>{r.accepted ? <Badge status="ok">Accepted</Badge> : <Badge status="fail">Rejected</Badge>}</td>
                      <td>{r.detected_by ?? '—'}</td>
                      <td>{r.behaved_as_expected ? <CheckIcon className="dash-yes" /> : <XIcon className="dash-no" />}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* ---------- Rejections by check ---------- */}
      {stats && (
        <Card title="Blocked by check (real traffic)" icon={<ActivityIcon />}>
          <p className="muted small">
            Rejections of real messages, by the check that stopped them, and failed logins, since the
            server started. A message rejected for both its sender and its recipient counts twice.
            Tampering-demo runs are not counted here.
          </p>
          <ul className="dash-counts">
            {REJECTIONS.map((type) => (
              <li key={type}>
                <span>{EVENTS[type].label}</span>
                <strong>{stats.events[type] ?? 0}</strong>
              </li>
            ))}
            <li>
              <span>Failed logins</span>
              <strong>{stats.events.login_failed ?? 0}</strong>
            </li>
          </ul>
        </Card>
      )}

      {/* ---------- Security log ---------- */}
      {stats && (
        <Card title="My recent security events" icon={<FileIcon />}>
          {stats.recent_events.length === 0 ? (
            <p className="muted">No events yet. Send or open a message, or run a demo attack above.</p>
          ) : (
            <div className="dash-table-wrap">
              <table className="dash-table">
                <thead>
                  <tr><th>Time</th><th>Event</th><th>Message</th><th>Detail</th></tr>
                </thead>
                <tbody>
                  {stats.recent_events.map((e) => {
                    const meta = EVENTS[e.event_type] ?? { label: e.event_type, status: 'info' }
                    return (
                      <tr key={e.id}>
                        <td className="nowrap">{formatTime(e.timestamp)}</td>
                        <td><Badge status={meta.status}>{meta.label}</Badge></td>
                        <td>{e.message_id ? <code title={e.message_id}>{e.message_id.slice(0, 8)}…</code> : '—'}</td>
                        <td className="small">{e.detail || '—'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}

function DemoTally({ demo }) {
  return (
    <p className="small">
      <Badge status="info">Demo results</Badge>{' '}
      Demo attacks since the server started: <strong>{demo.rejected} rejected</strong> /{' '}
      <strong>{demo.accepted} accepted</strong>
      {demo.unexpected === 0 ? ' (control)' : `, ${demo.unexpected} not as expected`}.{' '}
      <span className="muted">Not included in the real-traffic statistics.</span>
    </p>
  )
}

function StatTile({ label, value, status, hint }) {
  return (
    <div className={`dash-tile${status ? ` dash-tile-${status}` : ''}`}>
      <span className="dash-tile-label">{label}</span>
      <span className="dash-tile-value">{value}</span>
      {hint && <span className="dash-tile-hint">{hint}</span>}
    </div>
  )
}

function DemoResult({ result }) {
  return (
    <div className={`dash-result ${result.accepted ? 'accepted' : 'rejected'}`} aria-live="polite">
      <div className="dash-result-head">
        {result.accepted
          ? <Badge status="ok"><CheckIcon /> Accepted</Badge>
          : <Badge status="fail"><XIcon /> Rejected</Badge>}
        {result.behaved_as_expected
          ? <span className="small dash-yes">As expected</span>
          : <span className="small dash-no">Unexpected result</span>}
      </div>

      {result.detected_by && (
        <p>Caught by: <strong>{result.detected_by}</strong> <code className="muted">({result.error})</code></p>
      )}
      {result.decrypted_plaintext && (
        <p>Decrypted: <em>“{result.decrypted_plaintext}”</em></p>
      )}

      {result.tampered_field && (
        <table className="dash-diff">
          <tbody>
            <tr><th colSpan={2}>Field changed: <code>{result.tampered_field}</code></th></tr>
            <tr><td>Original</td><td><code>{result.original_value}…</code></td></tr>
            <tr><td>Received</td><td><code className="dash-changed">{result.tampered_value}…</code></td></tr>
          </tbody>
        </table>
      )}
    </div>
  )
}
