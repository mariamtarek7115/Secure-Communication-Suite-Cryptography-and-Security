// AES vs RSA timing comparison. Owner: Mariam Tarek.
// Endpoint: POST /api/playground/benchmark (fixed workload; the client sends nothing).
import { useState } from 'react'
import { ActivityIcon, Alert, Badge, Button, Card } from '../../components'
import { api } from '../../services/api'
import { Proves, formatMs, useRunner } from './shared'

const formatRatio = (ratio) => (ratio >= 10 ? Math.round(ratio).toLocaleString() : ratio.toFixed(1))

/** RSA time / AES time for the same operation and size ("Encrypt 190 bytes"), or null. */
function ratioVsAes(row, results) {
  if (!row.algorithm.startsWith('RSA')) return null
  const aes = results.find((r) => r.algorithm.startsWith('AES') && r.operation === row.operation && r.data_bytes === row.data_bytes)
  return aes && aes.median_ms > 0 ? row.median_ms / aes.median_ms : null
}

export default function BenchmarkSection() {
  const [result, setResult] = useState(null)
  const { busy, error, setError, run } = useRunner()

  const benchmark = () => run('bench', async () => setResult(await api.playgroundBenchmark()))

  return (
    <Card title="AES vs RSA speed" icon={<ActivityIcon />}>
      <Proves>
        RSA is far slower than AES, especially with the private key. That is why the suite encrypts
        messages with AES and uses RSA only to wrap the 32-byte AES key (hybrid encryption).
      </Proves>

      <div className="pg-actions">
        <Button onClick={benchmark} loading={busy === 'bench'} disabled={!!busy}>
          {result ? 'Run again' : 'Run benchmark'}
        </Button>
        <Badge status="info">Indicative only</Badge>
      </div>
      <p className="small muted">
        Median of repeated runs on the server, with fixed sizes. Results depend on the machine and
        its current load, so treat them as rough orders of magnitude, not exact figures.
      </p>

      {result && (
        <>
          <div className="pg-ratios">
            {result.comparisons.map((c) => (
              <div key={c.label} className="pg-ratio">
                <span className="pg-ratio-label">{c.label}</span>
                <span className="pg-ratio-value">RSA ≈ {formatRatio(c.ratio)}× slower</span>
                <span className="small muted">AES {formatMs(c.aes_ms)} · RSA {formatMs(c.rsa_ms)}</span>
              </div>
            ))}
          </div>

          <div className="dash-table-wrap">
            <table className="dash-table pg-table">
              <thead>
                <tr><th>Operation</th><th>Algorithm</th><th>Data</th><th>Runs</th><th>Median</th><th>RSA / AES</th></tr>
              </thead>
              <tbody>
                {result.results.map((r) => {
                  const ratio = ratioVsAes(r, result.results)
                  return (
                    <tr key={`${r.operation}-${r.algorithm}-${r.data_bytes}`}>
                      <td>{r.operation}</td>
                      <td><code>{r.algorithm}</code></td>
                      <td className="nowrap">{r.data_bytes} bytes</td>
                      <td>{r.runs}</td>
                      <td className="nowrap"><strong>{formatMs(r.median_ms)}</strong></td>
                      <td className="nowrap">{ratio === null ? '—' : `${formatRatio(ratio)}×`}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <p className="small muted">
            RSA / AES compares the same operation on the same input size; signing has no AES
            equivalent. {result.note} Total run time: {formatMs(result.execution_time_ms)}.
          </p>
        </>
      )}

      <Alert type="error" onClose={() => setError('')}>{error}</Alert>
    </Card>
  )
}
