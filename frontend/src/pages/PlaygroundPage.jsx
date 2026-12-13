// Crypto playground: each primitive on its own, with demo keys. Owner: Mariam Ibrahim
// (page built by Mariam Tarek).
//
// Every operation runs on the server in Python (/api/playground/..., login required); the
// browser only shows inputs and results. All keys here are throwaway DEMO keys: the page never
// uses your real private keys, message session keys or any server secret.
//
// Sections (pages/playground/): AES-256-GCM, SHA-256, HMAC-SHA-256, HKDF-SHA-256, RSA-2048,
// and an AES vs RSA timing comparison. Styles: PlaygroundPage.css (prefix pg-).
import { Alert } from '../components'
import AesSection from './playground/AesSection'
import BenchmarkSection from './playground/BenchmarkSection'
import HashSection from './playground/HashSection'
import HkdfSection from './playground/HkdfSection'
import HmacSection from './playground/HmacSection'
import RsaSection from './playground/RsaSection'
import './PlaygroundPage.css'

const SECTIONS = [
  ['pg-aes', 'AES-256-GCM'],
  ['pg-sha', 'SHA-256'],
  ['pg-hmac', 'HMAC'],
  ['pg-hkdf', 'HKDF'],
  ['pg-rsa', 'RSA-2048'],
  ['pg-bench', 'AES vs RSA'],
]

export default function PlaygroundPage() {
  return (
    <div className="page pg-page">
      <h1 className="page-title">Crypto playground</h1>
      <p className="muted pg-intro">
        Try each building block of the suite on its own. Everything runs on the server with the
        project&apos;s own crypto modules; the keys are throwaway demo keys, never your real ones.
      </p>
      <Alert type="info">
        Demo keys only: nothing here touches your account keys, your messages or the server&apos;s secrets.
      </Alert>

      <nav className="pg-toc" aria-label="Playground sections">
        {SECTIONS.map(([id, label]) => <a key={id} href={`#${id}`}>{label}</a>)}
      </nav>

      <div id="pg-aes" className="pg-anchor"><AesSection /></div>
      <div id="pg-sha" className="pg-anchor"><HashSection /></div>
      <div id="pg-hmac" className="pg-anchor"><HmacSection /></div>
      <div id="pg-hkdf" className="pg-anchor"><HkdfSection /></div>
      <div id="pg-rsa" className="pg-anchor"><RsaSection /></div>
      <div id="pg-bench" className="pg-anchor"><BenchmarkSection /></div>
    </div>
  )
}
