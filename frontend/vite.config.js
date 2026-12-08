// Vite dev server for the React frontend.
// Owner: Habiba (frontend lead).
//
// The browser talks only to Vite (localhost:5173); Vite forwards /api and /ws to the
// FastAPI backend. Same origin for the browser = no CORS problems, and the backend's
// self-signed certificate does not need to be trusted by the browser for API calls.
//
// If certs/cert.pem and certs/key.pem exist (mkcert, see README), the dev server
// itself also runs on HTTPS, so nothing travels in plaintext even locally.
import fs from 'node:fs'
import path from 'node:path'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

const certDir = path.resolve(__dirname, '..', 'certs')
const certFile = path.join(certDir, 'cert.pem')
const keyFile = path.join(certDir, 'key.pem')
const https = fs.existsSync(certFile) && fs.existsSync(keyFile)
  ? { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) }
  : undefined

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  // Where FastAPI runs. Use https://127.0.0.1:8000 when the backend has certificates.
  const backend = env.VITE_BACKEND_URL || (https ? 'https://127.0.0.1:8000' : 'http://127.0.0.1:8000')

  return {
    plugins: [react()],
    server: {
      port: 5173,
      https,
      proxy: {
        '/api': { target: backend, changeOrigin: true, secure: false },
        '/ws': { target: backend.replace(/^http/, 'ws'), ws: true, changeOrigin: true, secure: false },
      },
    },
  }
})
