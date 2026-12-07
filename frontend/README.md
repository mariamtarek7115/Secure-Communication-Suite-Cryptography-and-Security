# SecureComm frontend (React + Vite)

Owner: Habiba (frontend lead).

## Run

```bash
cd frontend
npm install          # first time only
npm run dev          # http://localhost:5173 (https:// if certs/ has cert.pem + key.pem)
```

Start the backend first (`cd backend && python -m app.main`). Vite forwards `/api` and `/ws`
to it (see `vite.config.js`); set `VITE_BACKEND_URL` in `frontend/.env` if it runs elsewhere.

## Structure

| Path | What |
|---|---|
| `src/services/api.js` | The only place that talks to the backend. One helper per endpoint, plus `openSocket()`. |
| `src/context/AuthContext.jsx` | `useAuth()` → `{ user, login, register, logout }`. |
| `src/components/` | Shared UI: `Layout`, `Button`, `Input`, `Card`, `Alert`, `Badge`, `Spinner`, `Fingerprint`, icons. Import from `'../components'`. |
| `src/pages/` | One file per page. Placeholders show who owns each one. |
| `src/index.css` | Shared colours (CSS variables) and classes. |

## Adding your page

1. Replace your placeholder in `src/pages/` (Chat: Nada, Keys: Jana, Dashboard: Lujy,
   Playground: Mariam Ibrahim, Message details: Mariam Tarek).
2. Call the backend only through `api` from `services/api.js`; errors are `ApiError`
   with a readable `message`.
3. Use the shared components and CSS variables so every page looks the same.
   Put page-specific CSS at the bottom of `index.css` under a comment with your page name.
4. Routes are in `src/App.jsx`, sidebar links in `src/components/Layout.jsx`.
