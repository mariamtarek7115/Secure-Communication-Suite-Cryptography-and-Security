// Routes. Owner: Habiba (frontend lead).
// Public: /login, /register. Everything else needs a login (ProtectedRoute) and uses the
// shared Layout (header + sidebar). To add a page: create it in pages/, add a <Route> here
// and a link in components/Layout.jsx.
import { Navigate, Route, Routes } from 'react-router-dom'
import { Layout, ProtectedRoute } from './components'
import ChatPage from './pages/ChatPage'
import DashboardPage from './pages/DashboardPage'
import KeysPage from './pages/KeysPage'
import LoginPage from './pages/LoginPage'
import MessageDetailsPage from './pages/MessageDetailsPage'
import NotFoundPage from './pages/NotFoundPage'
import PlaygroundPage from './pages/PlaygroundPage'
import RegisterPage from './pages/RegisterPage'

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />

      <Route element={<ProtectedRoute />}>
        <Route element={<Layout />}>
          <Route path="/" element={<Navigate to="/chat" replace />} />
          <Route path="/chat" element={<ChatPage />} />
          <Route path="/messages" element={<MessageDetailsPage />} />
          <Route path="/messages/:messageId" element={<MessageDetailsPage />} />
          <Route path="/keys" element={<KeysPage />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/playground" element={<PlaygroundPage />} />
        </Route>
      </Route>

      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  )
}
