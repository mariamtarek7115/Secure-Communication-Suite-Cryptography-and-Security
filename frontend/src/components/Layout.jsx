/**
 * Shared page frame for logged-in pages: dark header + sidebar + content.
 * Pages render inside <Outlet />. To add a page: add a route in App.jsx and a link in NAV below.
 */
import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import {
  ActivityIcon, ChatIcon, FileIcon, FlaskIcon, KeyIcon, LockIcon, LogoutIcon, ShieldIcon,
} from './Icons'

const NAV = [
  {
    section: 'Messaging',
    links: [
      { to: '/chat', label: 'Chat', icon: ChatIcon },
      { to: '/messages', label: 'Message details', icon: FileIcon },
    ],
  },
  {
    section: 'Security',
    links: [
      { to: '/keys', label: 'My keys', icon: KeyIcon },
      { to: '/dashboard', label: 'Security dashboard', icon: ActivityIcon },
      { to: '/playground', label: 'Crypto playground', icon: FlaskIcon },
    ],
  },
]

export default function Layout() {
  const { user, logout } = useAuth()
  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand"><ShieldIcon className="brand-icon" /> SecureComm</div>
        <div className="topbar-right">
          <span className="session-pill"><LockIcon /> Secure session</span>
          <span className="topbar-user">{user?.username}</span>
          <button type="button" className="btn btn-ghost btn-on-dark" onClick={logout}>
            <LogoutIcon /> Log out
          </button>
        </div>
      </header>

      <div className="app-body">
        <nav className="sidebar" aria-label="Main">
          {NAV.map(({ section, links }) => (
            <div key={section} className="nav-section">
              <h3 className="nav-heading">{section}</h3>
              {links.map(({ to, label, icon: Icon }) => (
                <NavLink key={to} to={to} className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}>
                  <Icon /> {label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
