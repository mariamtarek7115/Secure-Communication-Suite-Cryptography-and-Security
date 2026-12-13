// Main chat interface. Owner: Nada.
//
// Layout: contacts on the left, the conversation on the right, message input at the bottom.
//
// How a message travels:
//   1. Send: POST /api/messages/send over HTTPS. The server encrypts it (AES-256-GCM), wraps
//      the session key with RSA-OAEP for the recipient AND for the sender (encrypt to self),
//      signs it (RSA-PSS) and stores only the ciphertext.
//   2. Live delivery: the server pushes the EncryptedMessage over the WSS connection.
//   3. Open: both ends ask GET /api/messages/{id}, which verifies the hash, signature and
//      freshness, then decrypts with the viewer's own key copy. Failed checks are shown,
//      never hidden. So your own messages show text and "verified" after a reload too.
//
// Messages sent before sender copies were added (protocol version 1) can be opened only by
// the recipient: the sender sees them locked (error "NoSenderCopy").
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Alert, Badge, Fingerprint, LockIcon, SendIcon, ShieldIcon, Spinner, XIcon, CheckIcon } from '../components'
import MessageDetailsPanel from '../components/MessageDetailsPanel'
import { useAuth } from '../context/AuthContext'
import { api, openSocket } from '../services/api'

const MAX_LENGTH = 4000                  // same limit as the backend (communication.MAX_PLAINTEXT_LENGTH)
const CONTACTS_REFRESH_MS = 30_000       // online status refresh
const RECONNECT_DELAYS_MS = [1000, 2000, 5000, 10_000]

// Plaintext of messages sent from this tab: message_id -> text. Memory only (never stored),
// kept at module level so it survives switching pages but not a reload. Only a fallback,
// shown if the server could not re-open a just-sent message (e.g. a network error).
const sentPlaintexts = new Map()

// The sender views a version-1 message: there is no key copy for her (not a failed check).
const NO_SENDER_COPY = 'NoSenderCopy'

// What each failed check means, for rejected messages.
const CHECK_LABELS = {
  IntegrityError: 'content hash mismatch',
  InvalidSignatureError: 'invalid signature',
  ReplayError: 'replayed message',
  ExpiredMessageError: 'outside the time window',
  DecryptionError: 'decryption failed',
  CryptoError: 'unsupported protocol',
}

const formatTime = (unixSeconds) =>
  new Date(unixSeconds * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

const formatDay = (unixSeconds) =>
  new Date(unixSeconds * 1000).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })

export default function ChatPage() {
  const { user } = useAuth()
  const me = user?.username

  const [contacts, setContacts] = useState([])
  const [loadingContacts, setLoadingContacts] = useState(true)
  const [filter, setFilter] = useState('')
  const [active, setActive] = useState(null)          // username of the open conversation
  const [messages, setMessages] = useState([])        // [{ encrypted, decrypted, error }]
  const [loadingConversation, setLoadingConversation] = useState(false)
  const [unread, setUnread] = useState({})            // username -> count of live messages
  const [draft, setDraft] = useState('')
  const [sending, setSending] = useState(false)
  const [connection, setConnection] = useState('connecting') // connecting | live | offline
  const [showFingerprint, setShowFingerprint] = useState(false)
  const [detailsId, setDetailsId] = useState(null)      // message whose details panel is open
  const [error, setError] = useState('')

  const activeRef = useRef(active)
  activeRef.current = active
  const endRef = useRef(null)

  // ---------------------------------------------------------------- contacts

  const loadContacts = useCallback(async () => {
    try {
      setContacts(await api.getContacts())
    } catch (e) {
      setError(e.message)
    } finally {
      setLoadingContacts(false)
    }
  }, [])

  useEffect(() => {
    loadContacts()
    const timer = setInterval(loadContacts, CONTACTS_REFRESH_MS)
    return () => clearInterval(timer)
  }, [loadContacts])

  // ------------------------------------------------------------ conversation

  useEffect(() => {
    if (!active) return undefined
    let cancelled = false
    setLoadingConversation(true)
    setMessages([])
    setShowFingerprint(false)
    setDetailsId(null)
    setUnread((u) => ({ ...u, [active]: 0 }))
    api.getConversation(active)
      .then((views) => { if (!cancelled) setMessages(views) })
      .catch((e) => { if (!cancelled) setError(e.message) })
      .finally(() => { if (!cancelled) setLoadingConversation(false) })
    return () => { cancelled = true }
  }, [active])

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: 'end' })
  }, [messages])

  // Add a message once. A verified view replaces an unverified one for the same message
  // (the send response and the live push can arrive in either order).
  const addMessage = useCallback((view) => {
    setMessages((list) => {
      const i = list.findIndex((m) => m.encrypted.message_id === view.encrypted.message_id)
      if (i === -1) return [...list, view]
      if (list[i].decrypted || !view.decrypted) return list
      return list.map((m, j) => (j === i ? view : m))
    })
  }, [])

  const touchContact = useCallback((username, timestamp) => {
    setContacts((list) => {
      const updated = list.map((c) => (c.username === username ? { ...c, last_message_at: timestamp } : c))
      return updated.sort((a, b) => (b.last_message_at ?? 0) - (a.last_message_at ?? 0) || a.username.localeCompare(b.username))
    })
  }, [])

  // ------------------------------------------------------------- live socket

  useEffect(() => {
    let socket = null
    let attempt = 0
    let retryTimer = null
    let stopped = false

    const onEncryptedMessage = async (encrypted) => {
      if (!encrypted?.message_id) return
      const other = encrypted.sender === me ? encrypted.recipient : encrypted.sender
      touchContact(other, encrypted.timestamp)

      if (other !== activeRef.current) {
        if (encrypted.recipient === me) setUnread((u) => ({ ...u, [other]: (u[other] ?? 0) + 1 }))
        return
      }
      try {
        // Verify + decrypt on the server, with my key copy (sent or received alike).
        addMessage(await api.getMessage(encrypted.message_id))
      } catch (e) {
        setError(e.message)
      }
    }

    const connect = () => {
      setConnection('connecting')
      try {
        socket = openSocket(onEncryptedMessage, {
          onOpen: () => { attempt = 0; setConnection('live') },
          onClose: (event) => {
            setConnection('offline')
            if (stopped || event.code === 4401 || event.code === 1008 || event.code === 4403) return
            const delay = RECONNECT_DELAYS_MS[Math.min(attempt, RECONNECT_DELAYS_MS.length - 1)]
            attempt += 1
            retryTimer = setTimeout(connect, delay)
          },
        })
      } catch {
        setConnection('offline') // not logged in: AuthContext redirects to the login page
      }
    }

    connect()
    return () => {
      stopped = true
      clearTimeout(retryTimer)
      socket?.close()
    }
  }, [me, addMessage, touchContact])

  // -------------------------------------------------------------------- send

  const send = async (event) => {
    event?.preventDefault()
    const text = draft.trim()
    if (!text || !active || sending) return
    setSending(true)
    setError('')
    try {
      const encrypted = await api.sendMessage(active, text)
      sentPlaintexts.set(encrypted.message_id, text)
      touchContact(active, encrypted.timestamp)
      setDraft('')
      try {
        // Open it like any stored message: verified with my sender key copy.
        addMessage(await api.getMessage(encrypted.message_id))
      } catch {
        addMessage({ encrypted, decrypted: null, error: null }) // show the text kept in memory
      }
    } catch (e) {
      setError(e.message)
    } finally {
      setSending(false)
    }
  }

  const onKeyDown = (event) => {
    if (event.key === 'Enter' && !event.shiftKey) send(event) // Shift+Enter: new line
  }

  // ------------------------------------------------------------------ render

  const visibleContacts = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return q ? contacts.filter((c) => c.username.toLowerCase().includes(q)) : contacts
  }, [contacts, filter])

  const activeContact = contacts.find((c) => c.username === active)

  return (
    <div className="chat">
      <aside className="chat-contacts" aria-label="Contacts">
        <div className="chat-contacts-head">
          <h1 className="chat-title">Chat</h1>
          <ConnectionBadge state={connection} />
        </div>
        <input
          className="input chat-search"
          type="search"
          placeholder="Search contacts"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          aria-label="Search contacts"
        />
        {loadingContacts ? (
          <Spinner />
        ) : visibleContacts.length === 0 ? (
          <p className="muted small chat-empty-contacts">
            {contacts.length === 0 ? 'No other users yet. Register a second account to start chatting.' : 'No match.'}
          </p>
        ) : (
          <ul className="chat-contact-list">
            {visibleContacts.map((c) => (
              <li key={c.username}>
                <button
                  type="button"
                  className={`chat-contact${c.username === active ? ' active' : ''}`}
                  onClick={() => setActive(c.username)}
                  aria-current={c.username === active ? 'true' : undefined}
                >
                  <span className="chat-avatar" aria-hidden="true">
                    {c.username.slice(0, 1).toUpperCase()}
                    <span className={`chat-presence${c.online ? ' online' : ''}`} />
                  </span>
                  <span className="chat-contact-text">
                    <span className="chat-contact-name">{c.username}</span>
                    <span className="chat-contact-sub">
                      {c.online ? 'online' : c.last_message_at ? formatDay(c.last_message_at) : 'no messages yet'}
                    </span>
                  </span>
                  {unread[c.username] > 0 && <span className="chat-unread">{unread[c.username]}</span>}
                </button>
              </li>
            ))}
          </ul>
        )}
      </aside>

      <section className="chat-main" aria-label="Conversation">
        {!active ? (
          <div className="chat-placeholder">
            <ShieldIcon className="chat-placeholder-icon" />
            <h2>Encrypted in transit and at rest</h2>
            <p className="muted">
              Pick a contact. Every message is encrypted with AES-256-GCM, its key wrapped with the
              recipient&apos;s RSA key and with yours (so you can reread it), and signed with yours. The
              server stores only ciphertext, and the connection itself runs over HTTPS and WSS.
            </p>
          </div>
        ) : (
          <>
            <header className="chat-header">
              <div>
                <h2 className="chat-header-name">{active}</h2>
                <span className="small muted">
                  {activeContact?.online ? 'online' : 'offline'} ·{' '}
                  <button type="button" className="chat-link-button" onClick={() => setShowFingerprint((s) => !s)}>
                    {showFingerprint ? 'hide' : 'verify'} key fingerprint
                  </button>
                </span>
              </div>
              <Badge status="ok"><LockIcon /> Encrypted &amp; signed</Badge>
            </header>

            {showFingerprint && activeContact && (
              <div className="chat-fingerprint">
                <p className="small muted">
                  Compare this with the fingerprint {active} sees on their <strong>My keys</strong> page
                  (in person or by phone). If they match, nobody swapped their public key.
                </p>
                <Fingerprint value={activeContact.fingerprint} />
              </div>
            )}

            <Alert type="error" onClose={() => setError('')}>{error}</Alert>

            <div className="chat-messages" aria-live="polite">
              {loadingConversation ? (
                <Spinner />
              ) : messages.length === 0 ? (
                <p className="muted small chat-empty">No messages yet. Say hello — it will be encrypted before it is stored.</p>
              ) : (
                messages.map((view) => (
                  <MessageBubble
                    key={view.encrypted.message_id}
                    view={view}
                    me={me}
                    selected={view.encrypted.message_id === detailsId}
                    onOpenDetails={setDetailsId}
                  />
                ))
              )}
              <div ref={endRef} />
            </div>

            <form className="chat-input" onSubmit={send}>
              <textarea
                className="input chat-textarea"
                rows={2}
                placeholder={`Message ${active}`}
                value={draft}
                maxLength={MAX_LENGTH}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={onKeyDown}
                aria-label={`Message to ${active}`}
              />
              <div className="chat-input-side">
                <span className={`small ${draft.length > MAX_LENGTH * 0.9 ? 'chat-limit' : 'muted'}`}>
                  {draft.length}/{MAX_LENGTH}
                </span>
                <button type="submit" className="btn btn-primary" disabled={!draft.trim() || sending}>
                  {sending ? <Spinner small /> : <SendIcon />} Send
                </button>
              </div>
            </form>
          </>
        )}
      </section>

      {detailsId && (
        <MessageDetailsPanel messageId={detailsId} variant="drawer" onClose={() => setDetailsId(null)} />
      )}
    </div>
  )
}

function ConnectionBadge({ state }) {
  if (state === 'live') return <Badge status="ok"><span className="chat-dot live" /> Live · WSS</Badge>
  if (state === 'connecting') return <Badge status="info"><span className="chat-dot" /> Connecting</Badge>
  return <Badge status="fail"><span className="chat-dot offline" /> Offline</Badge>
}

function MessageBubble({ view, me, selected, onOpenDetails }) {
  const { encrypted, decrypted, error } = view
  const mine = encrypted.sender === me
  const openDetails = () => onOpenDetails(encrypted.message_id)

  // Not opened, but no check failed: a version-1 message seen by its sender, or a just-sent
  // message the server could not re-open yet (error null).
  const unopened = !decrypted && mine && (error === NO_SENDER_COPY || !error)
  const rejected = !decrypted && !unopened

  let body
  let status
  if (decrypted) {
    body = decrypted.plaintext
    status = <span className="chat-status ok"><CheckIcon /> verified</span>
  } else if (unopened) {
    const text = sentPlaintexts.get(encrypted.message_id)
    body = text ?? (
      <span className="chat-sealed">
        <LockIcon /> Sent before sender copies were added. Only {encrypted.recipient}&apos;s private key can open it.
      </span>
    )
    status = <span className="chat-status"><LockIcon /> sent encrypted</span>
  } else {
    body = (
      <span className="chat-rejected">
        <XIcon /> Message rejected: {CHECK_LABELS[error] ?? error}. It was not decrypted.
      </span>
    )
    status = <span className="chat-status fail"><XIcon /> {error}</span>
  }

  return (
    <div className={`chat-row ${mine ? 'mine' : 'theirs'}`}>
      <div
        className={`chat-bubble mdp-clickable${rejected ? ' rejected' : ''}${selected ? ' mdp-selected' : ''}`}
        onClick={openDetails}
      >
        <div className="chat-text">{body}</div>
        <div className="chat-meta">
          {status}
          <span>{formatTime(encrypted.timestamp)}</span>
          <button
            type="button"
            className="mdp-details-button chat-details-link"
            title="Security details for this message"
            aria-expanded={selected}
            onClick={(event) => { event.stopPropagation(); openDetails() }}
          >
            details
          </button>
        </div>
      </div>
    </div>
  )
}
