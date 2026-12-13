// Message details page. Owner: Mariam Tarek.
// /messages/:messageId shows the same panel the chat opens as a drawer (useful for deep
// links and the presentation). /messages without an id explains how to pick a message.
import { Link, useParams } from 'react-router-dom'
import { Card, FileIcon } from '../components'
import MessageDetailsPanel from '../components/MessageDetailsPanel'

export default function MessageDetailsPage() {
  const { messageId } = useParams()

  if (!messageId) {
    return (
      <div className="page">
        <h1 className="page-title">Message details</h1>
        <Card title="Inspect a message" icon={<FileIcon />}>
          <p className="muted">
            Open a conversation in <Link to="/chat">Chat</Link> and click a message, or its
            {' '}<em>details</em> link, to see how it is protected: the algorithms used, each
            verification step, the sender&apos;s key fingerprint and the encrypted envelope.
          </p>
        </Card>
      </div>
    )
  }

  return (
    <div className="page">
      <Card>
        <MessageDetailsPanel messageId={messageId} />
      </Card>
    </div>
  )
}
