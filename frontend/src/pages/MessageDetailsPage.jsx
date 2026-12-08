// Message details panel. Owner: Mariam Tarek.
// Route: /messages/:messageId -> api.getMessage(messageId) returns { encrypted, decrypted, error }.
import { useParams } from 'react-router-dom'
import { PagePlaceholder } from '../components'

export default function MessageDetailsPage() {
  const { messageId } = useParams()
  return (
    <PagePlaceholder title="Message details" owner="Mariam Tarek">
      {messageId && <p className="muted">Message id: <code>{messageId}</code></p>}
    </PagePlaceholder>
  )
}
