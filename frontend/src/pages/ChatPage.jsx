// Main chat interface. Owner: Nada.
// Use api.getInbox(), api.sendMessage(recipient, text) and openSocket(onMessage) from services/api.js.
import { PagePlaceholder } from '../components'

export default function ChatPage() {
  return <PagePlaceholder title="Chat" owner="Nada" />
}
