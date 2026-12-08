// My Keys: public key, fingerprint, rotate button, key history. Owner: Jana.
// Use api.getPublicKey(username), api.rotateKeys(password) and the <Fingerprint> component.
import { PagePlaceholder } from '../components'

export default function KeysPage() {
  return <PagePlaceholder title="My keys" owner="Jana" />
}
