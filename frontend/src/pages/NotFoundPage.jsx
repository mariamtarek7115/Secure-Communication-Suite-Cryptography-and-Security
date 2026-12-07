import { Link } from 'react-router-dom'
import { AuthLayout } from '../components'

export default function NotFoundPage() {
  return (
    <AuthLayout title="Page not found" subtitle="This page does not exist.">
      <Link to="/" className="btn btn-primary btn-block">Go home</Link>
    </AuthLayout>
  )
}
