/** Temporary content for a page whose owner has not built it yet. Delete when the page is ready. */
import Card from './Card'

export default function PagePlaceholder({ title, owner, children }) {
  return (
    <div className="page">
      <h1 className="page-title">{title}</h1>
      <Card>
        <p className="muted">
          Placeholder: <strong>{owner}</strong> builds this page in <code>src/pages/</code>.
        </p>
        {children}
      </Card>
    </div>
  )
}
