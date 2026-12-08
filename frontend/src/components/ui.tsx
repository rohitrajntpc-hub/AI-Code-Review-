import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { formatDate, languageName } from '../lib/format'
import type { Severity, Summary } from '../types/review'

export function Heading({ title, description, action }: {
  title: string; description?: string; action?: ReactNode
}) {
  return <header className="page-heading">
    <div><h1>{title}</h1>{description && <p>{description}</p>}</div>{action}
  </header>
}

export function Message({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <div className={error ? 'message error' : 'message'} role={error ? 'alert' : 'status'}>{children}</div>
}

const severityIcon: Record<Severity, string> = {
  critical: '◆', high: '▲', medium: '■', low: '●', info: 'ⓘ',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={'badge severity-' + severity}>
    <span aria-hidden="true">{severityIcon[severity]}</span> {severity}
  </span>
}

export function StatusBadge({ status }: { status: Summary['status'] }) {
  return <span className={'badge status-' + status}>{status}</span>
}

export function ReviewTable({ items }: { items: Summary[] }) {
  return <div className="table-wrap">
    <table>
      <thead><tr><th scope="col">Review</th><th scope="col">Language</th><th scope="col">Status</th>
        <th scope="col">Severity</th><th scope="col">Score</th><th scope="col">Submitted</th></tr></thead>
      <tbody>{items.map(item => <tr key={item.id}>
        <th scope="row"><Link to={'/reviews/' + item.id}>{item.title}</Link>
          <small>{item.filename}</small></th>
        <td>{languageName(item.language)}</td><td><StatusBadge status={item.status} /></td>
        <td>{item.highest_severity ? <SeverityBadge severity={item.highest_severity} /> : '—'}</td>
        <td>{item.score ?? '—'}</td><td>{formatDate(item.created_at)}</td>
      </tr>)}</tbody>
    </table>
  </div>
}
