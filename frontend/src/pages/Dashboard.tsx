import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api/client'
import { Heading, Message, ReviewTable, SeverityBadge } from '../components/ui'
import { errorMessage } from '../lib/format'
import { languages, severities, type DashboardData, type Summary } from '../types/review'

export default function Dashboard() {
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => api<DashboardData>('/dashboard') })
  const recent = useQuery({
    queryKey: ['recent'],
    queryFn: () => api<{ items: Summary[] }>('/reviews?limit=5'),
  })
  const data = dashboard.data
  return <>
    <Heading title="Dashboard" description="Track review activity, code quality, and findings."
      action={<Link className="button primary" to="/reviews/new">+ New review</Link>} />
    {dashboard.isPending && <Message>Loading dashboard…</Message>}
    {dashboard.isError && <Message error>{errorMessage(dashboard.error)}</Message>}
    {data && <>
      <div className="metric-grid">
        <section className="surface metric"><h2>Total reviews</h2><strong>{data.total}</strong></section>
        <section className="surface metric"><h2>Average quality</h2><strong>{data.average_score ?? '—'}</strong>
          {data.average_score !== null && <span> / 100</span>}</section>
        <section className="surface metric"><h2>Total findings</h2>
          <strong>{Object.values(data.severity).reduce((sum, count) => sum + count, 0)}</strong></section>
      </div>
      <div className="chart-grid">
        <section className="surface trend"><h2>Quality trend</h2><p className="muted">Daily averages · past 30 days</p>
          {data.trend.length ? <>
            <div className="chart" aria-hidden="true">
              <ResponsiveContainer width="100%" height={220}>
                <LineChart data={data.trend} margin={{ top: 10, left: -20, right: 15 }}>
                  <CartesianGrid stroke="var(--line)" vertical={false} />
                  <XAxis dataKey="date" tick={{ fontSize: 11, fill: 'var(--muted)' }} tickFormatter={day => day.slice(5)} />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: 'var(--muted)' }} />
                  <Tooltip contentStyle={{ background: 'var(--panel)', borderColor: 'var(--line)' }} />
                  <Line dataKey="score" stroke="var(--accent)" strokeWidth={2} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
            <details><summary>View trend data</summary>
              <ul>{data.trend.map(item => <li key={item.date}>{item.date} · {item.score}/100</li>)}</ul>
            </details>
          </> : <Message>Completed reviews with a score will appear here.</Message>}
        </section>
        <section className="surface"><h2>Finding severity</h2>
          <ul className="distribution">{severities.map(severity => <li key={severity}>
            <SeverityBadge severity={severity} /><strong>{data.severity[severity] ?? 0}</strong>
          </li>)}</ul>
        </section>
        <section className="surface"><h2>Languages</h2>
          <ul className="distribution">{languages.map(([value, label]) => <li key={value}>
            <span>{label}</span><strong>{data.languages[value] ?? 0}</strong>
          </li>)}</ul>
        </section>
      </div>
    </>}
    <section className="surface">
      <div className="section-head"><h2>Recent reviews</h2><Link to="/history">View history</Link></div>
      {recent.isPending && <Message>Loading recent reviews…</Message>}
      {recent.isError && <Message error>{errorMessage(recent.error)}</Message>}
      {recent.data && (recent.data.items.length ? <ReviewTable items={recent.data.items} />
        : <Message><Link to="/reviews/new">Start your first review</Link></Message>)}
    </section>
  </>
}
