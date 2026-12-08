import { useEffect, useState, type ChangeEvent } from 'react'
import { Heading, Message } from '../components/ui'

type Metrics = Record<string, number | null>
type BenchRow = { language: string; category?: string } & Record<string, string | number | null | undefined>
type Snapshot = { schemaVersion: number; name: string; planned: number; metrics: Metrics; languages: BenchRow[]; categories: BenchRow[] }

const names: Record<string, string> = { python: 'Python', c: 'C', cpp: 'C++', java: 'Java', javascript: 'JavaScript' }
const formats = {
  count: new Intl.NumberFormat(),
  percent: new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 }),
}

function readSnapshot(input: unknown): Snapshot {
  if (!input || typeof input !== 'object' || !('schemaVersion' in input) || input.schemaVersion !== 1 ||
      !('planned' in input) || typeof input.planned !== 'number' || !Number.isFinite(input.planned) || input.planned <= 0 ||
      !('name' in input) || typeof input.name !== 'string' ||
      !('metrics' in input) || !input.metrics || typeof input.metrics !== 'object' ||
      !('languages' in input) || !Array.isArray(input.languages) ||
      !('categories' in input) || !Array.isArray(input.categories) ||
      ![...input.languages, ...input.categories].every(row => row && typeof row.language === 'string' &&
        (row.category === undefined || typeof row.category === 'string'))) {
    throw new Error('Choose a Round 5 dashboard-summary.json file.')
  }
  return input as Snapshot
}

function value(input: unknown, format: keyof typeof formats = 'count') {
  return typeof input === 'number' && Number.isFinite(input) ? formats[format].format(input) : '—'
}

function Breakdown({ rows, byCategory = false }: { rows: BenchRow[]; byCategory?: boolean }) {
  return <div className="table-wrap"><table>
    <thead><tr>
      <th scope="col">Language</th>{byCategory && <th scope="col">Vulnerability</th>}
      <th scope="col">Completed</th><th scope="col">TP</th><th scope="col">FP</th><th scope="col">FN</th>
      <th scope="col">Precision</th><th scope="col">Recall</th><th scope="col">F1</th>
    </tr></thead>
    <tbody>{rows.map(row => <tr key={row.language + (row.category ?? '')}>
      <th scope="row">{names[row.language] ?? row.language}</th>
      {byCategory && <td>{row.category}</td>}
      <td>{value(row.completed)}</td><td>{value(row.finding_tp)}</td><td>{value(row.finding_fp)}</td><td>{value(row.finding_fn)}</td>
      <td>{value(row.precision, 'percent')}</td><td>{value(row.recall, 'percent')}</td><td>{value(row.f1, 'percent')}</td>
    </tr>)}</tbody>
  </table></div>
}

export default function BenchmarkRuns() {
  const [published, setPublished] = useState<Snapshot>()
  const [imported, setImported] = useState<Snapshot>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const controller = new AbortController()
    let fetching = false
    async function update() {
      if (fetching) return
      fetching = true
      try {
        const response = await fetch('/round5-summary.json', { cache: 'no-store', signal: controller.signal })
        if (!response.ok) throw new Error('No published run')
        setPublished(readSnapshot(await response.json()))
      } catch {
        // A local summary can still be loaded when deployment has no published result.
      } finally {
        fetching = false
        if (!controller.signal.aborted) setLoading(false)
      }
    }
    void update()
    const interval = window.setInterval(() => void update(), 5000)
    return () => { controller.abort(); window.clearInterval(interval) }
  }, [])

  async function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    setError('')
    try {
      if (file.size > 2_000_000) throw new Error('The summary must be 2 MB or smaller.')
      setImported(readSnapshot(JSON.parse(await file.text())))
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The summary could not be read.')
    } finally {
      event.target.value = ''
    }
  }

  const snapshot = imported ?? published
  const metrics = snapshot?.metrics
  const completed = metrics?.completed ?? 0
  const failed = metrics?.failed ?? 0
  const planned = snapshot?.planned ?? 0
  const remaining = Math.max(0, planned - completed - failed)
  return <>
    <Heading title="Benchmarks" description="Round 5 execution progress and detection metrics." />
    <div className="surface field-stack">
      <label>Load benchmark summary<input type="file" accept="application/json,.json" onChange={event => void importFile(event)} /></label>
      {imported && <button type="button" className="button" onClick={() => setImported(undefined)}>Use published run</button>}
      {error && <Message error>{error}</Message>}
    </div>
    {snapshot && metrics ? <>
      <section className="surface field-stack" aria-label="Execution progress">
        <h2>{snapshot.name}</h2>
        <label>Cases processed <progress value={Math.min(planned, completed + failed)} max={planned} /></label>
        <dl className="subscores">
          <div><dt>Generated</dt><dd>{value(metrics.generated)}</dd></div>
          <div><dt>Completed</dt><dd>{value(completed)}</dd></div>
          <div><dt>Failed</dt><dd>{value(failed)}</dd></div>
          <div><dt>Remaining</dt><dd>{value(remaining)}</dd></div>
          <div><dt>Vulnerable</dt><dd>{value(metrics.vulnerable)}</dd></div>
          <div><dt>Secure</dt><dd>{value(metrics.secure)}</dd></div>
          <div><dt>Ambiguous</dt><dd>{value(metrics.ambiguous ?? 0)}</dd></div>
        </dl>
      </section>
      <section className="surface field-stack">
        <h2>Detection metrics</h2>
        <dl className="subscores">
          <div><dt>Case accuracy</dt><dd>{value(metrics.accuracy, 'percent')}</dd></div>
          <div><dt>Finding precision</dt><dd>{value(metrics.precision, 'percent')}</dd></div>
          <div><dt>Finding recall</dt><dd>{value(metrics.recall, 'percent')}</dd></div>
          <div><dt>Finding F1</dt><dd>{value(metrics.f1, 'percent')}</dd></div>
        </dl>
      </section>
      <section className="surface field-stack"><h2>By language</h2><Breakdown rows={snapshot.languages} /></section>
      <section className="surface field-stack"><details><summary>By vulnerability</summary>
        <Breakdown rows={snapshot.categories} byCategory />
      </details></section>
    </> : <Message>{loading ? 'Loading benchmark summary…' : 'No published run. Load a dashboard summary to see results.'}</Message>}
  </>
}
