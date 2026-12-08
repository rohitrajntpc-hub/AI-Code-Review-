import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, download, downloadReport } from '../api/client'
import { Diff } from '../components/Diff'
import { Heading, Message, SeverityBadge, StatusBadge } from '../components/ui'
import { useNotice } from '../hooks/notice'
import { errorMessage, formatDate, languageName } from '../lib/format'
import type { Finding, ReportFormat, Review, Summary } from '../types/review'

const tabs = ['Findings', 'Explanation', 'Performance', 'Security', 'Fixes & Diff', 'Tests'] as const
type Tab = typeof tabs[number]
const testNames = { python: 'test_review.py', c: 'review_test.c', java: 'ReviewTest.java', javascript: 'review.test.js', cpp: 'review_test.cpp' }
const aiCoverage = {
  disabled: 'disabled', not_configured: 'configuration needed', not_reviewed: 'no chunks reviewed',
  failed: 'provider failed', complete: 'complete', partial: 'partial',
}
const securityCoverage = {
  complete_with_findings: 'Configured security checks completed with findings',
  complete_no_findings: 'No findings in configured security checks',
  incomplete: 'Security scan incomplete',
  unavailable: 'Security scanner unavailable',
}

function FindingList({ findings }: { findings: Finding[] }) {
  if (!findings.length) return <Message>No findings to display.</Message>
  return <div className="findings">
    {findings.map(item => <article className="finding" key={item.id}>
      <div className="chip-row">
        <SeverityBadge severity={item.severity} />
        <span className={'badge ' + (item.source === 'ai' ? 'ai' : 'tool')}>
          {item.source === 'ai' ? 'AI suggestion' : 'Tool-backed'} · {item.tool}</span>
        <span className="muted">{item.filename && item.filename + ' · '}Lines {item.line_start}–{item.line_end}</span>
      </div>
      <h3>{item.title}</h3><p>{item.description}</p>
      <small>{item.rule_id} · {item.category}{item.confidence !== null ? ' · ' + Math.round(item.confidence * 100) + '% confidence' : ''}</small>
      {item.security && <div className="field-stack">
        <div className="chip-row">
          <span className="badge">{{ traced: 'Source-to-sink trace', potential: 'Potential risk', pattern: 'Pattern only' }[item.security.status]}</span>
          {item.security.cwe && <span className="badge">{item.security.cwe}</span>}
          {item.security.owasp && <span className="badge">OWASP {item.security.owasp}</span>}
        </div>
        {item.security.steps.length > 0 && <ol className="evidence-list">
          {item.security.steps.map(({ line, kind, label }, index) =>
            <li key={index}>{label} · line {line} · {kind}</li>)}
        </ol>}
        {item.security.impact && <p><strong>Impact.</strong> {item.security.impact}</p>}
        {item.security.preconditions && <p><strong>Preconditions.</strong> {item.security.preconditions}</p>}
        {item.security.remediation && <p><strong>Remediation.</strong> {item.security.remediation}</p>}
        {item.security.safe_example && <pre aria-label="Safer example">{item.security.safe_example}</pre>}
      </div>}
      {item.snippet && <pre aria-label="Source excerpt">{item.snippet}</pre>}
      {item.security?.confidence_basis && <p className="muted">{item.security.confidence_basis}</p>}
      {item.security?.reachability && <p className="muted">{{ from_main: 'Direct call path from main',
        not_seen_from_main: 'No direct call path from main found', unknown: 'Entry-point reachability unknown',
      }[item.security.reachability]}</p>}
      {!!(item.corroborating_rules ?? item.corroborated_by)?.length &&
        <small>Also reported by {(item.corroborating_rules ?? item.corroborated_by)?.join(', ')}.</small>}
      {item.source === 'ai' && <small>Verify before applying.</small>}
    </article>)}
  </div>
}

export default function ReviewDetail() {
  const { identifier = '' } = useParams()
  const path = '/reviews/' + encodeURIComponent(identifier)
  const navigate = useNavigate()
  const cache = useQueryClient()
  const notify = useNotice()
  const dialog = useRef<HTMLDialogElement>(null)
  const [tab, setTab] = useState<Tab>('Findings')
  const [exportError, setExportError] = useState('')
  const [exporting, setExporting] = useState<ReportFormat | null>(null)
  const [sourceRequested, setSourceRequested] = useState(false)
  const status = useQuery({
    queryKey: ['review-status', identifier],
    queryFn: ({ signal }) => api<Summary>(path + '/status', { signal }),
    refetchInterval: ({ state }) => state.data?.status === 'queued' || state.data?.status === 'running'
      ? 2000 : false,
    refetchOnWindowFocus: ({ state }) => state.data?.status === 'queued' || state.data?.status === 'running',
  })
  const terminal = status.data?.status === 'completed' || status.data?.status === 'failed'
  const review = useQuery({
    queryKey: ['review', identifier, terminal ? 'final' : 'submitted'],
    queryFn: ({ signal }) => api<Review>(path, { signal }),
    enabled: terminal || sourceRequested,
    staleTime: Infinity,
  })
  useEffect(() => {
    if (terminal) {
      for (const key of ['history', 'recent', 'dashboard']) void cache.invalidateQueries({ queryKey: [key] })
    }
  }, [cache, identifier, terminal])
  const deletion = useMutation({
    mutationFn: () => api<void>(path, { method: 'DELETE' }),
    onSuccess: () => {
      for (const key of ['history', 'recent', 'dashboard']) void cache.invalidateQueries({ queryKey: [key] })
      notify('Review deleted.')
      navigate('/history')
    },
  })

  function tabKeys(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const next = event.key === 'ArrowRight' ? (index + 1) % tabs.length
      : event.key === 'ArrowLeft' ? (index + tabs.length - 1) % tabs.length
        : event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : -1
    if (next >= 0) {
      event.preventDefault()
      setTab(tabs[next])
      document.getElementById('review-tab-' + next)?.focus()
    }
  }

  async function exportFile(format: ReportFormat) {
    setExportError('')
    setExporting(format)
    try {
      await downloadReport(identifier, format)
    } catch (failure) {
      setExportError(errorMessage(failure))
    } finally {
      setExporting(null)
    }
  }

  if (!status.data) return status.isError
    ? <Message error>{errorMessage(status.error)} <Link to="/history">Back to history</Link></Message>
    : <Message>Loading review…</Message>
  const data = status.data
  const result = review.data?.result
  const selected = tabs.indexOf(tab)
  return <>
    <div className="breadcrumbs"><Link to="/history">Review history</Link> <span aria-hidden="true">/</span> {data.filename}</div>
    <Heading title={data.title} description={languageName(data.language) + ' · ' + formatDate(data.created_at)}
      action={<button className="button danger" onClick={() => { deletion.reset(); dialog.current?.showModal() }}>Delete review</button>} />
    <section className="surface review-summary">
      <div><StatusBadge status={data.status} />
        {data.score === null ? <span className="muted">Quality score unavailable</span>
          : <strong className="score" aria-label={'Quality score ' + data.score + ' out of 100'}>{data.score}/100 <small>quality score</small></strong>}
      </div>
      {result && <div className="chip-row" aria-label="Report downloads">
        {(['md', 'pdf', 'json'] as const).map(format => <button key={format} className="button"
          disabled={exporting !== null} onClick={() => void exportFile(format)}>
          {exporting === format ? 'Downloading…' : 'Download ' + (format === 'md' ? 'Markdown' : format.toUpperCase())}
        </button>)}
      </div>}
    </section>
    {exportError && <Message error>{exportError}</Message>}
    {status.isError && <Message error>{errorMessage(status.error)} <button className="button"
      onClick={() => void status.refetch()}>Retry status check</button></Message>}
    {terminal && review.isPending && <Message>Loading review results…</Message>}
    {review.isError && <Message error>{errorMessage(review.error)} <button className="button"
      onClick={() => void review.refetch()}>Retry results</button></Message>}
    {data.status === 'queued' && <Message>Review queued. This page checks for updates automatically.</Message>}
    {data.status === 'running' && <Message>Review in progress. This page checks for updates automatically.</Message>}
    {data.status === 'failed' && <Message error>{review.data?.error ?? 'Review failed.'} <Link to="/reviews/new">Start a new review</Link></Message>}
    {result && <>
      <section className="surface coverage">
        <h2>Analysis coverage</h2>
        <div className="chip-row">
          {result.analyzers.map(state => <span key={state.tool} className="badge tool">{state.tool} · {state.status}</span>)}
          <span className="badge ai">AI · {result.ai_coverage === 'disabled' ? '' : result.provider + ' · '}{aiCoverage[result.ai_coverage]}</span>
        </div>
        {result.ai_reviewed_chunks !== undefined && <p className="muted">{result.ai_reviewed_chunks} validated AI chunks</p>}
        {result.notes.map((note, index) => <p key={index} className="muted">{note}</p>)}
        {result.security_coverage && <div className="field-stack">
          <p><strong>{securityCoverage[result.security_coverage.status]}</strong></p>
          <p className="muted">{result.security_coverage.limitations}</p>
          <details><summary>Scanner checks and coverage limits</summary><ul>
            {result.security_coverage.engines.map(engine =>
              <li key={engine.tool}>{engine.tool} · {engine.status} · {engine.configured_rules}
                {engine.checks_run != null && <p>Checks dispatched: {engine.checks_run.join(', ') || 'None'}</p>}
                {engine.checks_run == null && engine.status === 'completed' &&
                  <p>This scanner does not report individual rule execution.</p>}
                {engine.diagnostic_rules != null && <p>Diagnostic rules: {engine.diagnostic_rules.join(', ') || 'None'}</p>}
              </li>)}
          </ul>
          {!!result.security_coverage.unsupported_checks?.length &&
            <p>Unsupported checks: {result.security_coverage.unsupported_checks.join('. ')}.</p>}
          </details>
        </div>}
        {!result.security_coverage && <p className="muted">Historical review. Submit the source again for current security coverage.</p>}
        {Object.keys(result.subscores).length > 0 && <dl className="subscores">
          {Object.entries(result.subscores).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}/100</dd></div>)}
        </dl>}
        {result.scoring && <p className="muted">
          {result.scoring.assessed_categories && 'Overall score uses ' + result.scoring.assessed_categories.length +
            ' of ' + result.scoring.total_categories + ' categories (' + result.scoring.status + '). '}
          {result.scoring.unassessed.length > 0 && 'Unassessed: ' + result.scoring.unassessed.join(', ') + '. '}
          {result.scoring.duplicates_merged > 0 && result.scoring.duplicates_merged + ' duplicates merged. '}
          {Object.entries(result.scoring.penalties).filter(([, points]) => points >= 100).map(([category, points]) =>
            <span key={category}>{category} reached 0 after {points} deduction points. </span>)}
        </p>}
      </section>
      <section className="surface review-tabs">
        <div className="tab-list" role="tablist" aria-label="Review results">
          {tabs.map((value, index) => <button id={'review-tab-' + index} key={value} type="button" role="tab"
            aria-selected={tab === value} aria-controls="review-panel" tabIndex={tab === value ? 0 : -1}
            onClick={() => setTab(value)} onKeyDown={event => tabKeys(event, index)}>{value}</button>)}
        </div>
        <div id="review-panel" role="tabpanel" aria-labelledby={'review-tab-' + selected} tabIndex={0}>
          {tab === 'Findings' && <FindingList findings={result.findings} />}
          {tab === 'Explanation' && (result.explanation
            ? <p className="prose-text">{result.explanation}</p> : <Message>No AI explanation is available.</Message>)}
          {tab === 'Performance' && <>
            {result.performance && <p className="prose-text">{result.performance}</p>}
            <FindingList findings={result.findings.filter(item => item.category === 'performance')} />
          </>}
          {tab === 'Security' && <>
            {result.security_counts && <p className="muted">{result.security_counts.traced ?? 0} traced · {result.security_counts.potential ?? 0} potential · {result.security_counts.pattern ?? 0} pattern only</p>}
            <FindingList findings={result.findings.filter(item => item.category === 'security')} />
          </>}
          {tab === 'Fixes & Diff' && (result.findings.some(item => item.suggested_fix)
            ? result.findings.map(item => item.suggested_fix && <article className="finding" key={item.id}>
              <div className="chip-row"><span className="badge ai">AI-suggested fix</span>
                <span className="muted">Verify before applying</span></div>
              <h3>{item.title}</h3><p>{item.suggested_fix.explanation}</p>
              {item.verification && <p>Static verification · <strong>{item.verification.status}</strong>
                {' · '}{item.verification.new_findings} new findings. {item.verification.detail}</p>}
              {item.verification?.syntax && <small>Syntax check: {item.verification.syntax}. Submitted tests were not executed.</small>}
              <Diff before={item.suggested_fix.before} after={item.suggested_fix.after} />
            </article>) : <Message>No fixes were proposed for this review.</Message>)}
          {tab === 'Tests' && (result.tests.length ? result.tests.map(test => <article className="finding" key={test.line_start}>
            <div className="section-head"><h3>{result.test_framework} · lines {test.line_start}–{test.line_end}</h3>
              <button className="button" onClick={() => download(new Blob([test.code], { type: 'text/plain' }), testNames[data.language])}>Download tests</button></div>
            <p>AI-generated source. Verify before use.</p><pre>{test.code}</pre>
          </article>) : <Message>No generated tests are available.</Message>)}
        </div>
      </section>
    </>}
    <details className="surface" onToggle={event => {
      if (event.currentTarget.open) setSourceRequested(true)
    }}>
      <summary>Submitted source</summary>
      {review.data ? <pre>{review.data.code}</pre> : !review.isError && <p>Loading source…</p>}
    </details>
    <dialog ref={dialog} aria-labelledby="delete-title" onCancel={event => {
      if (deletion.isPending) event.preventDefault()
    }}>
      <h2 id="delete-title">Delete this review?</h2>
      <p>This permanently removes the source, findings, and reports for this review.</p>
      {deletion.isError && <Message error>{errorMessage(deletion.error)}</Message>}
      <div className="chip-row">
        <button className="button" autoFocus disabled={deletion.isPending} onClick={() => dialog.current?.close()}>Cancel</button>
        <button className="button danger" disabled={deletion.isPending} onClick={() => deletion.mutate()}>
          {deletion.isPending ? 'Deleting…' : 'Delete permanently'}
        </button>
      </div>
    </dialog>
  </>
}
