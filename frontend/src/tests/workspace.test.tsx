import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, expect, test, vi } from 'vitest'
import App from '../App'
import { authStore } from '../api/client'
import { NoticeProvider } from '../hooks/notice'
import type { Review } from '../types/review'

const identifier = 'a16bc926-e2a9-47eb-891f-86b14b2bdbc3'
const session = { email: 'sample@example.com', access_token: 'test-only-access' }
const review: Review = {
  id: identifier, title: 'Example review', language: 'python', filename: 'source.py',
  status: 'completed', score: 99, highest_severity: 'low', code: 'x = 1', error: null,
  created_at: '2026-12-08T05:30:00Z',
  result: {
    findings: [{
      id: 'first', tool: 'ruff', rule_id: 'F841', title: 'Unused variable', category: 'style',
      description: 'Remove the unused local.', source: 'static_analysis', severity: 'low',
      confidence: null, line_start: 1, line_end: 1,
      suggested_fix: { before: 'x = 1', after: '', explanation: 'Remove the statement.' },
      verification: { status: 'resolved', detail: 'Static rescan completed.', new_findings: 0 },
    }],
    analyzers: [{ tool: 'ruff', status: 'completed' }], notes: [], ai_coverage: 'complete',
    provider: 'openai', explanation: 'Sets a variable.', performance: '', subscores: { style: 98 },
    test_framework: 'pytest', tests: [{ line_start: 1, line_end: 1, code: 'def test_value(): pass' }],
  },
}

function mount(path: string) {
  const cache = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={cache}>
    <MemoryRouter initialEntries={[path]}>
      <NoticeProvider><App /></NoticeProvider>
    </MemoryRouter>
  </QueryClientProvider>)
}

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

beforeEach(() => authStore.set(null))

test('the old benchmark route returns to the dashboard without a benchmark navigation link', async () => {
  vi.stubGlobal('fetch', vi.fn(async (path: string) => {
    if (path === '/api/auth/refresh') return json(session)
    if (path === '/api/dashboard') return json({ total: 0, average_score: null, trend: [], languages: {}, severity: {} })
    if (path === '/api/reviews?limit=5') return json({ items: [] })
    throw new Error('Unexpected request ' + path)
  }))
  mount('/benchmarks')
  expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect(screen.queryByRole('link', { name: 'Benchmarks' })).not.toBeInTheDocument()
})

test('registration opens the authenticated dashboard and reads owner data', async () => {
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
    switch (path) {
      case '/api/auth/refresh': return json({}, 401)
      case '/api/auth/register':
        expect(JSON.parse(init?.body as string)).toMatchObject({ email: session.email })
        return json(session, 201)
      case '/api/dashboard':
        expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer ' + session.access_token)
        return json({ total: 0, average_score: null, trend: [], languages: {}, severity: {} })
      case '/api/reviews?limit=5': return json({ items: [] })
      default: throw new Error('Unexpected request ' + path)
    }
  })
  vi.stubGlobal('fetch', fetcher)
  mount('/register')
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText('Email'), session.email)
  await user.type(screen.getByLabelText('Password'), 'keyboard input test')
  await user.click(screen.getByRole('button', { name: 'Create account' }))
  expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect(await screen.findByText('Total reviews')).toBeVisible()
})

test('uploads a source file and opens review findings and keyboard-accessible diff', async () => {
  const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === '/api/auth/refresh') return json(session)
    if (path === '/api/reviews/upload') {
      const body = init?.body as FormData
      expect(body.get('language')).toBe('python')
      expect((body.get('file') as File).name).toBe('source.py')
      return json(review, 202)
    }
    if (path === '/api/reviews/' + identifier || path === '/api/reviews/' + identifier + '/status') {
      return json(review)
    }
    throw new Error('Unexpected request ' + path)
  })
  vi.stubGlobal('fetch', fetcher)
  mount('/reviews/new')
  const user = userEvent.setup()
  await user.click(await screen.findByLabelText('Upload file'))
  await user.upload(screen.getByLabelText('Source file', { exact: false }),
    new File(['x = 1'], 'source.py', { type: 'text/plain' }))
  await user.click(screen.getByRole('button', { name: 'Start review' }))
  expect(await screen.findByText('Tool-backed · ruff')).toBeVisible()
  await user.click(screen.getByRole('tab', { name: 'Security' }))
  await user.keyboard('{ArrowRight}')
  expect(screen.getByRole('tab', { name: 'Fixes & Diff' })).toHaveAttribute('aria-selected', 'true')
  expect(screen.getByLabelText('Before')).toHaveTextContent('x = 1')
  await user.keyboard('{End}')
  expect(screen.getByRole('button', { name: 'Download tests' })).toBeVisible()
})

test('polls review metadata before loading the finished review', async () => {
  let statusRequests = 0
  let detailRequests = 0
  const fetcher = vi.fn(async (path: string) => {
    if (path === '/api/auth/refresh') return json(session)
    if (path === '/api/reviews/' + identifier + '/status') {
      statusRequests += 1
      const { id, title, filename, language, created_at, highest_severity, score } = review
      return json({ id, title, filename, language, created_at, highest_severity, score,
        status: statusRequests === 1 ? 'queued' : 'completed' })
    }
    if (path === '/api/reviews/' + identifier) {
      detailRequests += 1
      expect(statusRequests).toBe(2)
      return json(review)
    }
    throw new Error('Unexpected request ' + path)
  })
  vi.stubGlobal('fetch', fetcher)
  mount('/reviews/' + identifier)
  expect(await screen.findByText(/Review queued/)).toBeVisible()
  expect(detailRequests).toBe(0)
  expect(await screen.findByText('Tool-backed · ruff')).toBeVisible()
  expect(statusRequests).toBe(2)
  expect(detailRequests).toBe(1)
})

test('security tab displays trace evidence, deductions, and unavailable provider state', async () => {
  if (!review.result) throw new Error('Fixture must have a review result')
  const finding = {
    ...review.result.findings[0], category: 'security' as const, tool: 'python-flow', severity: 'high' as const,
    security: {
      status: 'traced' as const, cwe: 'CWE-22', owasp: 'A01:2021',
      impact: 'A file could be read outside the expected directory.',
      preconditions: 'The path is caller-controlled.', remediation: 'Use a server-owned identifier.',
      steps: [{ line: 3, kind: 'source', label: 'Request input' }],
    },
  }
  const traced: Review = { ...review, result: {
    ...review.result, findings: [finding], ai_coverage: 'not_configured', ai_reviewed_chunks: 0,
    security_counts: { traced: 1 },
    security_coverage: {
      status: 'incomplete', findings: 1, engines: [{
        tool: 'python-flow', status: 'completed', configured_rules: 'Local Python analysis',
        checks_run: ['PY-LOCAL-SINK-DISPATCH'], diagnostic_rules: ['flow-path'],
      }],
      unsupported_checks: ['Cross-file and runtime data flow'],
      limitations: 'Runtime reachability requires manual review.',
    },
    scoring: {
      version: 3, penalties: { security: 100 }, unassessed: ['performance'], duplicates_merged: 2,
      assessed_categories: ['security'], total_categories: 5, status: 'provisional',
    },
    subscores: { security: 0 },
  } }
  vi.stubGlobal('fetch', vi.fn(async (path: string) => {
    if (path === '/api/auth/refresh') return json(session)
    if (path === '/api/reviews/' + identifier || path === '/api/reviews/' + identifier + '/status') return json(traced)
    throw new Error('Unexpected request ' + path)
  }))
  mount('/reviews/' + identifier)
  const user = userEvent.setup()
  await user.click(await screen.findByRole('tab', { name: 'Security' }))
  expect(screen.getByText('Source-to-sink trace')).toBeVisible()
  expect(screen.getByText('CWE-22')).toBeVisible()
  expect(screen.getByText(/100 deduction points/)).toBeVisible()
  expect(screen.getByText(/configuration needed/)).toBeVisible()
  expect(screen.getByText('Security scan incomplete')).toBeVisible()
  expect(screen.getByText(/Overall score uses 1 of 5 categories \(provisional\)/)).toBeVisible()
  await user.click(screen.getByText('Scanner checks and coverage limits'))
  expect(screen.getByText(/Checks dispatched: PY-LOCAL-SINK-DISPATCH/)).toBeVisible()
  expect(screen.getByText(/Unsupported checks: Cross-file and runtime data flow/)).toBeVisible()
  expect(screen.getByText('Use a server-owned identifier.')).toBeVisible()
})
