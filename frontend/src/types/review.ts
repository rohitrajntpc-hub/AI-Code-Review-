export const languages = [['python', 'Python'], ['c', 'C'], ['cpp', 'C++'], ['java', 'Java'], ['javascript', 'JavaScript']] as const
export const severities = ['critical', 'high', 'medium', 'low', 'info'] as const

export type Language = typeof languages[number][0]
export type Severity = typeof severities[number]
export type ReportFormat = 'json' | 'md' | 'pdf'
export type Session = { access_token: string; email: string }
export type Account = { id: string; email: string; created_at: string }
export type Finding = {
  id: string
  source: 'static_analysis' | 'ai'
  tool: string
  rule_id: string
  category: 'bug' | 'security' | 'performance' | 'style' | 'maintainability'
  severity: Severity
  confidence: number | null
  title: string
  description: string
  line_start: number
  line_end: number
  filename?: string | null
  snippet?: string | null
  corroborated_by?: string[]
  corroborating_rules?: string[]
  security?: {
    status: 'traced' | 'potential' | 'pattern'
    reachability?: 'from_main' | 'not_seen_from_main' | 'unknown' | null
    confidence_basis?: string | null
    cwe: string | null
    owasp: string | null
    impact: string
    preconditions: string
    remediation: string
    safe_example?: string | null
    steps: { line: number; kind: string; label: string }[]
  } | null
  suggested_fix: { before: string; after: string; explanation: string } | null
  verification: { status: string; detail: string; new_findings: number; syntax?: string } | null
}
export type Summary = {
  id: string
  title: string
  filename: string
  language: Language
  status: 'queued' | 'running' | 'completed' | 'failed'
  score: number | null
  created_at: string
  highest_severity: Severity | null
}
export type Review = Summary & {
  code: string
  error: string | null
  result: {
    findings: Finding[]
    analyzers: { tool: string; status: 'completed' | 'unavailable' | 'failed' }[]
    notes: string[]
    ai_coverage: 'disabled' | 'not_configured' | 'not_reviewed' | 'failed' | 'complete' | 'partial'
    ai_reviewed_chunks?: number
    security_counts?: Partial<Record<'traced' | 'potential' | 'pattern', number>>
    analysis_language?: string
    security_coverage?: {
      status: 'complete_with_findings' | 'complete_no_findings' | 'incomplete' | 'unavailable'
      findings: number
      engines: { tool: string; status: string; configured_rules: string; checks_run?: string[] | null; diagnostic_rules?: string[] | null }[]
      unsupported_checks?: string[]
      limitations: string
    }
    scoring?: {
      version: number; penalties: Record<string, number>; unassessed: string[]; duplicates_merged: number
      assessed_categories?: string[]; total_categories?: number; status?: 'provisional' | 'scoped' | 'assessed'
    }
    provider: string
    explanation: string
    performance: string
    subscores: Record<string, number>
    test_framework: string
    tests: { line_start: number; line_end: number; code: string }[]
  } | null
}
export type DashboardData = {
  total: number
  average_score: number | null
  languages: Partial<Record<Language, number>>
  severity: Partial<Record<Severity, number>>
  trend: { date: string; score: number }[]
}
