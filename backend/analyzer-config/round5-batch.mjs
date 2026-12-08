import { createInterface } from 'node:readline'
import { scan } from './javascript-security.mjs'

// JSON lines carry source text to the existing analyzer. No source is executed.
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  const request = JSON.parse(line)
  const start = Date.now()
  try {
    const result = scan(request.source, '.mjs')
    process.stdout.write(JSON.stringify({
      id: request.id, findings: result.findings, checks: result.checks_run,
      error: !result.syntax_valid ? 'syntax_error' : result.limited ? 'analysis_limit' : null,
      elapsed_ms: Date.now() - start, rss: process.memoryUsage.rss(), cpu: process.cpuUsage(),
    }) + '\n')
  } catch (error) {
    process.stdout.write(JSON.stringify({ id: request.id, error: error.name }) + '\n')
  }
}
