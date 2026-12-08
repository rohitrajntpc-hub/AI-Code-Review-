import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { join, extname } from 'node:path'
import { scan } from './javascript-security.mjs'

const [root, rawVariants = '720', rawRepeats = '256'] = process.argv.slice(2)
const variants = Number(rawVariants), repeats = Number(rawRepeats)
const cases = []
for (const label of ['vulnerable', 'secure']) {
  for (const filename of readdirSync(join(root, label)).sort()) {
    if (!['.js', '.jsx'].includes(extname(filename))) continue
    cases.push({ label, filename, body: readFileSync(join(root, label, filename), 'utf8') })
  }
}

function verify(source, fixture, result) {
  const analysis = scan(source, extname(fixture.filename))
  if (!analysis.syntax_valid || analysis.limited) throw new Error('Invalid benchmark source: ' + fixture.filename)
  const actual = analysis.findings.map(item => item.rule_id + ':' + item.line_start).sort()
  const expected = source.split('\n').flatMap((line, index) =>
    [...line.matchAll(/EXPECT:\s+(JS-[A-Z-]+)/g)].map(match => match[1] + ':' + (index + 1)))
  if (fixture.label === 'vulnerable' && !expected.length) throw new Error('Missing expected label')
  for (const key of new Set([...expected, ...actual])) {
    const want = expected.filter(item => item === key).length
    const have = actual.filter(item => item === key).length
    result.tp += Math.min(want, have)
    result.fp += Math.max(0, have - want)
    result.fn += Math.max(0, want - have)
  }
  if (actual.join() !== expected.sort().join() && result.mismatches.length < 12) {
    result.mismatches.push({ name: fixture.filename, label: fixture.label, expected, actual })
  }
  return actual.join()
}

function variant(fixture, index) {
  if (!index) return fixture.body
  const ordinal = Math.floor(index / 4)
  const identity = 'const benchmarkVariant' + ordinal + ' = ' + ordinal + ';'
  return [
    identity + '\n' + fixture.body,
    '\n' + identity + '\n' + fixture.body,
    fixture.body + '\n' + identity + '\n',
    identity + '\n/* parser layout variation */\n' + fixture.body,
  ][index % 4]
}

const result = { cases: 0, risky: 0, clean: 0, unique: 0, repeats, tp: 0, fp: 0, fn: 0, mismatches: [] }
const unique = new Set()
for (const fixture of cases) {
  for (let index = 0; index < variants; index++) {
    const source = variant(fixture, index)
    verify(source, fixture, result)
    unique.add(createHash('sha256').update(source).digest('hex'))
    result.cases++
    result[fixture.label === 'vulnerable' ? 'risky' : 'clean']++
  }
}
for (let index = 0; index < repeats; index++) {
  const fixture = cases[index % cases.length]
  const scratch = { tp: 0, fp: 0, fn: 0, mismatches: [] }
  if (verify(fixture.body, fixture, scratch) !== verify(fixture.body, fixture, scratch)) throw new Error('Unstable findings')
}
result.unique = unique.size
process.stdout.write(JSON.stringify(result) + '\n')
