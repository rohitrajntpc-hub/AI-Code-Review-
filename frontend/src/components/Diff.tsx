import { diffLines } from 'diff'

export function Diff({ before, after }: { before: string; after: string }) {
  const parts = diffLines(before, after)
  return <div className="diff-grid">
    <div><h4>Before</h4><pre aria-label="Before">{parts.filter(part => !part.added).map((part, index) =>
      <span key={index} className={part.removed ? 'removed' : undefined}>{part.value}</span>)}</pre></div>
    <div><h4>After</h4><pre aria-label="After">{parts.filter(part => !part.removed).map((part, index) =>
      <span key={index} className={part.added ? 'added' : undefined}>{part.value}</span>)}</pre></div>
  </div>
}
