import { cn } from '../../lib/utils'

type DiffLineKind = 'add' | 'remove' | 'context' | 'hunk' | 'meta'

interface DiffLine {
  kind: DiffLineKind
  text: string
}

function parseDiff(diff: string): DiffLine[] {
  if (!diff.trim()) return []
  return diff.split('\n').map((line) => {
    if (line.startsWith('+++') || line.startsWith('---')) return { kind: 'meta', text: line }
    if (line.startsWith('@@')) return { kind: 'hunk', text: line }
    if (line.startsWith('+')) return { kind: 'add', text: line }
    if (line.startsWith('-')) return { kind: 'remove', text: line }
    return { kind: 'context', text: line }
  })
}

const LINE_STYLES: Record<DiffLineKind, string> = {
  add: 'bg-ok/10 text-ok border-l-2 border-ok/60',
  remove: 'bg-critical/10 text-critical border-l-2 border-critical/60',
  hunk: 'bg-accent-cyan/10 text-accent-cyan border-l-2 border-accent-cyan/60',
  meta: 'text-text-muted border-l-2 border-transparent',
  context: 'text-text-secondary border-l-2 border-transparent',
}

export function DiffViewer({ diff }: { diff: string }) {
  const lines = parseDiff(diff)

  if (lines.length === 0) {
    return <p className="py-6 text-center text-xs text-text-muted">No patch diff available yet.</p>
  }

  return (
    <pre className="scrollbar-none overflow-x-auto rounded-lg border border-border bg-surface-2/60 text-xs leading-relaxed">
      <code>
        {lines.map((line, i) => (
          <div key={i} className={cn('whitespace-pre px-3 py-0.5 font-mono', LINE_STYLES[line.kind])}>
            {line.text || ' '}
          </div>
        ))}
      </code>
    </pre>
  )
}
