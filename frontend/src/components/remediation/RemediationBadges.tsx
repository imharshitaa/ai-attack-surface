import { Badge } from '../ui/Badge'
import { cn } from '../../lib/utils'

const STATUS_TONE: Record<string, string> = {
  queued: 'border-border bg-surface-2 text-text-secondary',
  triaged: 'border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan',
  analyzed: 'border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan',
  patch_generated: 'border-accent-violet/40 bg-accent-violet/10 text-accent-violet',
  validated: 'border-ok/40 bg-ok/10 text-ok',
  pr_open: 'border-medium/40 bg-medium/10 text-medium',
  verified: 'border-ok/40 bg-ok/10 text-ok',
  failed: 'border-critical/40 bg-critical/10 text-critical',
  rejected: 'border-critical/40 bg-critical/10 text-critical',
}

export function JobStatusBadge({ status }: { status: string }) {
  return <Badge className={STATUS_TONE[status] ?? ''}>{status.replace(/_/g, ' ')}</Badge>
}

export function ValidationStatusBadge({ status }: { status: string }) {
  const tone =
    status === 'passed'
      ? 'border-ok/40 bg-ok/10 text-ok'
      : status === 'failed'
        ? 'border-critical/40 bg-critical/10 text-critical'
        : 'border-border bg-surface-2 text-text-secondary'
  return <Badge className={tone}>{status}</Badge>
}

export function PatchConfidenceBadge({ confidence, isFallback }: { confidence: number; isFallback: boolean }) {
  if (isFallback) {
    return <Badge className="border-accent-violet/40 bg-accent-violet/10 text-accent-violet">Fallback template — not AI-generated</Badge>
  }
  const pct = Math.round(confidence * 100)
  const tone = pct >= 75 ? 'border-ok/40 bg-ok/10 text-ok' : pct >= 40 ? 'border-medium/40 bg-medium/10 text-medium' : 'border-critical/40 bg-critical/10 text-critical'
  return <Badge className={cn(tone)}>AI confidence {pct}%</Badge>
}
