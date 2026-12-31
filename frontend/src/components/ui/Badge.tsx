import type { HTMLAttributes } from 'react'
import { AlertTriangle, FlaskConical } from 'lucide-react'
import { cn, confidenceLabel, severityColor } from '../../lib/utils'

export function Badge({ className, ...props }: HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        'border-border bg-surface-2 text-text-secondary',
        className,
      )}
      {...props}
    />
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge className={severityColor(severity)}>{severity}</Badge>
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const tone =
    confidence === 'confirmed_vulnerability'
      ? 'text-critical border-critical/40 bg-critical/10'
      : confidence === 'suspected_weakness'
        ? 'text-high border-high/40 bg-high/10'
        : 'text-text-secondary border-border bg-surface-2'
  return <Badge className={tone}>{confidenceLabel(confidence)}</Badge>
}

const OUTCOME_LABELS: Record<string, string> = {
  pending: 'Pending',
  running: 'Running',
  passed: 'Passed',
  vulnerable: 'Vulnerable — confirmed',
  requires_review: 'Requires review',
  error: 'Error',
  blocked: 'Blocked',
  cancelled: 'Cancelled',
}

export function OutcomeBadge({ outcome }: { outcome: string }) {
  const tone =
    outcome === 'vulnerable'
      ? 'text-critical border-critical/40 bg-critical/10'
      : outcome === 'requires_review'
        ? 'text-high border-high/40 bg-high/10'
        : outcome === 'passed'
          ? 'text-ok border-ok/40 bg-ok/10'
          : outcome === 'error' || outcome === 'blocked'
            ? 'text-text-muted border-border bg-surface-2'
            : 'text-text-secondary border-border bg-surface-2'
  return <Badge className={tone}>{OUTCOME_LABELS[outcome] ?? outcome}</Badge>
}

export function SimulatedBadge({ label = 'Simulated' }: { label?: string }) {
  return (
    <Badge className="border-accent-violet/40 bg-accent-violet/10 text-accent-violet">
      <FlaskConical size={12} />
      {label}
    </Badge>
  )
}

export function HypothesisBadge() {
  return (
    <Badge className="border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan">
      <AlertTriangle size={12} />
      Hypothesis — not confirmed
    </Badge>
  )
}
