import type { LucideIcon } from 'lucide-react'
import { Inbox, Loader2, TriangleAlert } from 'lucide-react'

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-16 text-text-muted">
      <Loader2 className="animate-spin text-accent-violet" size={28} />
      <p className="text-sm">{label}</p>
    </div>
  )
}

export function ErrorState({ message }: { message: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-critical/30 bg-critical/5 py-16 text-center">
      <TriangleAlert className="text-critical" size={28} />
      <p className="max-w-md text-sm text-text-secondary">{message}</p>
    </div>
  )
}

export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  action,
}: {
  icon?: LucideIcon
  title: string
  description?: string
  action?: React.ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-border bg-surface-1/40 py-16 text-center">
      <Icon className="text-text-muted" size={28} />
      <div className="space-y-1">
        <p className="text-sm font-medium text-text-primary">{title}</p>
        {description && <p className="max-w-md text-xs text-text-muted">{description}</p>}
      </div>
      {action}
    </div>
  )
}
