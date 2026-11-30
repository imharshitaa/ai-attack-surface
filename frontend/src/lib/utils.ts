import { type ClassValue, clsx } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function relativeTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000)
  if (seconds < 60) return 'just now'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  const days = Math.floor(hours / 24)
  return `${days}d ago`
}

export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational'] as const

export function severityColor(severity: string): string {
  switch (severity) {
    case 'Critical':
      return 'text-critical border-critical/40 bg-critical/10'
    case 'High':
      return 'text-high border-high/40 bg-high/10'
    case 'Medium':
      return 'text-medium border-medium/40 bg-medium/10'
    case 'Low':
      return 'text-low border-low/40 bg-low/10'
    default:
      return 'text-text-secondary border-border bg-surface-2'
  }
}

export function confidenceLabel(confidence: string): string {
  switch (confidence) {
    case 'confirmed_vulnerability':
      return 'Confirmed Vulnerability'
    case 'suspected_weakness':
      return 'Suspected Weakness'
    case 'observed_exposure':
      return 'Observed Exposure'
    default:
      return confidence
  }
}
