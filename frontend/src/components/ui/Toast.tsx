import { TriangleAlert, X } from 'lucide-react'
import { useEffect, useState } from 'react'

interface ToastItem {
  id: number
  message: string
}

let nextId = 1
let listeners: Array<(items: ToastItem[]) => void> = []
let items: ToastItem[] = []

function emit() {
  listeners.forEach((l) => l(items))
}

export function showToast(message: string) {
  const item = { id: nextId++, message }
  items = [...items, item]
  emit()
  setTimeout(() => {
    items = items.filter((i) => i.id !== item.id)
    emit()
  }, 6000)
}

export function ToastHost() {
  const [toasts, setToasts] = useState<ToastItem[]>(items)

  useEffect(() => {
    listeners.push(setToasts)
    return () => {
      listeners = listeners.filter((l) => l !== setToasts)
    }
  }, [])

  if (toasts.length === 0) return null

  return (
    <div className="pointer-events-none fixed inset-x-0 bottom-4 z-50 flex flex-col items-center gap-2 px-4">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="pointer-events-auto flex max-w-md items-start gap-2 rounded-xl border border-critical/30 bg-surface-1 px-4 py-3 text-sm text-text-secondary shadow-lg"
        >
          <TriangleAlert className="mt-0.5 shrink-0 text-critical" size={16} />
          <p className="flex-1">{t.message}</p>
          <button
            onClick={() => {
              items = items.filter((i) => i.id !== t.id)
              emit()
            }}
            className="shrink-0 text-text-muted hover:text-text-primary"
            aria-label="Dismiss"
          >
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  )
}
