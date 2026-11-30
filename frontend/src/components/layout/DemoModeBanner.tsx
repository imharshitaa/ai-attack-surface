import { Info } from 'lucide-react'

export function DemoModeBanner() {
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-accent-violet/30 bg-accent-violet/10 px-4 py-3 text-xs text-text-secondary">
      <Info className="mt-0.5 shrink-0 text-accent-violet" size={16} />
      <p>
        <span className="font-semibold text-accent-violet">Static portfolio demo</span> — no AIvector backend is
        connected. All data shown is illustrative and labeled <span className="font-medium">Simulated</span>. Actions
        that require the live backend (running scans, red-team campaigns, AI Copilot chat, remediation updates, live
        report export) are disabled here; run AIvector locally or via Docker Compose for the full experience.
      </p>
    </div>
  )
}
