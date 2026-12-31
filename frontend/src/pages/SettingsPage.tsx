import { CheckCircle2, Info, ShieldAlert, XCircle } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { api } from '../lib/api'

function InfoRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between border-b border-border-soft py-2 text-sm last:border-0">
      <span className="text-text-muted">{label}</span>
      <span className="text-text-primary">{value}</span>
    </div>
  )
}

export function SettingsPage() {
  const { data: health, isError } = useQuery({ queryKey: ['health'], queryFn: api.health, retry: 1 })

  return (
    <div className="space-y-5">
      <PageHeader title="Settings" description="Read-only platform configuration and safety posture. No controls here alter data silently or fake functionality that isn't implemented." />

      <Card>
        <CardHeader>
          <CardTitle>System Status</CardTitle>
        </CardHeader>
        <CardContent>
          <InfoRow
            label="Backend API"
            value={
              isError ? (
                <Badge className="border-critical/40 bg-critical/10 text-critical">
                  <XCircle size={12} /> Unreachable
                </Badge>
              ) : (
                <Badge className="border-ok/40 bg-ok/10 text-ok">
                  <CheckCircle2 size={12} /> {health?.status ?? 'checking…'}
                </Badge>
              )
            }
          />
          <InfoRow label="Service" value={health?.service ?? '—'} />
          <InfoRow label="Database" value="SQLite (reconx.db), Postgres-compatible via DATABASE_URL" />
          <InfoRow label="AI Copilot provider" value="Anthropic API if ANTHROPIC_API_KEY is set server-side, else deterministic rule-based fallback" />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            <span className="flex items-center gap-2">
              <ShieldAlert size={15} className="text-high" /> Safety Guarantees
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm text-text-secondary">
          <p>• Discovery findings are never auto-promoted to "confirmed vulnerability" — only explicit triage can set that confidence tier.</p>
          <p>• Red Team Lab only executes live, network-touching probes when a campaign is marked authorized AND the target matches the configured allowlist. Every other case runs fully simulated with zero network calls.</p>
          <p>• Live probes are bounded: short timeouts, a small fixed request ceiling, and benign canary payloads only — no destructive or exploit payloads are ever sent.</p>
          <p>• Attack Graph correlations are always labeled as hypotheses, never presented as confirmed exploit chains.</p>
          <p>• AI Copilot answers are grounded only in retrieved platform records; it will say so when it has nothing relevant to cite rather than inventing an answer.</p>
          <p>• LLM API keys are read from server-side environment variables only and are never sent to or requested from the browser.</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            <span className="flex items-center gap-2">
              <Info size={15} className="text-accent-cyan" /> About
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="text-sm text-text-secondary">
          RECONX is an AI Attack Surface &amp; Security Testing Platform for discovering, assessing, and tracking the security
          posture of AI/LLM infrastructure, and for running real, bounded security tests against your own authorized AI applications.
          Threat and OWASP/MITRE ATLAS mappings are a curated reference library — verify identifiers against atlas.mitre.org and
          owasp.org before treating them as authoritative for a specific finding.
        </CardContent>
      </Card>
    </div>
  )
}
