import { CheckCircle2, ShieldCheck, Wrench } from 'lucide-react'
import { useState } from 'react'
import { Badge, ConfidenceBadge, SeverityBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import {
  useCreateRemediation,
  useFindings,
  useRemediations,
  useUpdateFindingStatus,
  useUpdateRemediationStatus,
  useVerifyRemediation,
} from '../lib/queries'
import { formatDateTime } from '../lib/utils'

const FINDING_STATUSES = ['Detected', 'Triaged', 'Validated', 'Remediated', 'Verified']
const REMEDIATION_STATUSES = ['open', 'in_progress', 'resolved']

export function RemediationPage() {
  const { data: findings, isLoading: findingsLoading, isError, error } = useFindings()
  const { data: remediations } = useRemediations()
  const updateFindingStatus = useUpdateFindingStatus()
  const createRemediation = useCreateRemediation()
  const updateRemediationStatus = useUpdateRemediationStatus()
  const verifyRemediation = useVerifyRemediation()
  const [verifyNote, setVerifyNote] = useState<Record<string, string>>({})

  const remediationByFinding = new Map((remediations ?? []).map((r) => [r.finding_id, r]))

  return (
    <div className="space-y-5">
      <PageHeader
        title="Remediation"
        description="Track findings through their lifecycle (Detected → Triaged → Validated → Remediated → Verified) and manage remediation actions. Verification only auto-confirms for sources that support a live re-check (HTTP probe, Docker, Kubernetes) — everything else requires manual sign-off."
      />

      <Card>
        <CardHeader>
          <CardTitle>Findings &amp; Lifecycle</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {findingsLoading && <LoadingState label="Loading findings…" />}
          {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load findings.'} />}
          {findings && findings.length === 0 && <EmptyState title="No findings recorded yet" />}
          {findings?.map((f) => {
            const remediation = remediationByFinding.get(f.id)
            return (
              <div key={f.id} className="rounded-lg border border-border-soft p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-text-primary">{f.title}</p>
                    <p className="text-xs text-text-muted">{f.category}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <ConfidenceBadge confidence={f.confidence} />
                    <SeverityBadge severity={f.severity} />
                  </div>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <select
                    value={f.status}
                    onChange={(e) => updateFindingStatus.mutate({ id: f.id, status: e.target.value })}
                    className="rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
                  >
                    {FINDING_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  {!remediation && (
                    <Button size="sm" onClick={() => createRemediation.mutate({ findingId: f.id })} disabled={createRemediation.isPending}>
                      <Wrench size={12} /> Create Remediation
                    </Button>
                  )}
                  {remediation && <Badge className="border-accent-cyan/40 bg-accent-cyan/10 text-accent-cyan">Remediation: {remediation.status}</Badge>}
                </div>
              </div>
            )
          })}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Remediation Actions ({remediations?.length ?? 0})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {remediations && remediations.length === 0 && (
            <EmptyState title="No remediation actions created yet" description="Create one from a finding above." />
          )}
          {remediations?.map((r) => (
            <div key={r.id} className="rounded-lg border border-border-soft p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm text-text-secondary">{r.recommendation}</p>
                {r.verified && (
                  <Badge className="border-ok/40 bg-ok/10 text-ok">
                    <ShieldCheck size={12} /> Verified {formatDateTime(r.verified_at)}
                  </Badge>
                )}
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <select
                  value={r.status}
                  onChange={(e) => updateRemediationStatus.mutate({ id: r.id, status: e.target.value })}
                  className="rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
                >
                  {REMEDIATION_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={verifyRemediation.isPending}
                  onClick={() =>
                    verifyRemediation.mutate(r.id, {
                      onSuccess: (result) => setVerifyNote((n) => ({ ...n, [r.id]: result.note })),
                    })
                  }
                >
                  <CheckCircle2 size={12} /> Verify
                </Button>
              </div>
              {verifyNote[r.id] && <p className="mt-2 text-xs text-text-muted">{verifyNote[r.id]}</p>}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}
