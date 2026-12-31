import { Download, FileJson, FileText } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { api } from '../lib/api'
import { useExecutiveSummary } from '../lib/queries'

function StatBlock({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-lg border border-border-soft bg-surface-2/40 px-3 py-2.5">
      <p className="text-xs text-text-muted">{label}</p>
      <p className="text-xl font-semibold text-text-primary">{value}</p>
    </div>
  )
}

export function ReportsPage() {
  const { data, isLoading, isError, error } = useExecutiveSummary()

  return (
    <div className="space-y-5">
      <PageHeader
        title="Reports"
        description="Executive summary and raw findings export, generated live from current database records — no cached or hardcoded figures."
      />

      <Card>
        <CardHeader>
          <CardTitle>Export</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <a href={api.exportFindingsUrl('csv')} download="findings.csv">
            <Button variant="secondary">
              <FileText size={14} /> Export Findings (CSV)
            </Button>
          </a>
          <a href={api.exportFindingsUrl('json')} download="findings.json">
            <Button variant="secondary">
              <FileJson size={14} /> Export Findings (JSON)
            </Button>
          </a>
        </CardContent>
      </Card>

      {isLoading && <LoadingState label="Loading executive summary…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load executive summary.'} />}

      {data && (
        <>
          <Card>
            <CardHeader>
              <CardTitle>Executive Summary</CardTitle>
            </CardHeader>
            <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
              <StatBlock label="Total Findings" value={data.total_findings} />
              <StatBlock label="Remediations Open" value={data.remediations_open} />
              <StatBlock label="Remediations Resolved" value={data.remediations_resolved} />
              <StatBlock label="Red Team Campaigns Run" value={data.redteam_campaigns_run} />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Remediation Orchestrator</CardTitle>
              <Link to="/remediation-center" className="text-xs text-accent-cyan hover:underline">
                Open Remediation Center →
              </Link>
            </CardHeader>
            <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
              <StatBlock label="Jobs Tracked" value={data.remediation_orchestrator.total_jobs} />
              <StatBlock label="Patches Generated" value={data.remediation_orchestrator.patches_generated} />
              <StatBlock label="Fallback Patches" value={data.remediation_orchestrator.fallback_patches} />
              <StatBlock label="Validations Passed" value={data.remediation_orchestrator.validations_passed} />
              <StatBlock label="PRs Opened" value={data.remediation_orchestrator.prs_opened} />
              <StatBlock label="Verified Fixes" value={data.remediation_orchestrator.verified} />
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Findings by Severity</CardTitle>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {Object.entries(data.severity_counts).map(([sev, count]) => (
                  <div key={sev} className="flex items-center gap-1.5 rounded-lg border border-border-soft px-2.5 py-1.5">
                    <SeverityBadge severity={sev} />
                    <span className="text-sm text-text-primary">{count}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Findings by Confidence</CardTitle>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {Object.entries(data.confidence_counts).map(([conf, count]) => (
                  <div key={conf} className="flex items-center gap-1.5 rounded-lg border border-border-soft px-2.5 py-1.5">
                    <Badge>{conf.replace(/_/g, ' ')}</Badge>
                    <span className="text-sm text-text-primary">{count}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Top Findings by Risk Score</CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5">
              {data.top_findings.length === 0 ? (
                <EmptyState title="No findings recorded yet" icon={Download} />
              ) : (
                data.top_findings.map((f) => (
                  <div key={f.id} className="flex items-center justify-between rounded-lg border border-border-soft px-3 py-2 text-sm">
                    <span className="truncate text-text-secondary">{f.title}</span>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge>{f.status}</Badge>
                      <SeverityBadge severity={f.severity} />
                      <span className="text-xs text-text-muted">{f.risk_score.toFixed(1)}</span>
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  )
}
