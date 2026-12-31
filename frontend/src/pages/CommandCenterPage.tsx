import { AlertTriangle, Cloud, GitPullRequest, Radar, ShieldAlert } from 'lucide-react'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'
import { Link } from 'react-router-dom'
import { Badge, SeverityBadge, SimulatedBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { DemoResultsShowcase } from '../components/layout/DemoResultsShowcase'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { isDemoMode } from '../lib/demoMode'
import { useDashboardSummary, useRunScan } from '../lib/queries'
import { formatDateTime } from '../lib/utils'

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#ef4444',
  High: '#f59e0b',
  Medium: '#eab308',
  Low: '#38bdf8',
}

function StatCard({ label, value, icon: Icon, tone }: { label: string; value: number | string; icon: typeof Radar; tone: string }) {
  return (
    <Card>
      <CardContent className="flex items-center gap-3">
        <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ${tone}`}>
          <Icon size={18} />
        </div>
        <div>
          <p className="text-xl font-semibold text-text-primary">{value}</p>
          <p className="text-xs text-text-muted">{label}</p>
        </div>
      </CardContent>
    </Card>
  )
}

export function CommandCenterPage() {
  const { data, isLoading, isError, error } = useDashboardSummary()
  const runScan = useRunScan()

  return (
    <div>
      <PageHeader
        title="Command Center"
        description="Live overview of the AI attack surface, aggregated from real scan, finding, and red-team data stored in the platform."
        actions={
          <Button
            variant="primary"
            onClick={() =>
              runScan.mutate({
                include_docker: true,
                include_http: true,
                include_cloud_discovery: true,
                include_cloud_logs: true,
              })
            }
            disabled={runScan.isPending}
          >
            <Radar size={14} />
            {runScan.isPending ? 'Scanning…' : 'Run Discovery Scan'}
          </Button>
        }
      />

      {isDemoMode() && (
        <div className="mb-5">
          <DemoResultsShowcase />
        </div>
      )}

      {isLoading && <LoadingState label="Loading command center data…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load dashboard summary.'} />}

      {data && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <StatCard label="AI Assets Discovered" value={data.total_assets} icon={Cloud} tone="bg-accent-violet/15 text-accent-violet" />
            <StatCard label="Security Findings" value={data.total_findings} icon={ShieldAlert} tone="bg-high/15 text-high" />
            <StatCard label="Publicly Exposed Assets" value={data.public_exposure_count} icon={Radar} tone="bg-critical/15 text-critical" />
            <StatCard
              label="Simulated / Illustrative Assets"
              value={data.simulated_asset_count}
              icon={AlertTriangle}
              tone="bg-accent-cyan/15 text-accent-cyan"
            />
            <Link to="/remediation-center">
              <StatCard label="Remediation PRs Open" value={data.prs_open_count} icon={GitPullRequest} tone="bg-ok/15 text-ok" />
            </Link>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle>Findings by Severity</CardTitle>
              </CardHeader>
              <CardContent>
                {Object.keys(data.findings_by_severity).length === 0 ? (
                  <EmptyState title="No findings yet" description="Run a discovery scan to populate findings." />
                ) : (
                  <div className="flex items-center gap-4">
                    <div className="h-40 w-40 shrink-0">
                      <ResponsiveContainer>
                        <PieChart>
                          <Pie
                            data={Object.entries(data.findings_by_severity).map(([name, value]) => ({ name, value }))}
                            dataKey="value"
                            nameKey="name"
                            innerRadius={40}
                            outerRadius={70}
                            paddingAngle={2}
                          >
                            {Object.keys(data.findings_by_severity).map((key) => (
                              <Cell key={key} fill={SEVERITY_COLORS[key] ?? '#6b7180'} stroke="none" />
                            ))}
                          </Pie>
                          <Tooltip
                            contentStyle={{ background: '#14161c', border: '1px solid #262a35', borderRadius: 8, fontSize: 12 }}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="space-y-1.5">
                      {Object.entries(data.findings_by_severity).map(([severity, count]) => (
                        <div key={severity} className="flex items-center gap-2 text-sm">
                          <SeverityBadge severity={severity} />
                          <span className="text-text-muted">{count}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Top Risk Assets</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {data.top_risk_assets.length === 0 ? (
                  <EmptyState title="No assets yet" description="Run a scan from Command Center or Attack Surface." />
                ) : (
                  data.top_risk_assets.map((asset) => (
                    <Link
                      key={asset.id}
                      to={`/assets/${asset.id}`}
                      className="flex items-center justify-between rounded-lg border border-border-soft bg-surface-2/50 px-3 py-2 hover:bg-surface-2"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-text-primary">{asset.name}</p>
                        <p className="text-xs text-text-muted">{asset.asset_type}</p>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        {asset.is_simulated && <SimulatedBadge />}
                        <SeverityBadge severity={asset.risk_level} />
                      </div>
                    </Link>
                  ))
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Statistical Anomaly Flags</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <p className="text-xs text-text-muted">
                  Lightweight z-score heuristic over asset risk scores grouped by type — not a trained ML model.
                </p>
                {Object.values(data.anomaly_flags).every((v) => !v) ? (
                  <EmptyState title="No anomalies flagged" />
                ) : (
                  Object.entries(data.anomaly_flags)
                    .filter(([, flagged]) => flagged)
                    .map(([assetType]) => (
                      <div key={assetType} className="flex items-center gap-2 rounded-lg border border-high/30 bg-high/10 px-3 py-2">
                        <AlertTriangle className="text-high" size={14} />
                        <span className="text-sm text-text-primary">{assetType}</span>
                        <Badge className="ml-auto">outlier risk score</Badge>
                      </div>
                    ))
                )}
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Recent Scans</CardTitle>
            </CardHeader>
            <CardContent>
              {data.recent_scans.length === 0 ? (
                <EmptyState title="No scans recorded yet" />
              ) : (
                <div className="space-y-2">
                  {data.recent_scans.map((scan) => (
                    <div key={scan.id} className="flex items-center justify-between rounded-lg border border-border-soft px-3 py-2 text-sm">
                      <div>
                        <p className="text-text-primary">{scan.scan_type} scan</p>
                        <p className="text-xs text-text-muted">{formatDateTime(scan.started_at)}</p>
                      </div>
                      <div className="flex items-center gap-3 text-xs text-text-muted">
                        <span>{scan.assets_found} assets</span>
                        <span>{scan.findings_found} findings</span>
                        <Badge className={scan.status === 'completed' ? 'border-ok/40 bg-ok/10 text-ok' : ''}>{scan.status}</Badge>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  )
}
