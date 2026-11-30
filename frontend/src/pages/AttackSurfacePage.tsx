import { Radar } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Badge, ConfidenceBadge, SeverityBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useFindings, useRunScan, useScans } from '../lib/queries'
import type { ScanRequest } from '../lib/types'
import { formatDateTime } from '../lib/utils'

const DEFAULT_FLAGS: ScanRequest = {
  include_docker: true,
  include_http: true,
  include_nmap: false,
  include_kubernetes: true,
  include_cloud_discovery: true,
  include_cloud_logs: true,
}

export function AttackSurfacePage() {
  const [flags, setFlags] = useState<ScanRequest>(DEFAULT_FLAGS)
  const runScan = useRunScan()
  const { data: scans, isLoading: scansLoading } = useScans()
  const { data: findings, isLoading: findingsLoading, isError, error } = useFindings()

  const byCategory = useMemo(() => {
    if (!findings) return []
    const groups = new Map<string, typeof findings>()
    for (const f of findings) {
      const list = groups.get(f.category) ?? []
      list.push(f)
      groups.set(f.category, list)
    }
    return [...groups.entries()].sort((a, b) => b[1].length - a[1].length)
  }, [findings])

  const toggle = (key: keyof ScanRequest) => setFlags((f) => ({ ...f, [key]: !f[key] }))

  return (
    <div className="space-y-5">
      <PageHeader
        title="Attack Surface"
        description="Configure and run discovery scans across local services, containers, Kubernetes, and (optionally simulated) cloud AI inventory, then review exposure categories."
      />

      <Card>
        <CardHeader>
          <CardTitle>Scan Configuration</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-3">
            {(
              [
                ['include_docker', 'Docker containers'],
                ['include_http', 'HTTP service fingerprinting'],
                ['include_kubernetes', 'Kubernetes workloads'],
                ['include_cloud_discovery', 'Cloud AI inventory (simulated)'],
                ['include_cloud_logs', 'Cloud AI telemetry (simulated)'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 py-2 text-sm text-text-secondary">
                <input type="checkbox" checked={!!flags[key]} onChange={() => toggle(key)} className="accent-accent-violet" />
                {label}
              </label>
            ))}
          </div>
          <Button variant="primary" onClick={() => runScan.mutate(flags)} disabled={runScan.isPending}>
            <Radar size={14} />
            {runScan.isPending ? 'Running scan…' : 'Run Discovery Scan'}
          </Button>
          {runScan.isSuccess && (
            <p className="text-xs text-ok">
              Scan completed: {runScan.data.assets_found} assets, {runScan.data.findings_found} findings.
            </p>
          )}
          {runScan.isError && <p className="text-xs text-critical">{(runScan.error as Error).message}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Scan History</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {scansLoading && <LoadingState label="Loading scan history…" />}
          {scans && scans.length === 0 && <EmptyState title="No scans have been run yet" />}
          {scans?.map((scan) => (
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
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Exposure Categories</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {findingsLoading && <LoadingState label="Loading findings…" />}
          {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load findings.'} />}
          {byCategory.length === 0 && !findingsLoading && <EmptyState title="No exposure categories found yet" />}
          {byCategory.map(([category, items]) => (
            <div key={category}>
              <div className="mb-2 flex items-center gap-2">
                <p className="text-sm font-medium text-text-primary">{category}</p>
                <Badge>{items.length}</Badge>
              </div>
              <div className="space-y-1.5">
                {items.slice(0, 5).map((f) => (
                  <div key={f.id} className="flex items-center justify-between rounded-lg border border-border-soft px-3 py-2 text-sm">
                    <span className="truncate text-text-secondary">{f.title}</span>
                    <div className="flex shrink-0 items-center gap-2">
                      <ConfidenceBadge confidence={f.confidence} />
                      <SeverityBadge severity={f.severity} />
                    </div>
                  </div>
                ))}
                {items.length > 5 && <p className="px-3 text-xs text-text-muted">+{items.length - 5} more in Vulnerabilities / Remediation</p>}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}
