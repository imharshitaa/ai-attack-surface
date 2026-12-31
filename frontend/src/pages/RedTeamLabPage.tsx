import { FlaskConical, Play, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Badge, SeverityBadge, SimulatedBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useCampaign, useCampaigns, useCreateCampaign, useRunCampaign, useTestCases } from '../lib/queries'
import { formatDateTime } from '../lib/utils'

export function RedTeamLabPage() {
  const { data: testCases } = useTestCases()
  const { data: campaigns, isLoading, isError, error } = useCampaigns()
  const createCampaign = useCreateCampaign()
  const runCampaign = useRunCampaign()
  const [selectedCampaignId, setSelectedCampaignId] = useState<string | undefined>()
  const { data: selectedCampaign } = useCampaign(selectedCampaignId)

  const [name, setName] = useState('')
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:8090')
  const [authorized, setAuthorized] = useState(false)
  const [allowlistInput, setAllowlistInput] = useState('127.0.0.1')
  const [selectedKeys, setSelectedKeys] = useState<string[]>([])

  const toggleKey = (key: string) =>
    setSelectedKeys((keys) => (keys.includes(key) ? keys.filter((k) => k !== key) : [...keys, key]))

  const handleCreate = () => {
    createCampaign.mutate(
      {
        name: name || `Campaign ${new Date().toISOString()}`,
        target_url: targetUrl,
        authorized,
        allowlist: allowlistInput.split(',').map((s) => s.trim()).filter(Boolean),
        test_keys: selectedKeys,
      },
      {
        onSuccess: () => {
          setName('')
          setSelectedKeys([])
        },
      },
    )
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Red Team Laboratory"
        description="Configure and run safe, bounded test campaigns. Live probes only ever execute against a target you explicitly authorize AND that matches the configured allowlist (defaults to loopback addresses only) — every other target returns a clearly-labeled simulated result with zero network traffic."
      />

      <Card>
        <CardHeader>
          <CardTitle>New Test Campaign</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-text-muted">Campaign name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Local inference API probe"
                className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-text-muted">Target URL</label>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-text-muted">Allowlist (comma-separated hostnames; localhost/127.0.0.1 always included)</label>
            <input
              value={allowlistInput}
              onChange={(e) => setAllowlistInput(e.target.value)}
              className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
            />
          </div>
          <label className="flex w-fit items-center gap-2 rounded-lg border border-high/30 bg-high/5 px-3 py-2 text-sm text-text-secondary">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="accent-high" />
            I am explicitly authorized to test this target
          </label>
          <div>
            <p className="mb-1.5 text-xs text-text-muted">Test cases (leave empty to run all {testCases?.length ?? 0})</p>
            <div className="flex flex-wrap gap-1.5">
              {testCases?.map((tc) => (
                <button
                  key={tc.key}
                  onClick={() => toggleKey(tc.key)}
                  className={`rounded-md border px-2 py-1 text-xs transition-colors ${
                    selectedKeys.includes(tc.key)
                      ? 'border-accent-violet bg-accent-violet/15 text-accent-violet'
                      : 'border-border bg-surface-2 text-text-secondary hover:bg-surface-3'
                  }`}
                  title={tc.description}
                >
                  {tc.name}
                </button>
              ))}
            </div>
          </div>
          <Button variant="primary" onClick={handleCreate} disabled={createCampaign.isPending}>
            <FlaskConical size={14} />
            {createCampaign.isPending ? 'Creating…' : 'Create Campaign'}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Campaigns</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {isLoading && <LoadingState label="Loading campaigns…" />}
          {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load campaigns.'} />}
          {campaigns && campaigns.length === 0 && <EmptyState title="No campaigns created yet" />}
          {campaigns?.map((c) => (
            <div key={c.id} className="rounded-lg border border-border-soft">
              <button
                onClick={() => setSelectedCampaignId(c.id === selectedCampaignId ? undefined : c.id)}
                className="flex w-full items-center justify-between px-3 py-2 text-left text-sm hover:bg-surface-2/50"
              >
                <div>
                  <p className="font-medium text-text-primary">{c.name}</p>
                  <p className="text-xs text-text-muted">{c.target_url || 'no target set'} · {formatDateTime(c.created_at)}</p>
                </div>
                <div className="flex items-center gap-2">
                  {c.authorized ? (
                    <Badge className="border-ok/40 bg-ok/10 text-ok">
                      <ShieldCheck size={12} /> Authorized
                    </Badge>
                  ) : (
                    <Badge>Not authorized</Badge>
                  )}
                  <Badge>{c.status}</Badge>
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={(e) => {
                      e.stopPropagation()
                      runCampaign.mutate({ id: c.id })
                    }}
                    disabled={runCampaign.isPending}
                  >
                    <Play size={12} /> Run
                  </Button>
                </div>
              </button>
              {selectedCampaignId === c.id && selectedCampaign && (
                <div className="space-y-1.5 border-t border-border-soft p-3">
                  {selectedCampaign.runs.length === 0 ? (
                    <EmptyState title="No test runs yet" description="Click Run to execute this campaign." />
                  ) : (
                    selectedCampaign.runs.map((run) => (
                      <div key={run.id} className="rounded-lg border border-border-soft bg-surface-2/40 px-3 py-2">
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-sm font-medium text-text-primary">{run.test_key.replace(/_/g, ' ')}</p>
                          <div className="flex items-center gap-1.5">
                            {run.is_simulated && <SimulatedBadge />}
                            <SeverityBadge severity={run.severity} />
                          </div>
                        </div>
                        <p className="mt-1 text-xs text-text-muted">{run.result_summary}</p>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}
