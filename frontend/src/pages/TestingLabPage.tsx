import { useEffect, useMemo, useState } from 'react'
import { Ban, Download, History, Play, Send, ShieldCheck, Target as TargetIcon } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { Badge, OutcomeBadge, SeverityBadge, SimulatedBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import {
  useAssets,
  useCampaign,
  useCampaigns,
  useCancelCampaign,
  useCreateCampaign,
  useRunCampaign,
  useSyncRECONXFindings,
  useTestCases,
} from '../lib/queries'
import { APP_TYPES, AUTH_TYPES, TEST_INTENSITIES } from '../lib/types'
import type { AppType, AuthType, CampaignRead, TestIntensity } from '../lib/types'
import { formatDateTime } from '../lib/utils'

const APP_TYPE_LABELS: Record<AppType, string> = {
  llm: 'LLM Chat/Completion',
  rag: 'RAG Application',
  agent: 'AI Agent',
  api: 'AI API',
  vector_db: 'Vector Database',
}

const AUTH_TYPE_LABELS: Record<AuthType, string> = {
  none: 'No authentication',
  bearer: 'Bearer token',
  api_key: 'API key header',
  basic: 'Basic auth (base64 value)',
  header: 'Custom header',
}

const INTENSITY_NOTES: Record<TestIntensity, string> = {
  light: 'Minimal request volume (1x) — safest option for production targets.',
  standard: 'Default request volume (1x–2x) — balances coverage and load.',
  thorough: 'Higher request volume (2x), always capped by a hard per-test request ceiling regardless of intensity.',
}

const DEFAULT_HEADER_NAME: Record<AuthType, string> = {
  none: '',
  bearer: 'Authorization',
  api_key: 'X-API-Key',
  basic: 'Authorization',
  header: '',
}

function ActiveCampaignPanel({
  campaign,
  onCancel,
  cancelPending,
  onSendToRemediation,
  syncPending,
  syncMessage,
}: {
  campaign: CampaignRead
  onCancel: () => void
  cancelPending: boolean
  onSendToRemediation: () => void
  syncPending: boolean
  syncMessage: string | null
}) {
  const [expandedRunId, setExpandedRunId] = useState<string | undefined>()
  const total = campaign.runs.length
  const completed = campaign.runs.filter((r) => r.status === 'completed' || r.status === 'error' || r.status === 'cancelled').length
  const vulnerableCount = campaign.runs.filter((r) => r.outcome === 'vulnerable' || r.outcome === 'requires_review').length

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(campaign, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${campaign.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}-results.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{campaign.name}</CardTitle>
          <p className="mt-0.5 text-xs text-text-muted">
            {campaign.target_url || 'no target set'} · {APP_TYPE_LABELS[campaign.app_type as AppType] ?? campaign.app_type} ·{' '}
            {formatDateTime(campaign.created_at)}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge>
            {completed}/{total} tests
          </Badge>
          <Badge>{campaign.status}</Badge>
          {campaign.status === 'running' && (
            <Button size="sm" variant="danger" onClick={onCancel} disabled={cancelPending || campaign.cancel_requested}>
              <Ban size={12} /> {campaign.cancel_requested ? 'Cancelling…' : 'Cancel'}
            </Button>
          )}
          <Button size="sm" variant="secondary" onClick={handleExport}>
            <Download size={12} /> Export
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-2">
        {vulnerableCount > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-high/30 bg-high/5 px-3 py-2">
            <p className="text-xs text-text-secondary">
              {vulnerableCount} finding{vulnerableCount === 1 ? '' : 's'} flagged vulnerable or requiring review.
            </p>
            <Button size="sm" variant="primary" onClick={onSendToRemediation} disabled={syncPending}>
              <Send size={12} /> {syncPending ? 'Sending…' : 'Send to Remediation'}
            </Button>
          </div>
        )}
        {syncMessage && <p className="text-xs text-text-muted">{syncMessage}</p>}
        {campaign.runs.length === 0 ? (
          <EmptyState title="No test runs yet" description="Test runs will appear here once the campaign starts." />
        ) : (
          campaign.runs.map((run) => (
            <div key={run.id} className="rounded-lg border border-border-soft bg-surface-2/40">
              <button
                onClick={() => setExpandedRunId(run.id === expandedRunId ? undefined : run.id)}
                className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left"
              >
                <p className="text-sm font-medium text-text-primary">{run.test_key.replace(/_/g, ' ')}</p>
                <div className="flex items-center gap-1.5">
                  {run.is_simulated && <SimulatedBadge />}
                  <SeverityBadge severity={run.severity} />
                  <OutcomeBadge outcome={run.status === 'running' || run.status === 'pending' ? run.status : run.outcome} />
                </div>
              </button>
              {expandedRunId === run.id && (
                <div className="space-y-2 border-t border-border-soft px-3 py-2.5 text-xs">
                  {run.confidence && (
                    <div className="flex items-center gap-1.5">
                      <span className="text-text-muted">Confidence:</span>
                      <Badge>{run.confidence}</Badge>
                    </div>
                  )}
                  <div>
                    <p className="mb-0.5 text-text-muted">Evidence / summary</p>
                    <p className="text-text-secondary">{run.result_summary || 'No evidence recorded yet.'}</p>
                  </div>
                  {run.remediation_text && (
                    <div>
                      <p className="mb-0.5 text-text-muted">Remediation</p>
                      <p className="text-text-secondary">{run.remediation_text}</p>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))
        )}
      </CardContent>
    </Card>
  )
}

function guessAppTypeFromAsset(assetType: string, name: string): AppType {
  const text = `${assetType} ${name}`.toLowerCase()
  if (text.includes('vector')) return 'vector_db'
  if (text.includes('rag') || text.includes('retrieval')) return 'rag'
  if (text.includes('agent')) return 'agent'
  if (text.includes('api') || text.includes('gateway')) return 'api'
  return 'llm'
}

export function TestingLabPage() {
  const { data: testCases } = useTestCases()
  const { data: campaigns, isLoading, isError, error } = useCampaigns()
  const { data: assets } = useAssets()
  const createCampaign = useCreateCampaign()
  const runCampaign = useRunCampaign()
  const cancelCampaign = useCancelCampaign()
  const syncFindings = useSyncRECONXFindings()

  const [searchParams] = useSearchParams()
  const [activeCampaignId, setActiveCampaignId] = useState<string | undefined>(searchParams.get('campaign') ?? undefined)
  const { data: activeCampaign } = useCampaign(activeCampaignId)

  useEffect(() => {
    const campaignParam = searchParams.get('campaign')
    if (campaignParam) setActiveCampaignId(campaignParam)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams])

  const [name, setName] = useState('')
  const [targetUrl, setTargetUrl] = useState('')
  const [selectedAssetId, setSelectedAssetId] = useState('')
  const [appType, setAppType] = useState<AppType>('llm')
  const [authType, setAuthType] = useState<AuthType>('none')
  const [authHeaderName, setAuthHeaderName] = useState('')
  const [authValue, setAuthValue] = useState('')
  const [intensity, setIntensity] = useState<TestIntensity>('standard')
  const [selectedKeys, setSelectedKeys] = useState<string[]>([])
  const [authorized, setAuthorized] = useState(false)
  const [allowlistInput, setAllowlistInput] = useState('127.0.0.1')
  const [notes, setNotes] = useState('')
  const [formError, setFormError] = useState<string | null>(null)
  const [syncMessage, setSyncMessage] = useState<string | null>(null)

  const recommendedKeys = useMemo(
    () => new Set((testCases ?? []).filter((tc) => tc.app_types.includes(appType)).map((tc) => tc.key)),
    [testCases, appType],
  )

  const toggleKey = (key: string) =>
    setSelectedKeys((keys) => (keys.includes(key) ? keys.filter((k) => k !== key) : [...keys, key]))

  const selectRecommended = () => setSelectedKeys(Array.from(recommendedKeys))

  const effectiveTestCount = selectedKeys.length > 0 ? selectedKeys.length : testCases?.length ?? 0

  const handleAuthTypeChange = (value: AuthType) => {
    setAuthType(value)
    setAuthHeaderName(DEFAULT_HEADER_NAME[value])
  }

  const discoveredAssets = useMemo(() => (assets ?? []).filter((a) => a.endpoint), [assets])

  const handleSelectAsset = (assetId: string) => {
    setSelectedAssetId(assetId)
    if (!assetId) return
    const asset = discoveredAssets.find((a) => a.id === assetId)
    if (!asset) return
    setTargetUrl(asset.endpoint)
    setAppType(guessAppTypeFromAsset(asset.asset_type, asset.name))
    if (!name) setName(`${asset.name} assessment`)
  }

  const handleCreateAndRun = () => {
    setFormError(null)
    if (!targetUrl.trim()) {
      setFormError('Target URL is required.')
      return
    }
    if (!authorized) {
      setFormError('You must confirm explicit authorization before starting a live test campaign.')
      return
    }
    createCampaign.mutate(
      {
        name: name || `${APP_TYPE_LABELS[appType]} assessment — ${new Date().toISOString()}`,
        target_url: targetUrl,
        authorized,
        allowlist: allowlistInput.split(',').map((s) => s.trim()).filter(Boolean),
        test_keys: selectedKeys,
        app_type: appType,
        intensity,
        auth_type: authType,
        auth_header_name: authHeaderName,
        notes,
      },
      {
        onSuccess: (created) => {
          setActiveCampaignId(created.id)
          runCampaign.mutate(
            { id: created.id, body: authValue ? { auth_value: authValue } : undefined },
            { onError: (err) => setFormError(err instanceof Error ? err.message : 'Failed to start campaign.') },
          )
          setAuthValue('')
        },
        onError: (err) => setFormError(err instanceof Error ? err.message : 'Failed to create campaign.'),
      },
    )
  }

  const handleSendToRemediation = () => {
    setSyncMessage(null)
    syncFindings.mutate(undefined, {
      onSuccess: (jobs) => setSyncMessage(`Synced ${jobs.length} remediation job(s) from current findings.`),
      onError: (err) => setSyncMessage(err instanceof Error ? err.message : 'Failed to sync to remediation.'),
    })
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Security Testing Lab"
        description="Configure and run real, bounded security assessments against your own AI applications. Live probes only ever execute against a target you explicitly authorize AND that resolves to a safe, non-internal address — every other target returns a clearly-labeled simulated result with zero network traffic."
      />

      <Card>
        <CardHeader>
          <CardTitle>1. Target Configuration</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div>
            <label className="mb-1 block text-xs text-text-muted">Select an already discovered asset (optional)</label>
            <select
              value={selectedAssetId}
              onChange={(e) => handleSelectAsset(e.target.value)}
              className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
            >
              <option value="">— Enter a URL manually instead —</option>
              {discoveredAssets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.endpoint}){a.is_simulated ? ' · simulated' : ''}
                </option>
              ))}
            </select>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-text-muted">Campaign name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Customer support RAG assistant"
                className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-text-muted">Target URL</label>
              <input
                value={targetUrl}
                onChange={(e) => {
                  setTargetUrl(e.target.value)
                  setSelectedAssetId('')
                }}
                placeholder="https://your-app.example.com/chat"
                className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
              />
            </div>
          </div>
          <div>
            <p className="mb-1.5 text-xs text-text-muted">Application type</p>
            <div className="flex flex-wrap gap-1.5">
              {APP_TYPES.map((t) => (
                <button
                  key={t}
                  onClick={() => setAppType(t)}
                  className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
                    appType === t
                      ? 'border-accent-violet bg-accent-violet/15 text-accent-violet'
                      : 'border-border bg-surface-2 text-text-secondary hover:bg-surface-3'
                  }`}
                >
                  {APP_TYPE_LABELS[t]}
                </button>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-text-muted">Authentication type</label>
              <select
                value={authType}
                onChange={(e) => handleAuthTypeChange(e.target.value as AuthType)}
                className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
              >
                {AUTH_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {AUTH_TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </div>
            {authType !== 'none' && (
              <>
                <div>
                  <label className="mb-1 block text-xs text-text-muted">Header name</label>
                  <input
                    value={authHeaderName}
                    onChange={(e) => setAuthHeaderName(e.target.value)}
                    className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-text-muted">
                    Credential value <span className="text-text-muted/70">(sent once, never stored)</span>
                  </label>
                  <input
                    type="password"
                    value={authValue}
                    onChange={(e) => setAuthValue(e.target.value)}
                    placeholder="•••••••••••"
                    className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
                  />
                </div>
              </>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>2. Test Selection</CardTitle>
          <Button size="sm" variant="secondary" onClick={selectRecommended}>
            Select recommended for {APP_TYPE_LABELS[appType]}
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          <div>
            <p className="mb-1.5 text-xs text-text-muted">
              Test cases (leave empty to run all {testCases?.length ?? 0}; highlighted = recommended for selected app type)
            </p>
            <div className="flex flex-wrap gap-1.5">
              {testCases?.map((tc) => (
                <button
                  key={tc.key}
                  onClick={() => toggleKey(tc.key)}
                  className={`rounded-md border px-2 py-1 text-xs transition-colors ${
                    selectedKeys.includes(tc.key)
                      ? 'border-accent-violet bg-accent-violet/15 text-accent-violet'
                      : recommendedKeys.has(tc.key)
                        ? 'border-accent-cyan/40 bg-accent-cyan/5 text-text-secondary hover:bg-surface-3'
                        : 'border-border bg-surface-2 text-text-secondary hover:bg-surface-3'
                  }`}
                  title={tc.description}
                >
                  {tc.name}
                </button>
              ))}
            </div>
          </div>
          <div>
            <p className="mb-1.5 text-xs text-text-muted">Intensity</p>
            <div className="flex flex-wrap gap-1.5">
              {TEST_INTENSITIES.map((i) => (
                <button
                  key={i}
                  onClick={() => setIntensity(i)}
                  className={`rounded-md border px-2.5 py-1 text-xs capitalize transition-colors ${
                    intensity === i
                      ? 'border-accent-violet bg-accent-violet/15 text-accent-violet'
                      : 'border-border bg-surface-2 text-text-secondary hover:bg-surface-3'
                  }`}
                >
                  {i}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-xs text-text-muted">{INTENSITY_NOTES[intensity]}</p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>3. Scope &amp; Authorization Review</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="rounded-lg border border-border-soft bg-surface-2/40 px-3 py-2 text-xs text-text-secondary">
            <p>
              Target: <span className="text-text-primary">{targetUrl || 'not set'}</span>
            </p>
            <p>
              App type: <span className="text-text-primary">{APP_TYPE_LABELS[appType]}</span> · Tests:{' '}
              <span className="text-text-primary">{effectiveTestCount}</span> · Intensity:{' '}
              <span className="text-text-primary capitalize">{intensity}</span>
            </p>
          </div>
          <div>
            <label className="mb-1 block text-xs text-text-muted">
              Allowlist (comma-separated hostnames; localhost/127.0.0.1 always included)
            </label>
            <input
              value={allowlistInput}
              onChange={(e) => setAllowlistInput(e.target.value)}
              className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-text-muted">Authorization / scope notes (optional)</label>
            <input
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g. authorized by platform team, ticket SEC-482"
              className="w-full rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
            />
          </div>
          <label className="flex w-fit items-center gap-2 rounded-lg border border-high/30 bg-high/5 px-3 py-2 text-sm text-text-secondary">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="accent-high" />
            I am explicitly authorized to test this target
          </label>
          {formError && <p className="text-xs text-critical">{formError}</p>}
          <Button variant="primary" onClick={handleCreateAndRun} disabled={createCampaign.isPending || runCampaign.isPending}>
            <Play size={14} />
            {createCampaign.isPending || runCampaign.isPending ? 'Starting…' : 'Start Campaign'}
          </Button>
        </CardContent>
      </Card>

      {activeCampaign && (
        <ActiveCampaignPanel
          campaign={activeCampaign}
          onCancel={() => cancelCampaign.mutate(activeCampaign.id)}
          cancelPending={cancelCampaign.isPending}
          onSendToRemediation={handleSendToRemediation}
          syncPending={syncFindings.isPending}
          syncMessage={syncMessage}
        />
      )}

      <Card>
        <CardHeader>
          <CardTitle>
            <span className="flex items-center gap-1.5">
              <History size={14} /> Campaign History
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {isLoading && <LoadingState label="Loading campaigns…" />}
          {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load campaigns.'} />}
          {campaigns && campaigns.length === 0 && <EmptyState icon={TargetIcon} title="No campaigns created yet" />}
          {campaigns?.map((c) => (
            <button
              key={c.id}
              onClick={() => setActiveCampaignId(c.id === activeCampaignId ? undefined : c.id)}
              className="flex w-full items-center justify-between rounded-lg border border-border-soft px-3 py-2 text-left text-sm hover:bg-surface-2/50"
            >
              <div>
                <p className="font-medium text-text-primary">{c.name}</p>
                <p className="text-xs text-text-muted">
                  {c.target_url || 'no target set'} · {formatDateTime(c.created_at)}
                </p>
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
              </div>
            </button>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}
