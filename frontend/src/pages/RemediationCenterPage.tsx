import { useRef, useState } from 'react'
import {
  CheckCircle2,
  ExternalLink,
  FileCode2,
  GitBranch,
  GitPullRequest,
  History,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { DiffViewer } from '../components/remediation/DiffViewer'
import { JobStatusBadge, PatchConfidenceBadge, ValidationStatusBadge } from '../components/remediation/RemediationBadges'
import {
  useAnalyzeJob,
  useAuthorizeJob,
  useCreateRemediationPr,
  useGeneratePatch,
  useImportSarif,
  useRemediationJob,
  useRemediationJobs,
  useRemediationJobTimeline,
  useRemediationMetrics,
  useSyncRECONXFindings,
  useTriageJob,
  useValidateJob,
  useVerifyRemediationJob,
} from '../lib/queries'
import type { RemediationJobRead, RemediationValidationCheck } from '../lib/types'
import { formatDateTime } from '../lib/utils'

const TABS = ['overview', 'diff', 'validation', 'github', 'timeline'] as const
type Tab = (typeof TABS)[number]

function safeJsonParse<T>(text: string, fallback: T): T {
  try {
    return JSON.parse(text) as T
  } catch {
    return fallback
  }
}

function QueuePanel({
  selectedId,
  onSelect,
}: {
  selectedId: string | null
  onSelect: (id: string) => void
}) {
  const [status, setStatus] = useState('')
  const [severity, setSeverity] = useState('')
  const { data: jobs, isLoading, isError, error } = useRemediationJobs({ status: status || undefined, severity: severity || undefined })
  const importSarif = useImportSarif()
  const syncFindings = useSyncRECONXFindings()
  const [repoFullName, setRepoFullName] = useState('')
  const [baseBranch, setBaseBranch] = useState('main')
  const [importNote, setImportNote] = useState('')
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleFile = async (file: File) => {
    const text = await file.text()
    const sarif = safeJsonParse<unknown>(text, null)
    if (!sarif) {
      setImportNote('Could not parse file as JSON SARIF.')
      return
    }
    importSarif.mutate(
      { sarif, repoFullName: repoFullName || undefined, baseBranch: baseBranch || undefined },
      {
        onSuccess: (result) => setImportNote(`Imported ${result.imported} new job(s), skipped ${result.skipped_duplicates} duplicate(s).`),
        onError: (err) => setImportNote(err instanceof Error ? err.message : 'Import failed.'),
      },
    )
  }

  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <CardTitle>Vulnerability Queue</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 border-b border-border-soft">
        <div className="flex flex-wrap gap-2">
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
          >
            <option value="">All statuses</option>
            {['queued', 'triaged', 'analyzed', 'patch_generated', 'validated', 'pr_open', 'verified', 'failed', 'rejected'].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
          >
            <option value="">All severities</option>
            {['Critical', 'High', 'Medium', 'Low'].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <Button size="sm" onClick={() => syncFindings.mutate()} disabled={syncFindings.isPending}>
            <RefreshCw size={12} /> Sync RECONX Findings
          </Button>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={repoFullName}
            onChange={(e) => setRepoFullName(e.target.value)}
            placeholder="owner/repo (optional)"
            className="w-40 rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
          />
          <input
            value={baseBranch}
            onChange={(e) => setBaseBranch(e.target.value)}
            placeholder="base branch"
            className="w-28 rounded-md border border-border bg-surface-2 px-2 py-1 text-xs text-text-primary focus:border-accent-violet focus:outline-none"
          />
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.sarif"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) handleFile(file)
              e.target.value = ''
            }}
          />
          <Button size="sm" variant="secondary" onClick={() => fileInputRef.current?.click()} disabled={importSarif.isPending}>
            <Upload size={12} /> Import SARIF
          </Button>
        </div>
        {importNote && <p className="text-xs text-text-muted">{importNote}</p>}
        {syncFindings.isSuccess && (
          <p className="text-xs text-text-muted">Synced {syncFindings.data?.length ?? 0} job(s) from unlinked RECONX findings.</p>
        )}
      </CardContent>
      <div className="scrollbar-none flex-1 space-y-2 overflow-y-auto p-3">
        {isLoading && <LoadingState label="Loading remediation queue…" />}
        {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load remediation jobs.'} />}
        {jobs && jobs.length === 0 && <EmptyState title="No remediation jobs yet" description="Import a SARIF report or sync RECONX findings to get started." />}
        {jobs?.map((job) => (
          <button
            key={job.id}
            onClick={() => onSelect(job.id)}
            className={`w-full rounded-lg border p-3 text-left transition-colors ${
              selectedId === job.id ? 'border-accent-violet bg-accent-violet/10' : 'border-border-soft hover:bg-surface-2/60'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <p className="truncate text-sm font-medium text-text-primary">{job.title}</p>
              <SeverityBadge severity={job.severity} />
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              <JobStatusBadge status={job.status} />
              <Badge>risk {job.risk_score.toFixed(1)}/10</Badge>
              {job.file_path && <Badge className="truncate">{job.file_path}</Badge>}
            </div>
          </button>
        ))}
      </div>
    </Card>
  )
}

function PipelineActions({ job }: { job: RemediationJobRead }) {
  const triage = useTriageJob()
  const analyze = useAnalyzeJob()
  const generatePatch = useGeneratePatch()
  const validate = useValidateJob()
  const authorize = useAuthorizeJob()
  const createPr = useCreateRemediationPr()
  const verify = useVerifyRemediationJob()
  const [prError, setPrError] = useState('')

  const canTriage = job.status === 'queued'
  const canAnalyze = ['triaged', 'analyzed'].includes(job.status)
  const canGenerate = ['analyzed', 'patch_generated', 'failed'].includes(job.status)
  const canValidate = ['patch_generated', 'failed'].includes(job.status) && job.diff.trim() !== ''
  const canAuthorizeToggle = job.validation_status === 'passed' && !['pr_open', 'verified'].includes(job.status)
  const canCreatePr = job.validation_status === 'passed' && job.authorized && !['pr_open', 'verified'].includes(job.status)
  const canVerify = ['pr_open', 'verified'].includes(job.status)

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" disabled={!canTriage || triage.isPending} onClick={() => triage.mutate(job.id)}>
        1. Triage
      </Button>
      <Button size="sm" disabled={!canAnalyze || analyze.isPending} onClick={() => analyze.mutate({ id: job.id })}>
        2. Analyze Repo
      </Button>
      <Button size="sm" disabled={!canGenerate || generatePatch.isPending} onClick={() => generatePatch.mutate(job.id)}>
        <Sparkles size={12} /> 3. Generate Patch
      </Button>
      <Button size="sm" disabled={!canValidate || validate.isPending} onClick={() => validate.mutate(job.id)}>
        4. Validate
      </Button>
      <label className="flex items-center gap-1.5 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-xs text-text-secondary">
        <input
          type="checkbox"
          checked={job.authorized}
          disabled={!canAuthorizeToggle || authorize.isPending}
          onChange={(e) => authorize.mutate({ id: job.id, authorized: e.target.checked })}
        />
        Authorize repository write
      </label>
      <Button
        size="sm"
        variant="primary"
        disabled={!canCreatePr || createPr.isPending}
        onClick={() =>
          createPr.mutate(job.id, {
            onSuccess: () => setPrError(''),
            onError: (err) => setPrError(err instanceof Error ? err.message : 'Failed to create PR.'),
          })
        }
      >
        <GitPullRequest size={12} /> 5. Create PR
      </Button>
      <Button size="sm" disabled={!canVerify || verify.isPending} onClick={() => verify.mutate(job.id)}>
        <CheckCircle2 size={12} /> 6. Verify
      </Button>
      {prError && <p className="w-full text-xs text-critical">{prError}</p>}
    </div>
  )
}

function DetailPanel({ jobId }: { jobId: string }) {
  const { data: job, isLoading, isError, error } = useRemediationJob(jobId)
  const { data: timeline } = useRemediationJobTimeline(jobId)
  const [tab, setTab] = useState<Tab>('overview')

  if (isLoading) return <LoadingState label="Loading job…" />
  if (isError) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load job.'} />
  if (!job) return null

  const riskReasons = safeJsonParse<string[]>(job.risk_explanation, [])
  const validationChecks = safeJsonParse<RemediationValidationCheck[]>(job.validation_results, [])

  return (
    <Card className="flex h-full flex-col">
      <CardHeader className="flex-col items-stretch gap-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle>{job.title}</CardTitle>
            <p className="mt-1 text-xs text-text-muted">{job.description}</p>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <SeverityBadge severity={job.severity} />
            <JobStatusBadge status={job.status} />
          </div>
        </div>
        <PipelineActions job={job} />
        <div className="flex gap-1 border-b border-border-soft -mb-3 pt-1">
          {TABS.map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`px-3 py-2 text-xs font-medium capitalize transition-colors ${
                tab === t ? 'border-b-2 border-accent-violet text-text-primary' : 'text-text-muted hover:text-text-secondary'
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      </CardHeader>
      <CardContent className="scrollbar-none flex-1 overflow-y-auto">
        {tab === 'overview' && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <p className="text-text-muted">Category</p>
                <p className="text-text-primary">{job.category || '—'}</p>
              </div>
              <div>
                <p className="text-text-muted">CWE / CVE</p>
                <p className="text-text-primary">{[job.cwe_id, job.cve_id].filter(Boolean).join(' / ') || '—'}</p>
              </div>
              <div>
                <p className="text-text-muted">Repository</p>
                <p className="text-text-primary">{job.repo_full_name || 'Not configured'}</p>
              </div>
              <div>
                <p className="text-text-muted">File</p>
                <p className="truncate text-text-primary">
                  {job.file_path || '—'}
                  {job.start_line ? `:${job.start_line}` : ''}
                </p>
              </div>
            </div>
            <div>
              <p className="mb-1.5 text-xs font-medium text-text-secondary">Risk explanation — {job.risk_score.toFixed(1)}/10</p>
              {riskReasons.length === 0 ? (
                <p className="text-xs text-text-muted">Not triaged yet.</p>
              ) : (
                <ul className="space-y-1">
                  {riskReasons.map((reason, i) => (
                    <li key={i} className="text-xs text-text-secondary">
                      • {reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {job.analysis_note && (
              <div>
                <p className="mb-1.5 text-xs font-medium text-text-secondary">Code analysis note</p>
                <p className="text-xs text-text-muted">{job.analysis_note}</p>
                {job.code_context && (
                  <pre className="scrollbar-none mt-2 overflow-x-auto rounded-lg border border-border bg-surface-2/60 p-3 text-xs text-text-secondary">
                    {job.code_context}
                  </pre>
                )}
              </div>
            )}
          </div>
        )}

        {tab === 'diff' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <p className="text-xs font-medium text-text-secondary">Proposed patch</p>
              {(job.ai_provider || job.is_fallback) && <PatchConfidenceBadge confidence={job.ai_confidence} isFallback={job.is_fallback} />}
            </div>
            <DiffViewer diff={job.diff} />
            {job.explanation && (
              <div>
                <p className="mb-1 text-xs font-medium text-text-secondary">AI explanation</p>
                <p className="text-xs text-text-secondary">{job.explanation}</p>
              </div>
            )}
            {job.suggested_tests && (
              <div>
                <p className="mb-1 text-xs font-medium text-text-secondary">Suggested tests (never executed — static review only)</p>
                <pre className="scrollbar-none overflow-x-auto rounded-lg border border-border bg-surface-2/60 p-3 text-xs text-text-secondary">
                  {job.suggested_tests}
                </pre>
              </div>
            )}
          </div>
        )}

        {tab === 'validation' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <ValidationStatusBadge status={job.validation_status} />
              {job.validation_status === 'failed' && (
                <span className="text-xs text-critical">Blocked — a failed validation prevents PR creation.</span>
              )}
            </div>
            {validationChecks.length === 0 ? (
              <EmptyState title="Not validated yet" icon={FileCode2} />
            ) : (
              <div className="space-y-2">
                {validationChecks.map((check, i) => (
                  <div
                    key={i}
                    className={`rounded-lg border p-3 ${check.passed ? 'border-ok/30 bg-ok/5' : 'border-critical/30 bg-critical/5'}`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium capitalize text-text-primary">{check.check.replace(/_/g, ' ')}</span>
                      <Badge className={check.passed ? 'border-ok/40 bg-ok/10 text-ok' : 'border-critical/40 bg-critical/10 text-critical'}>
                        {check.passed ? 'Pass' : 'Fail'}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-text-muted">{check.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === 'github' && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <p className="text-text-muted">Repository</p>
                <p className="text-text-primary">{job.repo_full_name || 'Not configured'}</p>
              </div>
              <div>
                <p className="text-text-muted">Base branch</p>
                <p className="text-text-primary">{job.base_branch || '—'}</p>
              </div>
              <div>
                <p className="text-text-muted">Remediation branch</p>
                <p className="flex items-center gap-1 text-text-primary">
                  <GitBranch size={12} /> {job.github_branch || 'Not created yet'}
                </p>
              </div>
              <div>
                <p className="text-text-muted">Pull request</p>
                {job.pr_url ? (
                  <a href={job.pr_url} target="_blank" rel="noreferrer" className="flex items-center gap-1 text-accent-cyan hover:underline">
                    #{job.pr_number} <ExternalLink size={12} />
                  </a>
                ) : (
                  <p className="text-text-primary">Not opened</p>
                )}
              </div>
            </div>
            {job.pr_state && <Badge>PR state: {job.pr_state}</Badge>}
            <div className="rounded-lg border border-border-soft bg-surface-2/50 p-3">
              <p className="flex items-center gap-1.5 text-xs font-medium text-text-secondary">
                <ShieldCheck size={12} /> Verification
              </p>
              <p className="mt-1 text-text-muted">
                Status: <span className="text-text-primary">{job.verification_status}</span>
              </p>
              {job.verification_note && <p className="mt-1 text-text-muted">{job.verification_note}</p>}
            </div>
            <p className="text-text-muted">
              The orchestrator never auto-merges pull requests and never pushes to the default branch — a human reviewer must merge.
            </p>
          </div>
        )}

        {tab === 'timeline' && (
          <div className="space-y-2">
            {!timeline || timeline.length === 0 ? (
              <EmptyState title="No timeline events yet" icon={History} />
            ) : (
              timeline.map((event) => (
                <div key={event.id} className="flex gap-3 rounded-lg border border-border-soft p-3">
                  <History size={14} className="mt-0.5 shrink-0 text-text-muted" />
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-text-primary">{event.event_type.replace(/_/g, ' ')}</p>
                    <p className="text-xs text-text-muted">{event.message}</p>
                    <p className="mt-1 text-[11px] text-text-muted/70">{formatDateTime(event.created_at)}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

export function RemediationCenterPage() {
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const { data: metrics } = useRemediationMetrics()

  return (
    <div className="flex h-full flex-col space-y-5">
      <PageHeader
        title="Remediation Command Center"
        description="Ingest findings from SARIF or RECONX, triage by risk, generate and validate AI patches, and open GitHub pull requests for human review. The orchestrator never auto-merges, never pushes to the default branch, and never executes AI-generated code or tests."
      />

      {metrics && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            ['Total jobs', metrics.total_jobs],
            ['Patches generated', metrics.patches_generated],
            ['Fallback patches', metrics.fallback_patches],
            ['Validations passed', metrics.validations_passed],
            ['PRs open', metrics.prs_open],
            ['Verified', metrics.verified],
          ].map(([label, value]) => (
            <Card key={label as string}>
              <CardContent className="p-3">
                <p className="text-lg font-semibold text-text-primary">{value}</p>
                <p className="text-xs text-text-muted">{label}</p>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <div className="grid min-h-[600px] flex-1 grid-cols-1 gap-4 lg:grid-cols-5">
        <div className="lg:col-span-2">
          <QueuePanel selectedId={selectedId} onSelect={setSelectedId} />
        </div>
        <div className="lg:col-span-3">
          {selectedId ? (
            <DetailPanel jobId={selectedId} />
          ) : (
            <Card className="flex h-full items-center justify-center">
              <EmptyState title="Select a job" description="Choose a remediation job from the queue to view details, diffs, and validation results." />
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}
