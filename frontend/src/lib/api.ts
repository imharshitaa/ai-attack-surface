import {
  DEMO_ASSET_DETAILS,
  DEMO_ASSETS,
  DEMO_CAMPAIGNS,
  DEMO_DASHBOARD_SUMMARY,
  DEMO_EXECUTIVE_SUMMARY,
  DEMO_FINDINGS,
  DEMO_GRAPH,
  DEMO_REMEDIATION_JOBS,
  DEMO_REMEDIATION_METRICS,
  DEMO_REMEDIATION_TIMELINE,
  DEMO_REMEDIATIONS,
  DEMO_SCANS,
  DEMO_TEST_CASES,
  DEMO_THREAT_CATEGORIES,
  DEMO_THREATS,
  DEMO_VULNERABILITIES,
} from './demoFixtures'
import { isDemoMode } from './demoMode'
import type {
  AssetDetail,
  AssetRead,
  CampaignCreate,
  CampaignRead,
  ChatResponse,
  DashboardSummary,
  ExecutiveSummary,
  FindingRead,
  GraphResponse,
  RemediationJobRead,
  RemediationMetrics,
  RemediationRead,
  RemediationTimelineEventRead,
  RunCampaignRequest,
  SarifImportResult,
  ScanRead,
  ScanRequest,
  TestCaseInfo,
  ThreatRead,
  VerifyResult,
  VulnerabilityRead,
} from './types'

const BASE = `${import.meta.env.BASE_URL}api`

const BACKEND_REQUIRED = 'This action requires a connected RECONX backend — not available in this static demo.'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`${res.status} ${res.statusText}: ${text}`)
  }
  if (res.status === 204) return undefined as T
  return res.json() as Promise<T>
}

function qs(params: Record<string, string | undefined | boolean>): string {
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  if (entries.length === 0) return ''
  const search = new URLSearchParams(entries.map(([k, v]) => [k, String(v)]))
  return `?${search.toString()}`
}

function demoReject<T = never>(): Promise<T> {
  return Promise.reject(new Error(BACKEND_REQUIRED))
}

export const api = {
  health: () => request<{ status: string; service: string }>('/health'),

  dashboardSummary: () =>
    isDemoMode() ? Promise.resolve(DEMO_DASHBOARD_SUMMARY) : request<DashboardSummary>('/dashboard/summary'),

  listAssets: (params: { q?: string; risk_level?: string; asset_type?: string; discovery_source?: string } = {}) =>
    isDemoMode() ? Promise.resolve(DEMO_ASSETS) : request<AssetRead[]>(`/assets${qs(params)}`),
  getAsset: (id: string) =>
    isDemoMode()
      ? DEMO_ASSET_DETAILS[id]
        ? Promise.resolve(DEMO_ASSET_DETAILS[id])
        : Promise.reject(new Error('Asset not found in demo data.'))
      : request<AssetDetail>(`/assets/${id}`),

  listFindings: (
    params: { severity?: string; status?: string; category?: string; confidence?: string; asset_id?: string } = {},
  ) => (isDemoMode() ? Promise.resolve(DEMO_FINDINGS) : request<FindingRead[]>(`/findings${qs(params)}`)),
  getFinding: (id: string) =>
    isDemoMode()
      ? Promise.resolve(DEMO_FINDINGS.find((f) => f.id === id)!)
      : request<FindingRead>(`/findings/${id}`),
  updateFindingStatus: (id: string, status: string) =>
    isDemoMode()
      ? demoReject<FindingRead>()
      : request<FindingRead>(`/findings/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),

  listThreats: (params: { q?: string; category?: string; framework?: string } = {}) =>
    isDemoMode() ? Promise.resolve(DEMO_THREATS) : request<ThreatRead[]>(`/threats${qs(params)}`),
  listThreatCategories: () => (isDemoMode() ? Promise.resolve(DEMO_THREAT_CATEGORIES) : request<string[]>('/threats/categories')),
  getThreat: (id: string) =>
    isDemoMode() ? Promise.resolve(DEMO_THREATS.find((t) => t.id === id)!) : request<ThreatRead>(`/threats/${id}`),

  listVulnerabilities: (params: { source?: string } = {}) =>
    isDemoMode() ? Promise.resolve(DEMO_VULNERABILITIES) : request<VulnerabilityRead[]>(`/vulnerabilities${qs(params)}`),

  listScans: () => (isDemoMode() ? Promise.resolve(DEMO_SCANS) : request<ScanRead[]>('/scans')),
  runScan: (body: ScanRequest) =>
    isDemoMode() ? demoReject<ScanRead>() : request<ScanRead>('/scans/run', { method: 'POST', body: JSON.stringify(body) }),

  listTestCases: () => (isDemoMode() ? Promise.resolve(DEMO_TEST_CASES) : request<TestCaseInfo[]>('/redteam/test-cases')),
  listCampaigns: () => (isDemoMode() ? Promise.resolve(DEMO_CAMPAIGNS) : request<CampaignRead[]>('/redteam/campaigns')),
  getCampaign: (id: string) =>
    isDemoMode()
      ? Promise.resolve(DEMO_CAMPAIGNS.find((c) => c.id === id)!)
      : request<CampaignRead>(`/redteam/campaigns/${id}`),
  createCampaign: (body: CampaignCreate) =>
    isDemoMode()
      ? demoReject<CampaignRead>()
      : request<CampaignRead>('/redteam/campaigns', { method: 'POST', body: JSON.stringify(body) }),
  runCampaign: (id: string, body?: RunCampaignRequest) =>
    isDemoMode()
      ? demoReject<CampaignRead>()
      : request<CampaignRead>(`/redteam/campaigns/${id}/run`, {
          method: 'POST',
          body: body ? JSON.stringify(body) : undefined,
        }),
  cancelCampaign: (id: string) =>
    isDemoMode() ? demoReject<CampaignRead>() : request<CampaignRead>(`/redteam/campaigns/${id}/cancel`, { method: 'POST' }),

  getAttackGraph: () => (isDemoMode() ? Promise.resolve(DEMO_GRAPH) : request<GraphResponse>('/attack-graph')),

  copilotChat: (message: string) =>
    isDemoMode()
      ? demoReject<ChatResponse>()
      : request<ChatResponse>('/copilot/chat', { method: 'POST', body: JSON.stringify({ message }) }),

  listRemediations: (params: { status?: string } = {}) =>
    isDemoMode() ? Promise.resolve(DEMO_REMEDIATIONS) : request<RemediationRead[]>(`/remediation${qs(params)}`),
  createRemediation: (finding_id: string, recommendation?: string) =>
    isDemoMode()
      ? demoReject<RemediationRead>()
      : request<RemediationRead>('/remediation', { method: 'POST', body: JSON.stringify({ finding_id, recommendation }) }),
  updateRemediationStatus: (id: string, status: string) =>
    isDemoMode()
      ? demoReject<RemediationRead>()
      : request<RemediationRead>(`/remediation/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  verifyRemediation: (id: string) =>
    isDemoMode() ? demoReject<VerifyResult>() : request<VerifyResult>(`/remediation/${id}/verify`, { method: 'POST' }),

  listRemediationJobs: (params: { status?: string; severity?: string } = {}) =>
    isDemoMode()
      ? Promise.resolve(DEMO_REMEDIATION_JOBS)
      : request<RemediationJobRead[]>(`/remediation-jobs${qs(params)}`),
  getRemediationJob: (id: string) =>
    isDemoMode()
      ? Promise.resolve(DEMO_REMEDIATION_JOBS.find((j) => j.id === id)!)
      : request<RemediationJobRead>(`/remediation-jobs/${id}`),
  getRemediationJobTimeline: (id: string) =>
    isDemoMode()
      ? Promise.resolve(DEMO_REMEDIATION_TIMELINE[id] ?? [])
      : request<RemediationTimelineEventRead[]>(`/remediation-jobs/${id}/timeline`),
  remediationMetrics: () =>
    isDemoMode() ? Promise.resolve(DEMO_REMEDIATION_METRICS) : request<RemediationMetrics>('/remediation-jobs/metrics'),
  importSarif: (sarif: unknown, repo_full_name?: string, base_branch?: string) =>
    isDemoMode()
      ? demoReject<SarifImportResult>()
      : request<SarifImportResult>('/remediation-jobs/import/sarif', {
          method: 'POST',
          body: JSON.stringify({ sarif, repo_full_name, base_branch }),
        }),
  syncRECONXFindings: () =>
    isDemoMode()
      ? demoReject<RemediationJobRead[]>()
      : request<RemediationJobRead[]>('/remediation-jobs/sync', { method: 'POST' }),
  triageJob: (id: string) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/triage`, { method: 'POST' }),
  analyzeJob: (id: string, body: { repo_full_name?: string; base_branch?: string; file_path?: string } = {}) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/analyze`, { method: 'POST', body: JSON.stringify(body) }),
  generatePatch: (id: string) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/generate-patch`, { method: 'POST' }),
  validateJob: (id: string) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/validate`, { method: 'POST' }),
  authorizeJob: (id: string, authorized: boolean) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/authorize`, {
          method: 'POST',
          body: JSON.stringify({ authorized }),
        }),
  createRemediationPr: (id: string) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/create-pr`, { method: 'POST' }),
  verifyRemediationJob: (id: string) =>
    isDemoMode()
      ? demoReject<RemediationJobRead>()
      : request<RemediationJobRead>(`/remediation-jobs/${id}/verify`, { method: 'POST' }),

  executiveSummary: () =>
    isDemoMode() ? Promise.resolve(DEMO_EXECUTIVE_SUMMARY) : request<ExecutiveSummary>('/reports/executive-summary'),
  exportFindingsUrl: (format: 'csv' | 'json') =>
    isDemoMode() ? `${import.meta.env.BASE_URL}demo/findings-demo.${format}` : `${BASE}/reports/export?format=${format}`,
}
