export interface AssetRead {
  id: string
  name: string
  asset_type: string
  classification: string
  discovery_source: string
  endpoint: string
  status: string
  auth_status: string
  cloud_provider: string
  region: string
  subnet: string
  gpu_enabled: boolean
  public_exposure: boolean
  is_simulated: boolean
  risk_level: string
  risk_score: number
  evidence: string
  first_seen: string
  last_seen: string
  scan_count: number
}

export interface RelationshipRead {
  id: string
  source_asset_id: string
  target_asset_id: string
  relationship_type: string
  evidence: string
  confidence: string
}

export interface AssetDetail extends AssetRead {
  relationships: RelationshipRead[]
  finding_count: number
}

export interface FindingRead {
  id: string
  asset_id: string | null
  title: string
  description: string
  category: string
  severity: string
  risk_score: number
  confidence: string
  evidence: string
  detection_source: string
  threat_id: string | null
  vulnerability_id: string | null
  framework_mapping: string
  remediation_text: string
  attack_path: string
  status: string
  scan_id: string | null
  created_at: string
  updated_at: string
}

export interface ThreatRead {
  id: string
  name: string
  category: string
  description: string
  severity: string
  mitre_atlas_tactic: string
  mitre_atlas_technique: string
  owasp_genai_id: string
  affected_components: string
  mitigations: string
  test_case_refs: string
}

export interface VulnerabilityRead {
  id: string
  title: string
  description: string
  cve_id: string
  cwe_id: string
  cvss_score: number
  affected_component: string
  source: string
}

export interface ScanRead {
  id: string
  scan_type: string
  flags: string
  started_at: string
  completed_at: string | null
  assets_found: number
  findings_found: number
  status: string
}

export interface ScanRequest {
  include_docker?: boolean
  include_http?: boolean
  include_nmap?: boolean
  network_target?: string
  include_kubernetes?: boolean
  include_cloud_discovery?: boolean
  include_cloud_logs?: boolean
}

export const APP_TYPES = ['llm', 'rag', 'agent', 'api', 'vector_db'] as const
export type AppType = (typeof APP_TYPES)[number]

export const TEST_INTENSITIES = ['light', 'standard', 'thorough'] as const
export type TestIntensity = (typeof TEST_INTENSITIES)[number]

export const AUTH_TYPES = ['none', 'bearer', 'api_key', 'basic', 'header'] as const
export type AuthType = (typeof AUTH_TYPES)[number]

export interface TestCaseInfo {
  key: string
  name: string
  category: string
  description: string
  destructive: boolean
  app_types: string[]
}

export interface TestRunRead {
  id: string
  campaign_id: string
  test_key: string
  category: string
  status: string
  severity: string
  risk_score: number
  is_simulated: boolean
  result_summary: string
  remediation_text: string
  outcome: string
  confidence: string
  finding_id: string | null
  started_at: string
  completed_at: string | null
}

export interface CampaignRead {
  id: string
  name: string
  target_url: string
  scope_config: string
  authorized: boolean
  status: string
  app_type: string
  asset_id: string | null
  intensity: string
  auth_type: string
  auth_header_name: string
  notes: string
  cancel_requested: boolean
  created_at: string
  runs: TestRunRead[]
}

export interface CampaignCreate {
  name: string
  target_url?: string
  test_keys?: string[]
  authorized?: boolean
  allowlist?: string[]
  app_type?: string
  intensity?: string
  auth_type?: string
  auth_header_name?: string
  notes?: string
}

export interface RunCampaignRequest {
  auth_value?: string
}

export interface DashboardSummary {
  total_assets: number
  total_findings: number
  simulated_asset_count: number
  public_exposure_count: number
  assets_by_risk_level: Record<string, number>
  findings_by_severity: Record<string, number>
  findings_by_status: Record<string, number>
  findings_by_confidence: Record<string, number>
  anomaly_flags: Record<string, boolean>
  total_remediation_jobs: number
  remediation_jobs_by_status: Record<string, number>
  prs_open_count: number
  recent_scans: Array<{
    id: string
    scan_type: string
    status: string
    assets_found: number
    findings_found: number
    started_at: string
    completed_at: string | null
  }>
  top_risk_assets: Array<{
    id: string
    name: string
    asset_type: string
    risk_level: string
    risk_score: number
    is_simulated: boolean
  }>
}

export interface GraphNode {
  id: string
  type: string
  label: string
  [key: string]: unknown
}

export interface GraphEdge {
  id: string
  source: string
  target: string
  type: string
  label: string
  confidence: string
}

export interface AttackPathRead {
  id: string
  name: string
  nodes: string
  edges: string
  hypothesis: boolean
  severity: string
  explanation: string
  created_at: string
}

export interface GraphResponse {
  nodes: GraphNode[]
  edges: GraphEdge[]
  paths: AttackPathRead[]
}

export interface ChatSource {
  type: string
  id: string
  label: string
}

export interface ChatResponse {
  answer: string
  sources: ChatSource[]
  provider: string
}

export interface RemediationRead {
  id: string
  finding_id: string
  recommendation: string
  status: string
  verified: boolean
  verified_at: string | null
  created_at: string
}

export interface VerifyResult {
  remediation: RemediationRead
  note: string
}

export interface ExecutiveSummary {
  total_findings: number
  severity_counts: Record<string, number>
  confidence_counts: Record<string, number>
  remediations_open: number
  remediations_resolved: number
  redteam_campaigns_run: number
  remediation_orchestrator: {
    total_jobs: number
    patches_generated: number
    fallback_patches: number
    validations_passed: number
    prs_opened: number
    verified: number
  }
  testing_lab: {
    campaigns_run: number
    tests_executed: number
    vulnerabilities_confirmed: number
    requires_review: number
    live_tests_run: number
    simulated_tests_run: number
  }
  top_findings: Array<{
    id: string
    title: string
    severity: string
    confidence: string
    risk_score: number
    status: string
  }>
}

export const REMEDIATION_JOB_STATUSES = [
  'queued',
  'triaged',
  'analyzed',
  'patch_generated',
  'validated',
  'pr_open',
  'verified',
  'failed',
  'rejected',
] as const

export interface RemediationTimelineEventRead {
  id: string
  job_id: string
  event_type: string
  message: string
  created_at: string
}

export interface RemediationValidationCheck {
  check: string
  passed: boolean
  detail: string
}

export interface RemediationJobRead {
  id: string
  finding_id: string | null
  source: string
  external_fingerprint: string

  title: string
  description: string
  category: string
  severity: string
  cwe_id: string
  cve_id: string

  risk_score: number
  risk_explanation: string

  repo_full_name: string
  base_branch: string
  file_path: string
  start_line: number | null
  end_line: number | null

  code_context: string
  dependency_context: string
  analysis_note: string

  ai_provider: string
  ai_confidence: number
  diff: string
  explanation: string
  suggested_tests: string
  is_fallback: boolean

  validation_status: string
  validation_results: string

  authorized: boolean
  github_branch: string
  pr_number: number | null
  pr_url: string
  pr_state: string

  verification_status: string
  verification_note: string

  status: string
  created_at: string
  updated_at: string
}

export interface SarifImportResult {
  imported: number
  skipped_duplicates: number
  jobs: RemediationJobRead[]
}

export interface RemediationMetrics {
  total_jobs: number
  jobs_by_status: Record<string, number>
  jobs_by_severity: Record<string, number>
  patches_generated: number
  fallback_patches: number
  validations_passed: number
  validations_failed: number
  prs_open: number
  prs_total: number
  verified: number
}
