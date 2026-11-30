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

export interface TestCaseInfo {
  key: string
  name: string
  category: string
  description: string
  destructive: boolean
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
  created_at: string
  runs: TestRunRead[]
}

export interface CampaignCreate {
  name: string
  target_url?: string
  test_keys?: string[]
  authorized?: boolean
  allowlist?: string[]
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
  top_findings: Array<{
    id: string
    title: string
    severity: string
    confidence: string
    risk_score: number
    status: string
  }>
}
