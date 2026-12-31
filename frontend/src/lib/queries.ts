import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from './api'
import type { CampaignCreate, RunCampaignRequest, ScanRequest } from './types'

export function useDashboardSummary() {
  return useQuery({ queryKey: ['dashboard-summary'], queryFn: api.dashboardSummary, refetchInterval: 15000 })
}

export function useAssets(params: Parameters<typeof api.listAssets>[0] = {}) {
  return useQuery({ queryKey: ['assets', params], queryFn: () => api.listAssets(params) })
}

export function useAsset(id: string | undefined) {
  return useQuery({ queryKey: ['asset', id], queryFn: () => api.getAsset(id as string), enabled: !!id })
}

export function useFindings(params: Parameters<typeof api.listFindings>[0] = {}) {
  return useQuery({ queryKey: ['findings', params], queryFn: () => api.listFindings(params) })
}

export function useUpdateFindingStatus() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => api.updateFindingStatus(id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['findings'] })
      qc.invalidateQueries({ queryKey: ['dashboard-summary'] })
    },
  })
}

export function useThreats(params: Parameters<typeof api.listThreats>[0] = {}) {
  return useQuery({ queryKey: ['threats', params], queryFn: () => api.listThreats(params) })
}

export function useThreatCategories() {
  return useQuery({ queryKey: ['threat-categories'], queryFn: api.listThreatCategories })
}

export function useVulnerabilities(params: Parameters<typeof api.listVulnerabilities>[0] = {}) {
  return useQuery({ queryKey: ['vulnerabilities', params], queryFn: () => api.listVulnerabilities(params) })
}

export function useScans() {
  return useQuery({ queryKey: ['scans'], queryFn: api.listScans })
}

export function useRunScan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: ScanRequest) => api.runScan(body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scans'] })
      qc.invalidateQueries({ queryKey: ['assets'] })
      qc.invalidateQueries({ queryKey: ['findings'] })
      qc.invalidateQueries({ queryKey: ['dashboard-summary'] })
      qc.invalidateQueries({ queryKey: ['attack-graph'] })
    },
  })
}

export function useTestCases() {
  return useQuery({ queryKey: ['test-cases'], queryFn: api.listTestCases })
}

export function useCampaigns() {
  return useQuery({ queryKey: ['campaigns'], queryFn: api.listCampaigns, refetchInterval: 5000 })
}

export function useCampaign(id: string | undefined) {
  return useQuery({
    queryKey: ['campaign', id],
    queryFn: () => api.getCampaign(id as string),
    enabled: !!id,
    refetchInterval: 3000,
  })
}

export function useCreateCampaign() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: CampaignCreate) => api.createCampaign(body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['campaigns'] }),
  })
}

export function useRunCampaign() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body?: RunCampaignRequest }) => api.runCampaign(id, body),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: ['campaigns'] })
      qc.invalidateQueries({ queryKey: ['campaign', id] })
    },
  })
}

export function useCancelCampaign() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.cancelCampaign(id),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: ['campaigns'] })
      qc.invalidateQueries({ queryKey: ['campaign', id] })
    },
  })
}

export function useAttackGraph() {
  return useQuery({ queryKey: ['attack-graph'], queryFn: api.getAttackGraph })
}

export function useRemediations(params: Parameters<typeof api.listRemediations>[0] = {}) {
  return useQuery({ queryKey: ['remediations', params], queryFn: () => api.listRemediations(params) })
}

export function useCreateRemediation() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ findingId, recommendation }: { findingId: string; recommendation?: string }) =>
      api.createRemediation(findingId, recommendation),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['remediations'] }),
  })
}

export function useUpdateRemediationStatus() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => api.updateRemediationStatus(id, status),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['remediations'] }),
  })
}

export function useVerifyRemediation() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.verifyRemediation(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['remediations'] })
      qc.invalidateQueries({ queryKey: ['findings'] })
    },
  })
}

export function useExecutiveSummary() {
  return useQuery({ queryKey: ['executive-summary'], queryFn: api.executiveSummary })
}

function invalidateRemediationJob(qc: ReturnType<typeof useQueryClient>, id: string) {
  qc.invalidateQueries({ queryKey: ['remediation-jobs'] })
  qc.invalidateQueries({ queryKey: ['remediation-job', id] })
  qc.invalidateQueries({ queryKey: ['remediation-job-timeline', id] })
  qc.invalidateQueries({ queryKey: ['remediation-metrics'] })
  qc.invalidateQueries({ queryKey: ['dashboard-summary'] })
  qc.invalidateQueries({ queryKey: ['executive-summary'] })
}

export function useRemediationJobs(params: Parameters<typeof api.listRemediationJobs>[0] = {}) {
  return useQuery({ queryKey: ['remediation-jobs', params], queryFn: () => api.listRemediationJobs(params) })
}

export function useRemediationJob(id: string | undefined) {
  return useQuery({
    queryKey: ['remediation-job', id],
    queryFn: () => api.getRemediationJob(id as string),
    enabled: !!id,
  })
}

export function useRemediationJobTimeline(id: string | undefined) {
  return useQuery({
    queryKey: ['remediation-job-timeline', id],
    queryFn: () => api.getRemediationJobTimeline(id as string),
    enabled: !!id,
  })
}

export function useRemediationMetrics() {
  return useQuery({ queryKey: ['remediation-metrics'], queryFn: api.remediationMetrics, refetchInterval: 15000 })
}

export function useImportSarif() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ sarif, repoFullName, baseBranch }: { sarif: unknown; repoFullName?: string; baseBranch?: string }) =>
      api.importSarif(sarif, repoFullName, baseBranch),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['remediation-jobs'] })
      qc.invalidateQueries({ queryKey: ['remediation-metrics'] })
      qc.invalidateQueries({ queryKey: ['dashboard-summary'] })
    },
  })
}

export function useSyncRECONXFindings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => api.syncRECONXFindings(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['remediation-jobs'] })
      qc.invalidateQueries({ queryKey: ['remediation-metrics'] })
      qc.invalidateQueries({ queryKey: ['dashboard-summary'] })
    },
  })
}

export function useTriageJob() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.triageJob(id),
    onSuccess: (_data, id) => invalidateRemediationJob(qc, id),
  })
}

export function useAnalyzeJob() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, body = {} }: { id: string; body?: Parameters<typeof api.analyzeJob>[1] }) => api.analyzeJob(id, body),
    onSuccess: (_data, { id }) => invalidateRemediationJob(qc, id),
  })
}

export function useGeneratePatch() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.generatePatch(id),
    onSuccess: (_data, id) => invalidateRemediationJob(qc, id),
  })
}

export function useValidateJob() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.validateJob(id),
    onSuccess: (_data, id) => invalidateRemediationJob(qc, id),
  })
}

export function useAuthorizeJob() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, authorized }: { id: string; authorized: boolean }) => api.authorizeJob(id, authorized),
    onSuccess: (_data, { id }) => invalidateRemediationJob(qc, id),
  })
}

export function useCreateRemediationPr() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.createRemediationPr(id),
    onSuccess: (_data, id) => invalidateRemediationJob(qc, id),
  })
}

export function useVerifyRemediationJob() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.verifyRemediationJob(id),
    onSuccess: (_data, id) => invalidateRemediationJob(qc, id),
  })
}
