import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from './api'
import type { CampaignCreate, ScanRequest } from './types'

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
    mutationFn: (id: string) => api.runCampaign(id),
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
