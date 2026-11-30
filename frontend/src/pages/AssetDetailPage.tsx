import { ArrowLeft } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { Badge, SeverityBadge, SimulatedBadge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useAsset, useFindings } from '../lib/queries'
import { formatDateTime } from '../lib/utils'

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div>
      <p className="text-xs text-text-muted">{label}</p>
      <p className="text-sm text-text-primary">{value || '—'}</p>
    </div>
  )
}

export function AssetDetailPage() {
  const { assetId } = useParams()
  const { data: asset, isLoading, isError, error } = useAsset(assetId)
  const { data: findings } = useFindings({ asset_id: assetId })

  return (
    <div>
      <Link to="/assets" className="mb-4 inline-flex items-center gap-1.5 text-sm text-text-secondary hover:text-text-primary">
        <ArrowLeft size={14} /> Back to AI Assets
      </Link>

      {isLoading && <LoadingState label="Loading asset…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load asset.'} />}

      {asset && (
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <CardTitle className="text-base">{asset.name}</CardTitle>
                {asset.is_simulated && <SimulatedBadge />}
              </div>
              <SeverityBadge severity={asset.risk_level} />
            </CardHeader>
            <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
              <Field label="Asset Type" value={asset.asset_type} />
              <Field label="Classification" value={asset.classification} />
              <Field label="Discovery Source" value={asset.discovery_source} />
              <Field label="Endpoint" value={asset.endpoint} />
              <Field label="Status" value={asset.status} />
              <Field label="Auth Status" value={asset.auth_status} />
              <Field label="Public Exposure" value={asset.public_exposure ? 'Yes' : 'No'} />
              <Field label="GPU Enabled" value={asset.gpu_enabled ? 'Yes' : 'No'} />
              <Field label="Cloud Provider" value={asset.cloud_provider} />
              <Field label="Region" value={asset.region} />
              <Field label="Risk Score" value={`${asset.risk_score} / 10`} />
              <Field label="Scan Count" value={asset.scan_count} />
              <Field label="First Seen" value={formatDateTime(asset.first_seen)} />
              <Field label="Last Seen" value={formatDateTime(asset.last_seen)} />
            </CardContent>
          </Card>

          {asset.evidence && (
            <Card>
              <CardHeader>
                <CardTitle>Evidence</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="whitespace-pre-wrap font-mono text-xs text-text-secondary">{asset.evidence}</p>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader>
              <CardTitle>Observed Relationships ({asset.relationships.length})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {asset.relationships.length === 0 ? (
                <EmptyState title="No observed relationships to other assets" />
              ) : (
                asset.relationships.map((rel) => (
                  <div key={rel.id} className="flex items-center justify-between rounded-lg border border-border-soft px-3 py-2 text-sm">
                    <span className="text-text-primary">{rel.relationship_type.replace(/_/g, ' ')}</span>
                    <Badge>{rel.confidence}</Badge>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Findings ({asset.finding_count})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {!findings || findings.length === 0 ? (
                <EmptyState title="No findings linked to this asset" />
              ) : (
                findings.map((finding) => (
                  <div key={finding.id} className="rounded-lg border border-border-soft px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-sm font-medium text-text-primary">{finding.title}</p>
                      <SeverityBadge severity={finding.severity} />
                    </div>
                    <p className="mt-1 text-xs text-text-muted">{finding.description}</p>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  )
}
