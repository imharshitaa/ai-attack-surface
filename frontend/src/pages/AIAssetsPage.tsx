import { Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Badge, SeverityBadge, SimulatedBadge } from '../components/ui/Badge'
import { Card } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { Table, Tbody, Td, Th, Thead, Tr } from '../components/ui/Table'
import { useAssets } from '../lib/queries'
import { relativeTime } from '../lib/utils'

export function AIAssetsPage() {
  const [search, setSearch] = useState('')
  const [riskLevel, setRiskLevel] = useState('')
  const { data, isLoading, isError, error } = useAssets()

  const filtered = useMemo(() => {
    if (!data) return []
    return data.filter((asset) => {
      const matchesSearch =
        !search ||
        asset.name.toLowerCase().includes(search.toLowerCase()) ||
        asset.asset_type.toLowerCase().includes(search.toLowerCase())
      const matchesRisk = !riskLevel || asset.risk_level === riskLevel
      return matchesSearch && matchesRisk
    })
  }, [data, search, riskLevel])

  return (
    <div>
      <PageHeader
        title="AI Assets"
        description="Inventory of AI/ML infrastructure discovered across local, container, Kubernetes, and cloud sources."
      />

      <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1 sm:max-w-xs">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted" size={14} />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search assets…"
            className="w-full rounded-lg border border-border bg-surface-2 py-1.5 pl-8 pr-3 text-sm text-text-primary placeholder:text-text-muted focus:border-accent-violet focus:outline-none"
          />
        </div>
        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
        >
          <option value="">All risk levels</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      {isLoading && <LoadingState label="Loading assets…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load assets.'} />}

      {data && filtered.length === 0 && (
        <EmptyState
          title={data.length === 0 ? 'No assets discovered yet' : 'No assets match your filters'}
          description={data.length === 0 ? 'Run a discovery scan from Command Center or Attack Surface to populate this inventory.' : undefined}
        />
      )}

      {data && filtered.length > 0 && (
        <Card>
          <Table>
            <Thead>
              <Tr>
                <Th>Name</Th>
                <Th>Type</Th>
                <Th>Discovery Source</Th>
                <Th>Exposure</Th>
                <Th>Risk</Th>
                <Th>Last Seen</Th>
              </Tr>
            </Thead>
            <Tbody>
              {filtered.map((asset) => (
                <Tr key={asset.id}>
                  <Td>
                    <Link to={`/assets/${asset.id}`} className="font-medium text-text-primary hover:text-accent-violet">
                      {asset.name}
                    </Link>
                  </Td>
                  <Td>{asset.asset_type}</Td>
                  <Td>
                    <div className="flex items-center gap-1.5">
                      {asset.discovery_source}
                      {asset.is_simulated && <SimulatedBadge />}
                    </div>
                  </Td>
                  <Td>{asset.public_exposure ? <Badge className="border-critical/40 bg-critical/10 text-critical">Public</Badge> : <Badge>Private</Badge>}</Td>
                  <Td>
                    <SeverityBadge severity={asset.risk_level} />
                  </Td>
                  <Td>{relativeTime(asset.last_seen)}</Td>
                </Tr>
              ))}
            </Tbody>
          </Table>
        </Card>
      )}
    </div>
  )
}
