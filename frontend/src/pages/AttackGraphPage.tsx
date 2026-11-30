import { useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap, type Edge, type Node } from 'reactflow'
import 'reactflow/dist/style.css'
import { HypothesisBadge, SeverityBadge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useAttackGraph } from '../lib/queries'

const NODE_COLORS: Record<string, string> = {
  asset: '#7c5cff',
  finding: '#f59e0b',
  threat: '#22d3ee',
}

function layoutNodes(nodes: { id: string; type: string; label: string }[]): Node[] {
  const byType = new Map<string, number>()
  return nodes.map((n) => {
    const col = n.type === 'asset' ? 0 : n.type === 'finding' ? 1 : 2
    const row = byType.get(n.type) ?? 0
    byType.set(n.type, row + 1)
    const color = NODE_COLORS[n.type] ?? '#9aa3b2'
    return {
      id: n.id,
      position: { x: col * 320, y: row * 90 },
      data: { label: n.label },
      style: {
        background: '#14161c',
        border: `1px solid ${color}55`,
        color: '#e6e9f0',
        borderRadius: 10,
        padding: '8px 12px',
        fontSize: 12,
        width: 260,
      },
    }
  })
}

export function AttackGraphPage() {
  const { data, isLoading, isError, error } = useAttackGraph()
  const [selectedPathId, setSelectedPathId] = useState<string | undefined>()

  const flowNodes = useMemo(() => layoutNodes(data?.nodes ?? []), [data])
  const flowEdges: Edge[] = useMemo(
    () =>
      (data?.edges ?? []).map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: e.confidence === 'high',
        style: { stroke: '#2a2f3a' },
        labelStyle: { fill: '#9aa3b2', fontSize: 10 },
      })),
    [data],
  )

  const selectedPath = data?.paths.find((p) => p.id === selectedPathId)

  return (
    <div className="space-y-5">
      <PageHeader
        title="Attack Graph"
        description="Correlated graph of assets, findings, and mapped threats. Multi-hop chains are surfaced as hypotheses for investigation — never presented as confirmed exploits."
      />

      {isLoading && <LoadingState label="Loading attack graph…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load attack graph.'} />}

      {data && data.nodes.length === 0 && (
        <EmptyState title="No graph data yet" description="Run a discovery scan on the Attack Surface page to populate assets and findings." />
      )}

      {data && data.nodes.length > 0 && (
        <>
          <Card className="overflow-hidden p-0">
            <div style={{ height: 480 }}>
              <ReactFlow nodes={flowNodes} edges={flowEdges} fitView proOptions={{ hideAttribution: true }}>
                <Background color="#2a2f3a" gap={20} />
                <Controls showInteractive={false} />
                <MiniMap pannable zoomable style={{ background: '#0b0d12' }} nodeColor={() => '#7c5cff'} />
              </ReactFlow>
            </div>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Hypothesized Attack Paths ({data.paths.length})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {data.paths.length === 0 ? (
                <EmptyState title="No multi-hop chains correlated yet" />
              ) : (
                data.paths.map((p) => (
                  <div key={p.id} className="rounded-lg border border-border-soft">
                    <button
                      onClick={() => setSelectedPathId(p.id === selectedPathId ? undefined : p.id)}
                      className="flex w-full items-center justify-between px-3 py-2 text-left text-sm hover:bg-surface-2/50"
                    >
                      <span className="font-medium text-text-primary">{p.name}</span>
                      <div className="flex items-center gap-2">
                        <HypothesisBadge />
                        <SeverityBadge severity={p.severity} />
                      </div>
                    </button>
                    {selectedPathId === p.id && (
                      <div className="border-t border-border-soft p-3 text-sm text-text-secondary">{p.explanation}</div>
                    )}
                  </div>
                ))
              )}
              {selectedPath === undefined && data.paths.length > 0 && (
                <p className="pt-1 text-xs text-text-muted">Click a path to view the correlation rationale.</p>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  )
}
