import { Search } from 'lucide-react'
import { useState } from 'react'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useThreatCategories, useThreats } from '../lib/queries'

export function ThreatIntelligencePage() {
  const [q, setQ] = useState('')
  const [category, setCategory] = useState('')
  const { data: categories } = useThreatCategories()
  const { data: threats, isLoading, isError, error } = useThreats({ q, category })

  return (
    <div>
      <PageHeader
        title="Threat Intelligence"
        description="Curated AI/LLM threat library mapped to MITRE ATLAS and OWASP Top 10 for LLM Applications where a mapping is actually documented. This is a reference library, not a live threat feed — spot-check identifiers against atlas.mitre.org / owasp.org before treating as authoritative."
      />

      <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1 sm:max-w-xs">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted" size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search threats…"
            className="w-full rounded-lg border border-border bg-surface-2 py-1.5 pl-8 pr-3 text-sm text-text-primary placeholder:text-text-muted focus:border-accent-violet focus:outline-none"
          />
        </div>
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-lg border border-border bg-surface-2 px-3 py-1.5 text-sm text-text-primary focus:border-accent-violet focus:outline-none"
        >
          <option value="">All categories</option>
          {categories?.map((c) => (
            <option key={c} value={c}>
              {c.replace(/_/g, ' ')}
            </option>
          ))}
        </select>
      </div>

      {isLoading && <LoadingState label="Loading threat library…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load threats.'} />}
      {threats && threats.length === 0 && <EmptyState title="No threats match your search" />}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {threats?.map((threat) => (
          <Card key={threat.id}>
            <CardHeader>
              <CardTitle>{threat.name}</CardTitle>
              <SeverityBadge severity={threat.severity} />
            </CardHeader>
            <CardContent className="space-y-2">
              <p className="text-sm text-text-secondary">{threat.description}</p>
              <div className="flex flex-wrap gap-1.5">
                <Badge>{threat.category.replace(/_/g, ' ')}</Badge>
                {threat.owasp_genai_id && <Badge>OWASP {threat.owasp_genai_id}</Badge>}
                {threat.mitre_atlas_tactic && <Badge>ATLAS: {threat.mitre_atlas_tactic}</Badge>}
              </div>
              {threat.mitre_atlas_technique && <p className="text-xs text-text-muted">Technique: {threat.mitre_atlas_technique}</p>}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}
