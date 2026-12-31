import { ArrowRight, Cloud, FlaskConical, ShieldAlert, Sparkles, Waypoints } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Badge } from '../ui/Badge'
import { Card, CardContent } from '../ui/Card'
import { DEMO_CAMPAIGNS, DEMO_SHOWCASE } from '../../lib/demoFixtures'

const STAT_TILES = [
  { key: 'discoveredAssets', label: 'Discovered assets', icon: Cloud, tone: 'bg-accent-violet/15 text-accent-violet' },
  { key: 'completedTests', label: 'Completed tests', icon: FlaskConical, tone: 'bg-accent-cyan/15 text-accent-cyan' },
  { key: 'sampleFindings', label: 'Sample findings', icon: ShieldAlert, tone: 'bg-high/15 text-high' },
  { key: 'attackPaths', label: 'Attack paths', icon: Waypoints, tone: 'bg-critical/15 text-critical' },
] as const

export function DemoResultsShowcase() {
  const campaigns = DEMO_SHOWCASE.campaignIds
    .map((id) => DEMO_CAMPAIGNS.find((c) => c.id === id))
    .filter((c): c is NonNullable<typeof c> => Boolean(c))

  return (
    <Card>
      <CardContent className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles size={18} className="text-accent-violet" />
            <h2 className="text-base font-semibold text-text-primary">RECONX Demo Results</h2>
          </div>
          <Badge className="border-accent-violet/40 bg-accent-violet/10 text-accent-violet">Sample data loaded</Badge>
        </div>

        <div>
          <p className="text-xs font-semibold tracking-wide text-text-muted uppercase">Example environment</p>
          <p className="text-lg font-semibold text-text-primary">{DEMO_SHOWCASE.environmentName}</p>
        </div>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {STAT_TILES.map(({ key, label, icon: Icon, tone }) => (
            <div key={key} className="flex items-center gap-3 rounded-lg border border-border-soft bg-surface-2/50 px-3 py-2.5">
              <div className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${tone}`}>
                <Icon size={16} />
              </div>
              <div>
                <p className="text-lg font-semibold text-text-primary">{DEMO_SHOWCASE.stats[key]}</p>
                <p className="text-xs text-text-muted">{label}</p>
              </div>
            </div>
          ))}
        </div>

        <div>
          <p className="mb-2 text-xs font-semibold tracking-wide text-text-muted uppercase">Completed campaigns</p>
          <div className="space-y-2">
            {campaigns.map((campaign, i) => {
              const findingCount = campaign.runs.filter((r) => r.finding_id).length
              return (
                <Link
                  key={campaign.id}
                  to={`/testing-lab?campaign=${campaign.id}`}
                  className="flex items-center justify-between gap-3 rounded-lg border border-border-soft bg-surface-2/50 px-3 py-2.5 hover:bg-surface-2"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-text-primary">
                      {i + 1}. {campaign.name}
                    </p>
                    <p className="truncate text-xs text-text-muted">
                      {campaign.runs.length} tests · {findingCount} finding{findingCount === 1 ? '' : 's'}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Badge className="border-ok/40 bg-ok/10 text-ok">Completed</Badge>
                    <span className="flex items-center gap-1 text-xs whitespace-nowrap text-accent-cyan">
                      Detailed evidence <ArrowRight size={12} />
                    </span>
                  </div>
                </Link>
              )
            })}
          </div>
        </div>

        <p className="text-xs text-text-muted">Illustrative demo data, not actual scan results.</p>
      </CardContent>
    </Card>
  )
}
