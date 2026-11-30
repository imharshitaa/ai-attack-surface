import { ShieldX } from 'lucide-react'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useVulnerabilities } from '../lib/queries'

export function VulnerabilitiesPage() {
  const { data, isLoading, isError, error } = useVulnerabilities()

  return (
    <div>
      <PageHeader
        title="Vulnerabilities"
        description="Catalog entries backed by a real CVE/CWE/CVSS identifier. Discovery and red-team findings alone are never auto-promoted here — this platform never invents a CVE/CWE/CVSS mapping."
      />

      {isLoading && <LoadingState label="Loading vulnerability catalog…" />}
      {isError && <ErrorState message={error instanceof Error ? error.message : 'Failed to load vulnerabilities.'} />}

      {data && data.length === 0 && (
        <EmptyState
          icon={ShieldX}
          title="No catalog-backed vulnerabilities recorded"
          description="This is expected in a fresh deployment: this platform only lists a vulnerability here when it is backed by a real, verified CVE/CWE entry — it does not fabricate identifiers from discovery findings. Review Attack Surface and Red Team Laboratory findings for observed exposures and suspected weaknesses instead."
        />
      )}

      {data && data.length > 0 && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {data.map((vuln) => (
            <Card key={vuln.id}>
              <CardHeader>
                <CardTitle>{vuln.title}</CardTitle>
                <Badge className="border-critical/40 bg-critical/10 text-critical">CVSS {vuln.cvss_score}</Badge>
              </CardHeader>
              <CardContent className="space-y-2">
                <p className="text-sm text-text-secondary">{vuln.description}</p>
                <div className="flex flex-wrap gap-1.5">
                  {vuln.cve_id && <Badge>{vuln.cve_id}</Badge>}
                  {vuln.cwe_id && <Badge>{vuln.cwe_id}</Badge>}
                  <Badge>{vuln.affected_component}</Badge>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
