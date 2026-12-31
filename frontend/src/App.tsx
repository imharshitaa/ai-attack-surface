import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { AppLayout } from './components/layout/AppLayout'
import { AIAssetsPage } from './pages/AIAssetsPage'
import { AICopilotPage } from './pages/AICopilotPage'
import { AssetDetailPage } from './pages/AssetDetailPage'
import { AttackGraphPage } from './pages/AttackGraphPage'
import { AttackSurfacePage } from './pages/AttackSurfacePage'
import { CommandCenterPage } from './pages/CommandCenterPage'
import { RedTeamLabPage } from './pages/RedTeamLabPage'
import { RemediationCenterPage } from './pages/RemediationCenterPage'
import { RemediationPage } from './pages/RemediationPage'
import { ReportsPage } from './pages/ReportsPage'
import { SettingsPage } from './pages/SettingsPage'
import { TestingLabPage } from './pages/TestingLabPage'
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage'
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage'

// react-router's stripBasename fails to match a bare no-trailing-slash URL against
// a basename that has one, which import.meta.env.BASE_URL always does — normalize it.
const basename = import.meta.env.BASE_URL.replace(/\/+$/, '') || '/'

function App() {
  return (
    <BrowserRouter basename={basename}>
      <Routes>
        <Route element={<AppLayout />}>
          <Route path="/" element={<CommandCenterPage />} />
          <Route path="/assets" element={<AIAssetsPage />} />
          <Route path="/assets/:assetId" element={<AssetDetailPage />} />
          <Route path="/attack-surface" element={<AttackSurfacePage />} />
          <Route path="/threats" element={<ThreatIntelligencePage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/testing-lab" element={<TestingLabPage />} />
          <Route path="/redteam" element={<RedTeamLabPage />} />
          <Route path="/attack-graph" element={<AttackGraphPage />} />
          <Route path="/copilot" element={<AICopilotPage />} />
          <Route path="/remediation" element={<RemediationPage />} />
          <Route path="/remediation-center" element={<RemediationCenterPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}

export default App
