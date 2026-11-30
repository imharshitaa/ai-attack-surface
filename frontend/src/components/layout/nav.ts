import {
  Bot,
  FileText,
  FlaskConical,
  LayoutDashboard,
  Radar,
  Server,
  Settings,
  ShieldAlert,
  ShieldX,
  Share2,
  Wrench,
} from 'lucide-react'

export const NAV_ITEMS = [
  { to: '/', label: 'Command Center', icon: LayoutDashboard },
  { to: '/assets', label: 'AI Assets', icon: Server },
  { to: '/attack-surface', label: 'Attack Surface', icon: Radar },
  { to: '/threats', label: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldX },
  { to: '/redteam', label: 'Red Team Laboratory', icon: FlaskConical },
  { to: '/attack-graph', label: 'Attack Graph', icon: Share2 },
  { to: '/copilot', label: 'AI Copilot', icon: Bot },
  { to: '/remediation', label: 'Remediation', icon: Wrench },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
] as const
