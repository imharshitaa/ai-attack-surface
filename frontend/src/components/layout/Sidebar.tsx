import { ShieldHalf } from 'lucide-react'
import { NavLink } from 'react-router-dom'
import { isDemoMode } from '../../lib/demoMode'
import { cn } from '../../lib/utils'
import { NAV_ITEMS } from './nav'

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <div className="flex h-full w-64 flex-col border-r border-border bg-surface-1">
      <div className="flex items-center gap-2 px-5 py-5">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-accent-violet to-accent-cyan text-white">
          <ShieldHalf size={18} />
        </div>
        <div>
          <p className="text-sm font-semibold tracking-wide text-text-primary">AIvector</p>
          <p className="text-[10px] uppercase tracking-widest text-text-muted">AI Security Ops</p>
        </div>
      </div>
      <nav className="scrollbar-none flex-1 space-y-0.5 overflow-y-auto px-3 pb-4">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-accent-violet/15 text-accent-violet'
                  : 'text-text-secondary hover:bg-surface-2 hover:text-text-primary',
              )
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-border-soft px-5 py-4 text-[11px] text-text-muted">
        {isDemoMode()
          ? 'Static demo — illustrative data only, no backend connected.'
          : 'Live data from local FastAPI backend. Simulated/illustrative data is labeled wherever shown.'}
      </div>
    </div>
  )
}
