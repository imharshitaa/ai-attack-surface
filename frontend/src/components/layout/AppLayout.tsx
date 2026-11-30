import { Menu, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Outlet } from 'react-router-dom'
import { LoadingState } from '../ui/States'
import { DemoModeBanner } from './DemoModeBanner'
import { Sidebar } from './Sidebar'
import { NAV_ITEMS } from './nav'
import { useLocation, Link } from 'react-router-dom'
import { detectDemoMode, isDemoMode } from '../../lib/demoMode'

function currentLabel(pathname: string): string {
  const match = NAV_ITEMS.find((item) => (item.to === '/' ? pathname === '/' : pathname.startsWith(item.to)))
  return match?.label ?? 'AIvector'
}

export function AppLayout() {
  const [mobileOpen, setMobileOpen] = useState(false)
  const [ready, setReady] = useState(false)
  const location = useLocation()

  useEffect(() => {
    detectDemoMode().finally(() => setReady(true))
  }, [])

  if (!ready) {
    return (
      <div className="flex h-screen items-center justify-center bg-surface-0">
        <LoadingState label="Connecting to AIvector…" />
      </div>
    )
  }

  return (
    <div className="flex h-screen overflow-hidden bg-surface-0">
      <div className="hidden md:block">
        <Sidebar />
      </div>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex md:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileOpen(false)} />
          <div className="relative z-50">
            <Sidebar onNavigate={() => setMobileOpen(false)} />
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-3 border-b border-border bg-surface-1/60 px-4 py-3 md:px-6">
          <button
            className="rounded-md p-1.5 text-text-secondary hover:bg-surface-2 md:hidden"
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Toggle navigation"
          >
            {mobileOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
          <Link to="/" className="text-sm font-semibold text-text-primary md:hidden">
            AIvector
          </Link>
          <span className="hidden text-sm font-medium text-text-secondary md:inline">{currentLabel(location.pathname)}</span>
        </header>
        <main className="scrollbar-none flex-1 space-y-4 overflow-y-auto px-4 py-5 md:px-6">
          {isDemoMode() && <DemoModeBanner />}
          <Outlet />
        </main>
      </div>
    </div>
  )
}
