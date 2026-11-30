const STORAGE_KEY = 'aivector-demo-mode'
const PROBE_TIMEOUT_MS = 2500

let demoMode = false

export function isDemoMode(): boolean {
  return demoMode
}

export async function detectDemoMode(): Promise<boolean> {
  const cached = sessionStorage.getItem(STORAGE_KEY)
  if (cached !== null) {
    demoMode = cached === 'true'
    return demoMode
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS)
  try {
    const res = await fetch(`${import.meta.env.BASE_URL}api/health`, { signal: controller.signal })
    demoMode = !res.ok
  } catch {
    demoMode = true
  } finally {
    clearTimeout(timer)
  }

  sessionStorage.setItem(STORAGE_KEY, String(demoMode))
  return demoMode
}
