import { MutationCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.tsx'
import { ToastHost, showToast } from './components/ui/Toast.tsx'
import './index.css'

const queryClient = new QueryClient({
  mutationCache: new MutationCache({
    onError: (error) => showToast(error instanceof Error ? error.message : 'Action failed'),
  }),
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10_000,
    },
  },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
      <ToastHost />
    </QueryClientProvider>
  </StrictMode>,
)
