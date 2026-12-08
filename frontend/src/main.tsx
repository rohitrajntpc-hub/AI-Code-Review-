import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { NoticeProvider } from './hooks/notice'
import './style.css'

const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 1000 } } })
createRoot(document.getElementById('root')!).render(
  <QueryClientProvider client={client}>
    <BrowserRouter>
      <NoticeProvider><App /></NoticeProvider>
    </BrowserRouter>
  </QueryClientProvider>,
)
