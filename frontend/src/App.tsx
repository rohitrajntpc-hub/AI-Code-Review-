import { useQueryClient } from '@tanstack/react-query'
import { lazy, Suspense, useEffect, useState, useSyncExternalStore } from 'react'
import { Link, NavLink, Navigate, Route, Routes } from 'react-router-dom'
import { authStore, refresh, signOut } from './api/client'
import { Message } from './components/ui'
import { useNotice } from './hooks/notice'
import { useTheme } from './hooks/theme'
import { errorMessage } from './lib/format'
import Account from './pages/Account'
import Auth from './pages/Auth'
import History from './pages/History'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const NewReview = lazy(() => import('./pages/NewReview'))
const ReviewDetail = lazy(() => import('./pages/ReviewDetail'))

function Workspace({ dark, setDark }: { dark: boolean; setDark: (value: boolean) => void }) {
  const cache = useQueryClient()
  const notify = useNotice()
  const [busy, setBusy] = useState(false)
  async function logout() {
    setBusy(true)
    try {
      await signOut()
      cache.clear()
      notify('Signed out.')
    } catch (failure) {
      notify(errorMessage(failure))
    } finally {
      setBusy(false)
    }
  }
  return <div className="workspace">
    <a className="skip-link" href="#main">Skip to content</a>
    <aside className="sidebar">
      <Link className="brand" to="/dashboard"><span className="brand-mark" aria-hidden="true">{'</>'}</span>
        <span>AI Code Reviewer</span></Link>
      <nav aria-label="Main navigation">
        <NavLink to="/dashboard">Dashboard</NavLink>
        <NavLink to="/reviews/new">New review</NavLink>
        <NavLink to="/history">History</NavLink>
        <NavLink to="/settings">Settings</NavLink>
      </nav>
      <div className="sidebar-footer">
        <button className="button" aria-pressed={dark} onClick={() => setDark(!dark)}>Dark mode</button>
        <button className="button" disabled={busy} onClick={() => void logout()}>Sign out</button>
      </div>
    </aside>
    <main id="main" className="content" tabIndex={-1}>
      <Suspense fallback={<Message>Loading page…</Message>}><Routes>
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/reviews/new" element={<NewReview dark={dark} />} />
        <Route path="/reviews/:identifier" element={<ReviewDetail />} />
        <Route path="/history" element={<History />} />
        <Route path="/settings" element={<Account dark={dark} onTheme={setDark} />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes></Suspense>
    </main>
  </div>
}

export default function App() {
  const session = useSyncExternalStore(authStore.subscribe, authStore.get)
  const [dark, setDark] = useTheme()
  const [restoring, setRestoring] = useState(true)
  const [error, setError] = useState('')
  const cache = useQueryClient()

  function restore() {
    setRestoring(true)
    setError('')
    void refresh().catch(failure => setError(errorMessage(failure))).finally(() => setRestoring(false))
  }

  useEffect(restore, [])
  useEffect(() => {
    if (!session) cache.clear()
  }, [cache, session])
  if (restoring) return <main className="center"><Message>Restoring session…</Message></main>
  if (error) return <main className="center"><Message error>{error}</Message>
    <button className="button primary" onClick={restore}>Retry</button></main>
  if (session) return <Workspace dark={dark} setDark={setDark} />
  return <Routes>
    <Route path="/login" element={<Auth key="login" register={false} />} />
    <Route path="/register" element={<Auth key="register" register />} />
    <Route path="*" element={<Navigate to="/login" replace />} />
  </Routes>
}
