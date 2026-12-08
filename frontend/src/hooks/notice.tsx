import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'

const Notice = createContext<(text: string) => void>(() => undefined)

export function NoticeProvider({ children }: { children: ReactNode }) {
  const [notice, setNotice] = useState('')
  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(''), 4500)
    return () => window.clearTimeout(timer)
  }, [notice])
  return <Notice.Provider value={setNotice}>
    {children}
    <div className="notice-region" role="status" aria-live="polite">
      {notice && <div className="toast">{notice}</div>}
    </div>
  </Notice.Provider>
}

export const useNotice = () => useContext(Notice)
