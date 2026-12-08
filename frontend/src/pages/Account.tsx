import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import { Heading, Message } from '../components/ui'
import { errorMessage, formatDate } from '../lib/format'
import type { Account as AccountData } from '../types/review'

export default function Account({ dark, onTheme }: { dark: boolean; onTheme: (dark: boolean) => void }) {
  const account = useQuery({ queryKey: ['account'], queryFn: () => api<AccountData>('/auth/me') })
  return <>
    <Heading title="Settings" description="View your account and change the appearance on this browser." />
    <section className="surface field-stack">
      <h2>Account</h2>
      {account.isPending && <Message>Loading account…</Message>}
      {account.isError && <Message error>{errorMessage(account.error)}</Message>}
      {account.data && <dl className="account-details">
        <dt>Email</dt><dd>{account.data.email}</dd>
        <dt>Member since</dt><dd>{formatDate(account.data.created_at)}</dd>
      </dl>}
    </section>
    <section className="surface field-stack">
      <h2>Appearance</h2>
      <label className="theme-choice">Theme<select value={dark ? 'dark' : 'light'}
        onChange={event => onTheme(event.target.value === 'dark')}>
        <option value="light">Light</option><option value="dark">Dark</option>
      </select></label>
    </section>
  </>
}
