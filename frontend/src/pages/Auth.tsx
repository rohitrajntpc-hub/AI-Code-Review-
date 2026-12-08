import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, authStore } from '../api/client'
import { Message } from '../components/ui'
import { errorMessage } from '../lib/format'
import type { Session } from '../types/review'

export default function Auth({ register }: { register: boolean }) {
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setPending(true)
    try {
      const session = await api<Session>('/auth/' + (register ? 'register' : 'login'), {
        method: 'POST', body: JSON.stringify({ email, password }),
      })
      authStore.set(session)
      navigate('/dashboard', { replace: true })
    } catch (failure) {
      setError(errorMessage(failure))
    } finally {
      setPending(false)
    }
  }

  return <main className="auth-shell" id="main">
    <div className="auth-intro">
      <span className="brand-mark" aria-hidden="true">{'</>'}</span>
      <h1>AI Code Reviewer</h1>
      <p>Review individual source files, inspect tool-backed findings and AI suggestions, and keep a record of each review.</p>
      <ul aria-label="Supported languages"><li>Python</li><li>Java</li><li>JavaScript</li><li>C++</li></ul>
    </div>
    <section className="surface auth-form">
      <h2>{register ? 'Create your account' : 'Sign in'}</h2>
      {error && <Message error>{error}</Message>}
      <form onSubmit={submit} className="field-stack">
        <label>Email<input type="email" name="email" value={email} maxLength={254} required
          autoComplete="email" onChange={event => setEmail(event.target.value)} /></label>
        <label>Password<input type="password" name="password" value={password} minLength={12} maxLength={128}
          required autoComplete={register ? 'new-password' : 'current-password'}
          onChange={event => setPassword(event.target.value)} /></label>
        {register && <small>Use at least 12 characters.</small>}
        <button className="button primary" disabled={pending}>{pending ? 'Submitting…' : register ? 'Create account' : 'Sign in'}</button>
      </form>
      <p className="muted">{register ? 'Already registered? ' : 'Need an account? '}
        <Link to={register ? '/login' : '/register'}>{register ? 'Sign in' : 'Create account'}</Link></p>
    </section>
  </main>
}
