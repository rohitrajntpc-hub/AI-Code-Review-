import { useQuery } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import { Heading, Message, ReviewTable } from '../components/ui'
import { errorMessage } from '../lib/format'
import { languages, severities, type Summary } from '../types/review'

const PAGE = 20

export default function History() {
  const [filters, setFilters] = useState('')
  const [offset, setOffset] = useState(0)
  const query = useQuery({
    queryKey: ['history', filters, offset],
    queryFn: () => api<{ items: Summary[]; has_more: boolean }>('/reviews?limit=' + PAGE + '&offset=' + offset + filters),
  })
  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const params = new URLSearchParams()
    for (const [key, value] of new FormData(event.currentTarget)) {
      if (typeof value === 'string' && value.trim()) params.set(key, value.trim())
    }
    setOffset(0)
    setFilters(params.size ? '&' + params.toString() : '')
  }
  return <>
    <Heading title="Review history" description="Find previous reviews by source name, severity, language, or date."
      action={<Link className="button primary" to="/reviews/new">New review</Link>} />
    <form className="surface filters" onSubmit={search}
      onReset={() => { setFilters(''); setOffset(0) }}>
      <label>Search<input name="q" maxLength={100} placeholder="Title or filename" /></label>
      <label>Language<select name="language"><option value="">All languages</option>
        {languages.map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
      <label>Highest severity<select name="severity"><option value="">All severities</option>
        {severities.map(severity => <option key={severity}>{severity}</option>)}</select></label>
      <label>From (UTC)<input name="start" type="date" /></label>
      <label>To (UTC)<input name="end" type="date" /></label>
      <button className="button primary">Apply</button><button className="button" type="reset">Reset</button>
    </form>
    <section className="surface">
      {query.isPending && <Message>Loading reviews…</Message>}
      {query.isError && <Message error>{errorMessage(query.error)}</Message>}
      {query.data && (query.data.items.length ? <ReviewTable items={query.data.items} /> : <Message>
        {filters ? 'No reviews match these filters.' : 'No reviews yet. '}
        {!filters && <Link to="/reviews/new">Start a review</Link>}
      </Message>)}
      {(offset > 0 || query.data?.has_more) && <nav className="pagination" aria-label="Review pages">
        <button className="button" disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Previous</button>
        <span>Page {offset / PAGE + 1}</span>
        <button className="button" disabled={!query.data?.has_more} onClick={() => setOffset(offset + PAGE)}>Next</button>
      </nav>}
    </section>
  </>
}
