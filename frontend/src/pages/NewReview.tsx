import CodeMirror, { EditorView } from '@uiw/react-codemirror'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import { Heading, Message } from '../components/ui'
import { useNotice } from '../hooks/notice'
import { errorMessage } from '../lib/format'
import { languages, type Language, type Summary } from '../types/review'

const languageLoaders = {
  python: () => import('@codemirror/lang-python').then(module => module.python()),
  c: () => import('@codemirror/lang-cpp').then(module => module.cpp()),
  java: () => import('@codemirror/lang-java').then(module => module.java()),
  javascript: () => import('@codemirror/lang-javascript').then(module => module.javascript({ jsx: true })),
  cpp: () => import('@codemirror/lang-cpp').then(module => module.cpp()),
}
type Syntax = Awaited<ReturnType<typeof languageLoaders.python>>
const sourceLabel = EditorView.contentAttributes.of({ 'aria-label': 'Source code' })
const fileTypes = { python: '.py', c: '.c,.h', cpp: '.cpp,.cc,.cxx,.h,.hpp', java: '.java', javascript: '.js,.jsx,.mjs,.cjs' }
const uploadTypes = Object.values(fileTypes).join(',')

export default function NewReview({ dark }: { dark: boolean }) {
  const [mode, setMode] = useState<'paste' | 'upload'>('paste')
  const [language, setLanguage] = useState<Language>('python')
  const [syntax, setSyntax] = useState<{ language: Language; extension: Syntax }>()
  const [code, setCode] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const [title, setTitle] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const navigate = useNavigate()
  const notify = useNotice()

  useEffect(() => {
    if (mode !== 'paste') return
    let current = true
    void languageLoaders[language]().then(extension => {
      if (current) setSyntax({ language, extension })
    }).catch(() => {
      if (current) setSyntax(undefined)
    })
    return () => { current = false }
  }, [language, mode])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (mode === 'paste' ? !code.trim() : !file) {
      setError(mode === 'paste' ? 'Enter source code first.' : 'Choose a source file first.')
      return
    }
    setError('')
    setPending(true)
    try {
      let body: string | FormData = JSON.stringify({ title, language, code })
      if (mode === 'upload' && file) {
        body = new FormData()
        body.set('title', title)
        body.set('language', language)
        body.set('file', file)
      }
      const review = await api<Summary>(mode === 'upload' ? '/reviews/upload' : '/reviews', {
        method: 'POST', body,
      })
      notify('Review queued.')
      navigate('/reviews/' + review.id)
    } catch (failure) {
      setError(errorMessage(failure))
    } finally {
      setPending(false)
    }
  }

  return <>
    <Heading title="New review" description="Paste source code or upload one UTF-8 source file." />
    <form className="surface field-stack" onSubmit={submit}>
      {error && <Message error>{error}</Message>}
      <div className="form-grid">
        <label>Language<select value={language} onChange={event => {
          const selected = event.target.value as Language
          setLanguage(selected)
          setError('')
          if (file && !fileTypes[selected].split(',').some(extension => file.name.toLowerCase().endsWith(extension))) {
            setFile(null)
            if (fileInput.current) fileInput.current.value = ''
          }
        }}>{languages.map(([key, value]) => <option key={key} value={key}>{value}</option>)}</select></label>
        <label>Review title <span className="muted">(optional)</span><input value={title} maxLength={120}
          placeholder="For example, Input validation" onChange={event => setTitle(event.target.value)} /></label>
      </div>
      <fieldset className="choice">
        <legend>Source input</legend>
        <label><input type="radio" checked={mode === 'paste'} name="source" onChange={() => setMode('paste')} /> Paste code</label>
        <label><input type="radio" checked={mode === 'upload'} name="source" onChange={() => setMode('upload')} /> Upload file</label>
      </fieldset>
      {mode === 'paste' ? <div className="editor">
        <CodeMirror value={code} onChange={setCode} minHeight="320px"
          basicSetup={{ highlightActiveLineGutter: false }}
          extensions={syntax?.language === language ? [sourceLabel, syntax.extension] : [sourceLabel]}
          theme={dark ? 'dark' : 'light'} />
      </div> : <label>Source file
        <input ref={fileInput} type="file" accept={uploadTypes} aria-required="true"
          onChange={event => {
            const selected = event.target.files?.[0] ?? null
            const extension = selected?.name.toLowerCase().match(/\.[a-z]+$/)?.[0]
            if (extension === '.h' && language !== 'c' && language !== 'cpp') setError('Choose C or C++ for this header.')
            else if (extension && extension !== '.h') {
              setError('')
              const matching = languages.find(([key]) => fileTypes[key].split(',').includes(extension))
              if (matching) setLanguage(matching[0])
            }
            setFile(selected)
          }} />
        <small>Choose C or C++ for an ambiguous .h header.</small>
      </label>}
      <p className="muted">If AI is enabled, source code goes to the configured provider. Submit code you’re authorized to share.</p>
      <div><button className="button primary" disabled={pending}>{pending ? 'Submitting…' : 'Start review'}</button></div>
    </form>
  </>
}
