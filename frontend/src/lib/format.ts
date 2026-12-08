import { languages, type Language } from '../types/review'

export function languageName(language: Language): string {
  return languages.find(([value]) => value === language)?.[1] ?? language
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Something went wrong. Try again.'
}

export function formatDate(date: string): string {
  const normalized = date.endsWith('Z') || /[+-]\d\d:\d\d$/.test(date) ? date : date + 'Z'
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(new Date(normalized))
}
