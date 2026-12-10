import { useEffect, useId, useState } from 'react'
import { Copy, Download, Loader2, X } from 'lucide-react'
import { localFetch, requestCertificateRenewal } from './api'

interface EnrollmentRequest {
  request_id: string
  csr_pem: string
  csr_sha256: string
}

interface EnrollmentStatus {
  supported: boolean
  active: boolean
  expires_at?: string
  renewal_due?: boolean
  pending?: EnrollmentRequest | null
}

interface WindowsEnrollmentProps {
  lang: 'en' | 'ru'
  authenticated: boolean
  revision: number
  onClose: () => void
  onInstalled: () => void
  onRenewed: () => void
}

const endpoint = '/api/local/security/enrollment'
const maxCertificateBytes = 32 * 1024

const labels = {
  en: {
    title: 'Device certificate',
    unsupported: 'Device enrollment is available on Windows.',
    prepare: 'Create a certificate request',
    renew: 'Renew certificate',
    renewed: 'Device certificate renewed.',
    signInForRenewal: 'Sign in with your password and 2FA code to renew.',
    recovery: 'Recover access with a new request',
    activeUntil: 'Certificate expires',
    pending: 'A request is waiting for approval.',
    replace: 'Create a new request',
    instructions: 'Send the request to the server operator and compare its SHA-256 fingerprint over trusted SSH.',
    copy: 'Copy fingerprint',
    copied: 'Fingerprint copied',
    download: 'Save request',
    pick: 'Select the issued PEM certificate',
    install: 'Install certificate',
    large: 'The certificate file exceeds 32 KB.',
    error: 'The certificate operation failed.',
    close: 'Close',
  },
  ru: {
    title: 'Сертификат устройства',
    unsupported: 'Подключение устройства доступно в Windows.',
    prepare: 'Создать запрос на сертификат',
    renew: 'Обновить сертификат',
    renewed: 'Сертификат устройства обновлён.',
    signInForRenewal: 'Войди с паролем и кодом 2FA для продления.',
    recovery: 'Восстановить доступ новым запросом',
    activeUntil: 'Сертификат действует до',
    pending: 'Запрос ожидает подтверждения.',
    replace: 'Создать новый запрос',
    instructions: 'Передай запрос оператору VDS и сверяй его отпечаток SHA-256 через доверенный SSH.',
    copy: 'Скопировать отпечаток',
    copied: 'Отпечаток скопирован',
    download: 'Сохранить запрос',
    pick: 'Выбери выданный сертификат PEM',
    install: 'Установить сертификат',
    large: 'Размер сертификата превышает 32 КБ.',
    error: 'Не удалось выполнить операцию с сертификатом.',
    close: 'Закрыть',
  },
}

/** Читает ответ локальной регистрации и возвращает сообщение для пользователя при отказе. */
async function readEnrollment<T>(response: Response, fallback: string): Promise<T> {
  if (response.ok) return await response.json() as T
  const body: { detail?: unknown } | null = await response.json().catch(() => null)
  throw new Error(typeof body?.detail === 'string' ? body.detail : fallback)
}

/** Сохраняет публичный запрос на сертификат для передачи оператору VDS. */
function saveRequest(request: EnrollmentRequest): void {
  const url = URL.createObjectURL(new Blob([request.csr_pem], { type: 'application/pkcs10' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'admin-device.req'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** Показывает состояние регистрации, публичный CSR и установку выданного сертификата. */
export default function WindowsEnrollment({
  lang, authenticated, revision, onClose, onInstalled, onRenewed,
}: WindowsEnrollmentProps) {
  const titleId = useId()
  const t = labels[lang]
  const [state, setState] = useState<EnrollmentStatus | null>(null)
  const [certificate, setCertificate] = useState<File | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)
  const [recovering, setRecovering] = useState(false)
  const [renewed, setRenewed] = useState(false)

  useEffect(() => {
    let closed = false
    localFetch(endpoint)
      .then(response => readEnrollment<EnrollmentStatus>(response, t.error))
      .then(status => { if (!closed) setState(status) })
      .catch((failure: unknown) => {
        if (!closed) setError(failure instanceof Error ? failure.message : t.error)
      })
      .finally(() => { if (!closed) setLoading(false) })
    return () => { closed = true }
  }, [t.error, revision])

  async function renewCertificate(): Promise<void> {
    setError('')
    setLoading(true)
    try {
      const result = await requestCertificateRenewal()
      if (result === 'sign_in') throw new Error(t.signInForRenewal)
      if (result === 'failed') throw new Error(t.error)
      if (result === 'renewed') {
        setRenewed(true)
        onRenewed()
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : t.error)
    } finally {
      setLoading(false)
    }
  }

  async function prepareRequest(replacePending = false): Promise<void> {
    setError('')
    setLoading(true)
    try {
      const query = replacePending ? '?replace_pending=true' : ''
      const response = await localFetch(`${endpoint}/request${query}`, { method: 'POST' })
      const pending = await readEnrollment<EnrollmentRequest>(response, t.error)
      setCertificate(null)
      setCopied(false)
      setState(previous => previous && { ...previous, pending })
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : t.error)
    } finally {
      setLoading(false)
    }
  }

  async function installCertificate(requestId: string, file: File): Promise<void> {
    if (file.size > maxCertificateBytes) {
      setError(t.large)
      return
    }
    setError('')
    setLoading(true)
    try {
      const response = await localFetch(`${endpoint}/install`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ request_id: requestId, certificate_pem: await file.text() }),
      })
      await readEnrollment<unknown>(response, t.error)
      onInstalled()
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : t.error)
    } finally {
      setLoading(false)
    }
  }

  async function copyFingerprint(fingerprint: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(fingerprint)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  const actionClass = 'flex items-center gap-2 rounded-lg border border-purple-500/30 px-3 py-2 '
    + 'text-sm text-purple-100 hover:bg-purple-500/20 disabled:opacity-50'
  const showOfflineRequest = state?.supported && (!state.active || (recovering && !authenticated))
  const pending = showOfflineRequest ? state?.pending : undefined

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-md">
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="max-h-full w-full max-w-lg overflow-y-auto rounded-2xl border border-purple-500/30 bg-[#140b2b] p-6 shadow-2xl"
      >
        <div className="mb-4 flex items-start justify-between gap-4">
          <h2 id={titleId} className="text-lg font-semibold text-white">{t.title}</h2>
          <button type="button" onClick={onClose} disabled={loading} aria-label={t.close} className="text-purple-300">
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="space-y-4 text-sm text-purple-200">
          {loading && <Loader2 className="h-5 w-5 animate-spin" aria-label={t.title} />}
          {error && <p role="alert" className="rounded-lg bg-red-500/10 p-3 text-red-300">{error}</p>}
          {renewed && <p role="status" className="text-green-300">{t.renewed}</p>}
          {state?.supported === false && <p>{t.unsupported}</p>}
          {state?.active && state.expires_at && (
            <p>{t.activeUntil} <time dateTime={state.expires_at}>{new Date(state.expires_at).toLocaleString(lang)}</time></p>
          )}
          {state?.active && state.renewal_due && authenticated && (
            <button type="button" disabled={loading} onClick={() => void renewCertificate()} className={actionClass}>
              {t.renew}
            </button>
          )}
          {state?.active && !authenticated && !recovering && (
            <>
              {state.renewal_due && <p>{t.signInForRenewal}</p>}
              <button type="button" disabled={loading} onClick={() => setRecovering(true)} className={actionClass}>
                {t.recovery}
              </button>
            </>
          )}
          {showOfflineRequest && !pending && (
            <button type="button" disabled={loading} onClick={() => void prepareRequest()} className={actionClass}>
              {t.prepare}
            </button>
          )}
          {pending && (
            <>
              <p>{t.pending} {t.instructions}</p>
              <p className="select-all break-all rounded-lg bg-black/30 p-3 font-mono">{pending.csr_sha256}</p>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={() => saveRequest(pending)} className={actionClass}>
                  <Download className="h-4 w-4" /> {t.download}
                </button>
                <button type="button" onClick={() => void copyFingerprint(pending.csr_sha256)} className={actionClass}>
                  <Copy className="h-4 w-4" /> {copied ? t.copied : t.copy}
                </button>
                <button type="button" disabled={loading} onClick={() => void prepareRequest(true)} className={actionClass}>
                  {t.replace}
                </button>
              </div>
              <label className="block">
                {t.pick}
                <input
                  key={pending.request_id}
                  type="file"
                  accept=".cer,.crt,.pem"
                  disabled={loading}
                  onChange={event => setCertificate(event.target.files?.[0] ?? null)}
                  className="mt-2 block w-full cursor-pointer rounded-lg border border-purple-500/30 p-2"
                />
              </label>
              {certificate && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void installCertificate(pending.request_id, certificate)}
                  className={actionClass}
                >
                  {t.install}
                </button>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  )
}
