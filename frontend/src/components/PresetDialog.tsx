import { useEffect, useState } from 'react'
import type { Dict } from '../i18n'
import type { Preset } from '../types'
import { IconClose, IconEdit, IconPlus, IconSettings, IconTrash } from '../icons'

interface Props {
  open: boolean
  onClose: () => void
  presets: Preset[]
  mode: string
  onSave: (p: Preset) => Promise<void>
  onDelete: (id: string) => void
  onReset: () => void
  onUse: (p: Preset) => void
  labels: Dict
}

const MODE_LABELS: Record<string, string> = {
  'doh-rfc8484': 'DoH · RFC 8484',
  'doh-google': 'DoH · Google JSON',
  dot: 'DoT · RFC 7858',
}

const emptyForm = (mode: string): Preset => ({ id: '', name: '', endpoint: '', mode, note: '' })

export function PresetDialog({ open, onClose, presets, mode, onSave, onDelete, onReset, onUse, labels: L }: Props) {
  const [filter, setFilter] = useState(mode)
  const [form, setForm] = useState<Preset>(() => emptyForm(mode))
  const [editing, setEditing] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [confirmId, setConfirmId] = useState('')

  useEffect(() => {
    if (open) {
      setFilter(mode)
      setEditing(false)
      setError('')
      setConfirmId('')
    }
  }, [open, mode])

  if (!open) return null

  const visible = filter === 'all' ? presets : presets.filter((p) => p.mode === filter)

  const startAdd = () => {
    setForm(emptyForm(filter === 'all' ? mode : filter))
    setEditing(true)
    setError('')
  }

  const startEdit = (p: Preset) => {
    setForm({ ...p })
    setEditing(true)
    setError('')
  }

  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      await onSave(form)
      setEditing(false)
      setForm(emptyForm(mode))
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <div className="modal-card preset-modal" role="dialog" aria-modal="true" aria-label={L.presetsTitle}>
        <div className="modal-head">
          <div className="modal-title">
            <span className="modal-title-icon"><IconSettings width={17} height={17} /></span>
            <div>
              <h2>{L.presetsTitle}</h2>
              <p>{presets.length} presets</p>
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} title={L.close}><IconClose width={15} height={15} /></button>
        </div>

        <div className="modal-body">
          <div className="preset-filters">
            {(['all', 'doh-rfc8484', 'doh-google', 'dot'] as const).map((m) => (
              <button key={m} className={`preset-chip${filter === m ? ' active' : ''}`} onClick={() => setFilter(m)}>
                {m === 'all' ? L.allModes : MODE_LABELS[m]}
              </button>
            ))}
            <button className="preset-chip add" onClick={startAdd}><IconPlus width={12} height={12} /> {L.addPreset}</button>
          </div>

          {editing && (
            <div className="preset-form">
              <div className="preset-form-head">
                <b>{form.id ? L.editPreset : L.addPreset}</b>
                <button className="banner-btn ghost" onClick={() => setEditing(false)}><IconClose width={13} height={13} /></button>
              </div>
              <div className="preset-form-grid">
                <label className="field">
                  <span>{L.presetName}</span>
                  <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="My Resolver" />
                </label>
                <label className="field">
                  <span>{L.presetMode}</span>
                  <select value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value })}>
                    {Object.entries(MODE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select>
                </label>
                <label className="field wide">
                  <span>{L.presetEndpoint}</span>
                  <input value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })}
                    spellCheck={false} placeholder={form.mode === 'dot' ? 'dns.google:853' : 'https://doh.example.com/dns-query'} />
                </label>
                <label className="field wide">
                  <span>{L.presetNote}</span>
                  <input value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} placeholder="Optional" />
                </label>
              </div>
              {error && <div className="preset-error">{L.presetError}: {error}</div>}
              <div className="preset-form-actions">
                <button className="run-btn" disabled={busy} onClick={() => void submit()}>{L.save}</button>
                <button className="modal-btn" onClick={() => setEditing(false)}>{L.cancel}</button>
              </div>
            </div>
          )}

          <div className="preset-list">
            {visible.length === 0 ? <div className="empty-list">{L.noPresets}</div> : visible.map((p) => (
              <div key={p.id} className="preset-item">
                <div className="preset-item-main">
                  <div className="preset-item-top">
                    <b>{p.name}</b>
                    <span className="preset-mode-tag">{MODE_LABELS[p.mode] ?? p.mode}</span>
                  </div>
                  <code>{p.endpoint}</code>
                  {p.note && <small>{p.note}</small>}
                </div>
                <div className="preset-item-actions">
                  <button className="banner-btn" onClick={() => { onUse(p); onClose() }}>{L.usePreset}</button>
                  <button className="icon-btn small" onClick={() => startEdit(p)} title={L.editPreset}><IconEdit width={13} height={13} /></button>
                  {confirmId === p.id ? (
                    <button className="banner-btn danger" onClick={() => { onDelete(p.id); setConfirmId('') }}>{L.delete}?</button>
                  ) : (
                    <button className="icon-btn small" onClick={() => setConfirmId(p.id)} title={L.delete}><IconTrash width={13} height={13} /></button>
                  )}
                </div>
              </div>
            ))}
          </div>

          <div className="preset-footer">
            <button className="modal-btn" onClick={() => { onReset(); setEditing(false); setConfirmId('') }}>{L.resetDefaults}</button>
          </div>
        </div>
      </div>
    </div>
  )
}
