import { IconAlert, IconCheck, IconClose, IconDownload, IconExternal, IconRefresh } from '../icons'
import type { Dict } from '../i18n'
import type { ReleaseAsset, UpdateConfig, UpdateInfo } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  info: UpdateInfo | null
  config: UpdateConfig
  checking: boolean
  onCheck: (force: boolean) => void
  onToggleAuto: (enabled: boolean) => void
  onOpen: (url: string) => void
  labels: Dict
  version: string
}

const formatSize = (n: number) => {
  if (!n) return ''
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

export function UpdateDialog({ open, onClose, info, config, checking, onCheck, onToggleAuto, onOpen, labels: L, version }: Props) {
  if (!open) return null

  const hasUpdate = !!info?.hasUpdate
  const published = info?.publishedAt ? new Date(info.publishedAt).toLocaleDateString() : ''
  const checked = config.checkedAt ? new Date(config.checkedAt * 1000).toLocaleString() : L.neverChecked
  const download = (asset?: ReleaseAsset) => {
    const url = asset?.downloadUrl || info?.releaseUrl
    if (url) onOpen(url)
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <div className="modal-card" role="dialog" aria-modal="true" aria-label={L.versionInfo}>
        <div className="modal-head">
          <div className="modal-title">
            <span className="modal-title-icon">{hasUpdate ? <IconDownload width={17} height={17} /> : <IconCheck width={17} height={17} />}</span>
            <div>
              <h2>{hasUpdate ? L.updateAvailable : L.versionInfo}</h2>
              <p>v{version || '1.0.0'}</p>
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} title={L.close}><IconClose width={15} height={15} /></button>
        </div>

        <div className="modal-body">
          <div className={`update-status ${info?.error ? 'error' : hasUpdate ? 'available' : 'ok'}`}>
            {checking ? (
              <><span className="spinner" /> {L.checking}</>
            ) : info?.error ? (
              <><IconAlert width={15} height={15} /> {L.updateError}: {info.error}</>
            ) : hasUpdate ? (
              <><IconDownload width={15} height={15} /> {L.newVersionFound}: <b>{info.latestVersion}</b> {info.prerelease && <span className="pre-tag">{L.prerelease}</span>}</>
            ) : info ? (
              <><IconCheck width={15} height={15} /> {L.upToDate} ({info.latestVersion})</>
            ) : (
              L.neverChecked
            )}
          </div>

          {info && !info.error && (
            <div className="version-grid">
              <div><span>{L.currentVersion}</span><b>v{info.currentVersion}</b></div>
              <div><span>{L.latestVersion}</span><b>{info.latestVersion}</b></div>
              {published && <div><span>{L.published}</span><b>{published}</b></div>}
              <div><span>{L.lastChecked}</span><b>{checked}{info.fromCache ? ` · ${L.fromCache}` : ''}</b></div>
            </div>
          )}

          {hasUpdate && (
            <div className="update-actions">
              <button className="run-btn" onClick={() => download(info.suggestedAsset)}>
                <IconDownload width={14} height={14} /> {L.updateDownload}
              </button>
              {info.releaseUrl && (
                <button className="modal-btn" onClick={() => onOpen(info.releaseUrl)}>
                  <IconExternal width={14} height={14} /> {L.viewRelease}
                </button>
              )}
            </div>
          )}

          {hasUpdate && info.notes && (
            <div className="notes-block">
              <h3>{L.releaseNotes}</h3>
              <pre>{info.notes}</pre>
            </div>
          )}

          {hasUpdate && info.assets.length > 0 && (
            <div className="notes-block">
              <h3>{L.assets}</h3>
              <div className="asset-list">
                {info.assets.map((a) => (
                  <button key={a.name} className="asset-row" onClick={() => download(a)}>
                    <span className="asset-name">{a.name}</span>
                    <span className="asset-size">{formatSize(a.size)}</span>
                    <IconDownload width={13} height={13} />
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="auto-check-row">
            <label className="switch-label">
              <input type="checkbox" checked={config.autoCheck} onChange={(e) => onToggleAuto(e.target.checked)} />
              <span className="switch-track"><span className="switch-thumb" /></span>
              <span>
                <b>{L.autoCheck}</b>
                <small>{L.autoCheckHint}</small>
              </span>
            </label>
            <button className="modal-btn" disabled={checking} onClick={() => onCheck(true)}>
              <IconRefresh width={13} height={13} className={checking ? 'spin' : ''} /> {L.checkNow}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
