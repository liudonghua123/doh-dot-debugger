import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CheckUpdate, DeletePreset, GetPresets, GetUpdateConfig, OpenExternal, ResetPresets, RunQuery, SavePreset, SetUpdateConfig, Version } from '../wailsjs/go/main/App'
import { t, type Lang } from './i18n'
import type { Field, LogEntry, Preset, QueryRequest, Session, UpdateConfig, UpdateInfo } from './types'
import { ancestorsOf, deepestFieldAt, flattenFields, uniqueLayers } from './protocol'
import { PacketList } from './components/PacketList'
import { ProtocolTree } from './components/ProtocolTree'
import { HexViewer } from './components/HexViewer'
import { CaptureLog } from './components/CaptureLog'
import { PresetDialog } from './components/PresetDialog'
import { UpdateDialog } from './components/UpdateDialog'
import { IconAlert, IconBell, IconCheck, IconChevron, IconClock, IconClose, IconCopy, IconDownload, IconGlobe, IconLayers, IconMoon, IconPlay, IconRefresh, IconSettings, IconShield, IconSun, IconTerminal } from './icons'
import './styles.css'

const QTYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'CAA', 'DNSKEY', 'DS', 'RRSIG', 'HTTPS', 'SVCB', 'ANY']

function initialExpanded(fields: Field[], maxDepth = 2): Set<string> {
  const out = new Set<string>()
  const walk = (list: Field[], depth: number) => {
    for (const f of list) {
      if (depth < maxDepth && f.children?.length) {
        out.add(f.id)
        walk(f.children, depth + 1)
      }
    }
  }
  walk(fields, 0)
  return out
}

export default function App() {
  const [lang, setLang] = useState<Lang>('en')
  const [theme, setTheme] = useState<'light' | 'dark'>('light')
  const L = t(lang)

  const [presets, setPresets] = useState<Preset[]>([])
  const [version, setVersion] = useState('')
  const [mode, setMode] = useState('doh-rfc8484')
  const [endpoint, setEndpoint] = useState('https://dns.google/dns-query')
  const [name, setName] = useState('example.com')
  const [qtype, setQtype] = useState('A')
  const [method, setMethod] = useState('POST')
  const [rd, setRd] = useState(true)
  const [cd, setCd] = useState(false)
  const [doBit, setDoBit] = useState(false)
  const [edns, setEdns] = useState(true)
  const [ecs, setEcs] = useState('')
  const [insecure, setInsecure] = useState(false)
  const [timeoutMs, setTimeoutMs] = useState(10000)
  const [showAdvanced, setShowAdvanced] = useState(false)

  const [session, setSession] = useState<Session | null>(null)
  const [running, setRunning] = useState(false)
  const [runStartedAt, setRunStartedAt] = useState(0)
  const [elapsedMs, setElapsedMs] = useState(0)
  const [liveLogs, setLiveLogs] = useState<LogEntry[]>([])
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null)
  const [selectedFieldId, setSelectedFieldId] = useState<string | null>(null)
  const [hoveredFieldId, setHoveredFieldId] = useState<string | null>(null)
  const [syntheticField, setSyntheticField] = useState<Field | undefined>(undefined)
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [filter, setFilter] = useState('')
  const [bottomTab, setBottomTab] = useState<'hex' | 'json' | 'log'>('hex')
  const [copied, setCopied] = useState(false)
  const [presetOpen, setPresetOpen] = useState(false)

  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null)
  const versionRef = useRef('')
  const [updateConfig, setUpdateConfig] = useState<UpdateConfig>({ autoCheck: true, checkedAt: 0 })
  const [updateOpen, setUpdateOpen] = useState(false)
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [bannerDismissed, setBannerDismissed] = useState(false)

  const applyUpdateInfo = useCallback((raw: unknown) => {
    const info = raw as UpdateInfo
    if (!info || typeof info !== 'object') return
    setUpdateInfo(info)
    if (info.hasUpdate) setBannerDismissed(false)
  }, [])

  const doCheckUpdate = useCallback(async (force: boolean) => {
    setCheckingUpdate(true)
    try {
      const res = await CheckUpdate(force)
      applyUpdateInfo(res)
      if (force) setUpdateOpen(true)
    } catch (err) {
      applyUpdateInfo({
        hasUpdate: false, currentVersion: versionRef.current, latestVersion: '', tagName: '', releaseUrl: '',
        publishedAt: '', notes: '', prerelease: false, assets: [], checkedAt: 0, fromCache: false,
        error: String(err),
      })
      if (force) setUpdateOpen(true)
    } finally {
      setCheckingUpdate(false)
    }
  }, [applyUpdateInfo])

  useEffect(() => {
    GetPresets().then(setPresets).catch(() => {})
    Version().then((v) => { versionRef.current = v; setVersion(v) }).catch(() => {})
    GetUpdateConfig().then((cfg) => {
      const c = cfg as unknown as UpdateConfig
      setUpdateConfig(c)
      if (c.autoCheck) void doCheckUpdate(false)
    }).catch(() => {})
    const runtime = (window as unknown as { runtime?: { EventsOn?: (name: string, cb: (d: unknown) => void) => (() => void) | void } }).runtime
    const offUpdate = runtime?.EventsOn?.('update:checked', applyUpdateInfo)
    const offLog = runtime?.EventsOn?.('query:log', (raw) => {
      setLiveLogs((prev) => [...prev, raw as LogEntry])
    })
    return () => {
      if (typeof offUpdate === 'function') offUpdate()
      if (typeof offLog === 'function') offLog()
    }
  }, [applyUpdateInfo, doCheckUpdate])

  useEffect(() => {
    if (!running || !runStartedAt) return
    setElapsedMs(Date.now() - runStartedAt)
    const id = window.setInterval(() => setElapsedMs(Date.now() - runStartedAt), 100)
    return () => window.clearInterval(id)
  }, [running, runStartedAt])

  const toggleAutoCheck = async (enabled: boolean) => {
    try {
      const next = await SetUpdateConfig({ autoCheck: enabled, checkedAt: updateConfig.checkedAt })
      setUpdateConfig(next as unknown as UpdateConfig)
    } catch { /* ignore */ }
  }

  const openExternal = (url: string) => {
    OpenExternal(url).catch(() => {})
  }

  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])

  const matchingPresets = useMemo(() => presets.filter((p) => p.mode === mode), [presets, mode])

  const selectMode = (next: string) => {
    setMode(next)
    const first = presets.find((p) => p.mode === next)
    if (first) setEndpoint(first.endpoint)
    if (next === 'doh-rfc8484') setMethod('POST')
  }

  const usePreset = (p: Preset) => {
    setMode(p.mode)
    setEndpoint(p.endpoint)
    if (p.mode === 'doh-rfc8484') setMethod('POST')
  }

  const handleSavePreset = async (p: Preset) => {
    const next = await SavePreset(p)
    setPresets(next as unknown as Preset[])
  }

  const handleDeletePreset = (id: string) => {
    setPresets(DeletePreset(id) as unknown as Preset[])
  }

  const handleResetPresets = () => {
    setPresets(ResetPresets() as unknown as Preset[])
  }

  const selectPacket = useCallback((id: number) => {
    setSelectedPacketId(id)
    setSelectedFieldId(null)
    setHoveredFieldId(null)
    setSyntheticField(undefined)
    const pkt = session?.packets.find((p) => p.id === id)
    if (pkt) setExpanded(initialExpanded(pkt.fields, 2))
  }, [session])

  const run = async () => {
    setRunning(true)
    setLiveLogs([])
    setRunStartedAt(Date.now())
    setElapsedMs(0)
    try {
      const req: QueryRequest = {
        mode, endpoint, name, qtype, method, rd, cd, do: doBit, edns,
        ednsSubnet: ecs, insecureSkipVerify: insecure, timeoutMs,
      }
      const res = await RunQuery(req) as unknown as Session
      setSession(res)
      setFilter('')
      setBottomTab('hex')
      if (res.packets.length) {
        const preferred = [...res.packets].reverse().find((p) => p.direction === 'RX' && p.protocol !== 'TLS')
          ?? res.packets[res.packets.length - 1]
        setSelectedPacketId(preferred.id)
        setSelectedFieldId(null)
        setSyntheticField(undefined)
        setExpanded(initialExpanded(preferred.fields, 3))
      }
    } catch (err) {
      const msg = String(err)
      setLiveLogs((prev) => [...prev, { time: new Date().toLocaleTimeString(), stage: 'error', level: 'error', message: msg }])
      setSession({
        id: 'err', mode, endpoint, queryName: name, queryType: qtype, status: 'error',
        error: msg, startedAt: new Date().toISOString(), totalMs: 0,
        packets: [], timings: [], logs: liveLogs, summary: msg,
      })
    } finally {
      setRunning(false)
    }
  }

  const stagePipeline = mode === 'dot'
    ? ['dns', 'tcp', 'tls', 'dot', 'parse', 'done']
    : ['dns', 'tcp', 'tls', 'http2', 'parse', 'done']
  const stageNames: Record<string, string> = {
    dns: L.stageDns, tcp: L.stageTcp, tls: L.stageTls, http2: L.stageHttp2,
    dot: L.stageDot, parse: L.stageParse, done: L.stageDone,
  }
  const currentStage = liveLogs.length ? liveLogs[liveLogs.length - 1].stage : ''
  const activeStageIndex = stagePipeline.indexOf(currentStage)
  const displayLogs = running ? liveLogs : (session?.logs?.length ? session.logs : liveLogs)

  const packet = useMemo(
    () => session?.packets.find((p) => p.id === selectedPacketId) ?? null,
    [session, selectedPacketId],
  )
  const allFields = useMemo(() => (packet ? flattenFields(packet.fields) : []), [packet])
  const selectedField = syntheticField ?? allFields.find((f) => f.id === selectedFieldId)
  const hoveredField = allFields.find((f) => f.id === hoveredFieldId)
  const layers = useMemo(() => (packet ? uniqueLayers(packet) : []), [packet])

  const handleSelectField = (f: Field) => {
    setSyntheticField(undefined)
    setSelectedFieldId(f.id)
    if (f.children?.length) {
      setExpanded((prev) => new Set(prev).add(f.id))
    }
  }

  const handleByteClick = (offset: number) => {
    if (!packet) return
    const f = deepestFieldAt(packet.fields, offset)
    if (f) {
      setSyntheticField(undefined)
      setSelectedFieldId(f.id)
      setExpanded((prev) => new Set([...prev, ...ancestorsOf(packet.fields, f.id)]))
    }
  }

  const handleByteHover = (offset: number | null) => {
    if (offset === null || !packet) {
      setHoveredFieldId(null)
      return
    }
    const f = deepestFieldAt(packet.fields, offset)
    setHoveredFieldId(f?.id ?? null)
  }

  const toggleExpand = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const expandAll = () => {
    if (!packet) return
    setExpanded(new Set(flattenFields(packet.fields).filter((f) => f.children?.length).map((f) => f.id)))
  }

  const copyHex = async () => {
    if (!packet) return
    try {
      await navigator.clipboard.writeText(packet.hex.toUpperCase())
      setCopied(true)
      setTimeout(() => setCopied(false), 1400)
    } catch { /* clipboard unavailable */ }
  }

  const exportJson = () => {
    if (!session) return
    const blob = new Blob([JSON.stringify(session, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `doh-dot-trace-${session.queryName}-${session.queryType}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const totalTiming = session?.timings.reduce((s, x) => s + x.ms, 0) || 1

  return (
    <div className="app-shell">
      <div className="bg-aurora" aria-hidden>
        <span className="orb orb-a" /><span className="orb orb-b" /><span className="orb orb-c" />
        <div className="grid-overlay" />
      </div>

      <header className="topbar">
        <div className="brand">
          <div className="brand-mark"><IconGlobe width={20} height={20} /></div>
          <div>
            <h1>{L.title}</h1>
            <p>{L.subtitle}</p>
          </div>
        </div>
        <div className="top-actions">
          <button className={`version-chip${updateInfo?.hasUpdate ? ' has-update' : ''}`} onClick={() => setUpdateOpen(true)} title={L.versionInfo}>
            v{version || '1.0.0'}
            {updateInfo?.hasUpdate && <span className="update-dot" />}
          </button>
          <button className="icon-btn" onClick={() => void doCheckUpdate(true)} disabled={checkingUpdate} title={L.checkUpdate}>
            {checkingUpdate ? <span className="spinner" /> : <IconRefresh />}
          </button>
          <button className="icon-btn" onClick={() => setUpdateOpen(true)} title={L.versionInfo}>
            <IconBell />
          </button>
          <button className="icon-btn" onClick={() => setLang(lang === 'en' ? 'zh' : 'en')} title="Language">
            <span className="lang-label">{lang === 'en' ? 'EN' : '中文'}</span>
          </button>
          <button className="icon-btn" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')} title="Theme">
            {theme === 'light' ? <IconMoon /> : <IconSun />}
          </button>
        </div>
      </header>

      {updateInfo?.hasUpdate && !bannerDismissed && (
        <div className="update-banner">
          <IconBell width={15} height={15} />
          <span><b>{L.updateAvailable}:</b> v{version || '1.0.0'} → {updateInfo.latestVersion}</span>
          <div className="banner-actions">
            <button className="banner-btn primary" onClick={() => openExternal(updateInfo.suggestedAsset?.downloadUrl || updateInfo.releaseUrl)}>
              <IconDownload width={13} height={13} /> {L.updateDownload}
            </button>
            <button className="banner-btn" onClick={() => setUpdateOpen(true)}>{L.releaseNotes}</button>
            <button className="banner-btn ghost" onClick={() => setBannerDismissed(true)} title={L.dismiss}><IconClose width={13} height={13} /></button>
          </div>
        </div>
      )}

      <section className="query-panel">
        <div className="mode-tabs">
          <button className={mode === 'doh-rfc8484' ? 'active' : ''} onClick={() => selectMode('doh-rfc8484')}>{L.modeDohRfc}</button>
          <button className={mode === 'doh-google' ? 'active' : ''} onClick={() => selectMode('doh-google')}>{L.modeDohGoogle}</button>
          <button className={mode === 'dot' ? 'active' : ''} onClick={() => selectMode('dot')}>{L.modeDot}</button>
        </div>

        <div className="query-grid">
          <label className="field grow">
            <span>{L.endpoint}</span>
            <input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} spellCheck={false} placeholder={mode === 'dot' ? 'dns.google:853' : 'https://dns.google/dns-query'} />
          </label>
          <label className="field grow2">
            <span>{L.queryName}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} placeholder="example.com" />
          </label>
          <label className="field small">
            <span>{L.queryType}</span>
            <select value={qtype} onChange={(e) => setQtype(e.target.value)}>
              {QTYPES.map((q) => <option key={q} value={q}>{q}</option>)}
            </select>
          </label>
          {mode === 'doh-rfc8484' && (
            <label className="field small">
              <span>{L.method}</span>
              <select value={method} onChange={(e) => setMethod(e.target.value)}>
                <option value="POST">POST</option>
                <option value="GET">GET</option>
              </select>
            </label>
          )}
          <button className="run-btn" onClick={run} disabled={running}>
            {running ? <span className="spinner" /> : <IconPlay width={15} height={15} />}
            <span>{running ? `${L.running} ${(elapsedMs / 1000).toFixed(1)}s` : L.run}</span>
          </button>
        </div>

        <div className="preset-row">
          <span className="preset-label"><IconLayers width={13} height={13} /> {L.presets}</span>
          {matchingPresets.map((p) => (
            <button key={p.id} className={`preset-chip${endpoint === p.endpoint ? ' active' : ''}`} onClick={() => setEndpoint(p.endpoint)} title={p.note}>
              {p.name}
            </button>
          ))}
          <button className="adv-toggle" onClick={() => setPresetOpen(true)}>
            <IconSettings width={13} height={13} /> {L.managePresets}
          </button>
          <button className="adv-toggle" onClick={() => setShowAdvanced(!showAdvanced)}>
            {L.options} <IconChevron width={13} height={13} style={{ transform: showAdvanced ? 'rotate(90deg)' : 'none' }} />
          </button>
        </div>

        {showAdvanced && (
          <div className="advanced-row">
            <div className="flag-group">
              {([['RD', rd, setRd], ['CD', cd, setCd], ['DO', doBit, setDoBit], ['EDNS0', edns, setEdns]] as const).map(([label, val, setter]) => (
                <label key={label} className={`flag-chip${val ? ' on' : ''}`}>
                  <input type="checkbox" checked={val} onChange={(e) => setter(e.target.checked)} />
                  {label}
                </label>
              ))}
            </div>
            <label className="field inline">
              <span>{L.ecs}</span>
              <input value={ecs} onChange={(e) => setEcs(e.target.value)} placeholder="192.0.2.0/24" spellCheck={false} />
            </label>
            <label className="field inline tiny">
              <span>{L.timeout}</span>
              <input type="number" value={timeoutMs} min={1000} max={60000} step={1000} onChange={(e) => setTimeoutMs(Number(e.target.value))} />
            </label>
            <label className={`flag-chip${insecure ? ' on warn' : ''}`}>
              <input type="checkbox" checked={insecure} onChange={(e) => setInsecure(e.target.checked)} />
              <IconShield width={12} height={12} /> {L.insecure}
            </label>
          </div>
        )}
      </section>

      {running ? (
        <section className="summary-strip loading-card">
          <div className="summary-main">
            <span className="spinner accent" />
            <b>{L.capturing} {name} {qtype}</b>
            <span className="meta-chip"><IconClock width={11} height={11} /> {L.elapsed} {(elapsedMs / 1000).toFixed(1)}s</span>
            <span className="meta-chip muted">{endpoint}</span>
          </div>
          <div className="stage-steps">
            {stagePipeline.map((st, i) => {
              const done = activeStageIndex > i || currentStage === 'done'
              const active = i === activeStageIndex && currentStage !== 'done'
              return (
                <span key={st} className={`stage-step${done ? ' done' : ''}${active ? ' active' : ''}`}>
                  {done ? <IconCheck width={11} height={11} /> : active ? <span className="spinner tiny" /> : <i />}
                  {stageNames[st]}
                </span>
              )
            })}
          </div>
          {liveLogs.length > 0 && (
            <div className="live-log-line">
              <span className={`log-stage st-${liveLogs[liveLogs.length - 1].stage}`}>{stageNames[liveLogs[liveLogs.length - 1].stage] ?? liveLogs[liveLogs.length - 1].stage}</span>
              <span>{liveLogs[liveLogs.length - 1].message}</span>
            </div>
          )}
        </section>
      ) : session && (
        <section className="summary-strip">
          <div className="summary-main">
            <span className={`status-pill ${session.status}`}>
              {session.status === 'ok' ? <IconCheck width={13} height={13} /> : <IconAlert width={13} height={13} />}
              {session.status === 'ok' ? 'OK' : L.error}
            </span>
            <span className="summary-text" title={session.summary}>{session.summary}</span>
          </div>
          <div className="meta-chips">
            {session.tlsVersion && <span className="meta-chip"><b>{L.tls}</b> {session.tlsVersion}</span>}
            {session.alpn && <span className="meta-chip"><b>{L.alpn}</b> {session.alpn}</span>}
            {(session.httpStatus ?? 0) > 0 && <span className="meta-chip"><b>{L.http}</b> {session.httpStatus}</span>}
            {session.dnsStatus && <span className="meta-chip"><b>{L.rcode}</b> {session.dnsStatus}</span>}
            <span className="meta-chip"><b>{L.duration}</b> {session.totalMs.toFixed(1)} ms</span>
            {session.tlsServer && <span className="meta-chip muted">CN: {session.tlsServer}</span>}
          </div>
          {session.answers && session.answers.length > 0 && (
            <div className="answers-strip">
              <span className="answers-label">{L.answers} ({session.answers.length})</span>
              {session.answers.slice(0, 6).map((a, i) => (
                <span key={i} className="answer-chip"><b>{a.type}</b> {a.data} <em>{a.ttl}s</em></span>
              ))}
            </div>
          )}
          {session.timings.length > 0 && (
            <div className="timing-bar">
              {session.timings.map((tm, i) => (
                <div key={i} className={`timing-seg ts-${i}`} style={{ width: `${Math.max(2, (tm.ms / totalTiming) * 100)}%` }}
                  title={`${tm.label}: ${tm.ms.toFixed(2)} ms`}>
                  <span>{tm.label} {tm.ms.toFixed(1)}ms</span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {running && <div className="loading-bar" aria-label={L.loading} />}

      <main className="workspace">
        <div className="pane packet-pane">
          {session ? (
            <PacketList packets={session.packets} selectedId={selectedPacketId} filter={filter}
              onFilter={setFilter} onSelect={selectPacket} labels={L} />
          ) : (
            <div className="welcome">
              <IconLayers width={34} height={34} />
              <h2>{L.noSession}</h2>
              <p>{L.noPackets}</p>
              <span className="hint">{L.offlineHint}</span>
            </div>
          )}
        </div>

        <div className="pane detail-pane">
          <div className="pane-toolbar detail-toolbar">
            <span className="pane-title"><IconLayers width={14} height={14} /> {L.protocolTree}</span>
            <div className="toolbar-actions">
              <button onClick={expandAll} title={L.expandAll}>{L.expandAll}</button>
              <button onClick={() => setExpanded(new Set())} title={L.collapseAll}>{L.collapseAll}</button>
              <button onClick={copyHex} disabled={!packet}><IconCopy width={13} height={13} /> {copied ? L.copied : L.copyHex}</button>
              <button onClick={exportJson} disabled={!session}><IconDownload width={13} height={13} /> {L.exportJson}</button>
            </div>
          </div>

          <div className="detail-split">
            <div className="tree-pane">
              {packet ? (
                <ProtocolTree fields={packet.fields} selectedId={selectedFieldId}
                  expanded={expanded} onToggle={toggleExpand} onSelect={handleSelectField}
                  selectedFieldId={selectedFieldId} />
              ) : <div className="empty-pane">{L.noPackets}</div>}
            </div>
          </div>

          <div className="hex-pane">
            <div className="hex-toolbar">
              <div className="hex-tabs">
                <button className={bottomTab === 'hex' ? 'active' : ''} onClick={() => setBottomTab('hex')}>{L.hexTab}</button>
                {session?.jsonText && (
                  <button className={bottomTab === 'json' ? 'active' : ''} onClick={() => setBottomTab('json')}>{L.jsonTab}</button>
                )}
                <button className={bottomTab === 'log' ? 'active' : ''} onClick={() => setBottomTab('log')}>
                  <IconTerminal width={11} height={11} style={{ marginRight: 4, verticalAlign: '-1px' }} />
                  {L.logTab}
                  {displayLogs.length > 0 && <span className="tab-count">{displayLogs.length}</span>}
                </button>
              </div>
              {packet && bottomTab === 'hex' && (
                <div className="legend">
                  <span className="legend-title">{L.legend}:</span>
                  {layers.map((l, i) => (
                    <button key={i} className="legend-item" onClick={() => setSyntheticField({
                      id: `__layer_${i}`, label: l.name, start: l.start, length: l.length, layer: l.key,
                    })} title={`${l.name} · ${l.start}..${l.start + l.length - 1} · ${l.summary ?? ''}`}>
                      <i style={{ background: l.color }} />{l.name}
                    </button>
                  ))}
                </div>
              )}
              {selectedField && bottomTab === 'hex' && (
                <span className="selection-info">
                  {selectedField.label} · {selectedField.length} {L.bytes} @ 0x{selectedField.start.toString(16).padStart(4, '0')}
                </span>
              )}
            </div>
            {bottomTab === 'log' ? (
              <CaptureLog logs={displayLogs} labels={L} running={running} />
            ) : packet && bottomTab === 'hex' ? (
              <HexViewer packet={packet} selectedField={selectedField} hoveredField={hoveredField}
                onByteClick={handleByteClick} onByteHover={handleByteHover} labels={L} />
            ) : bottomTab === 'json' && session?.jsonText ? (
              <pre className="json-view">{JSON.stringify(JSON.parse(session.jsonText), null, 2)}</pre>
            ) : (
              <div className="empty-pane">{L.noPackets}</div>
            )}
          </div>
        </div>
      </main>

      <UpdateDialog open={updateOpen} onClose={() => setUpdateOpen(false)} info={updateInfo}
        config={updateConfig} checking={checkingUpdate} onCheck={(force) => void doCheckUpdate(force)}
        onToggleAuto={(enabled) => void toggleAutoCheck(enabled)} onOpen={openExternal}
        labels={L} version={version} />

      <PresetDialog open={presetOpen} onClose={() => setPresetOpen(false)} presets={presets}
        mode={mode} onSave={handleSavePreset} onDelete={handleDeletePreset}
        onReset={handleResetPresets} onUse={usePreset} labels={L} />
    </div>
  )
}
