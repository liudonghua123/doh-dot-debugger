import { useEffect, useRef, useState } from 'react'
import type { Dict } from '../i18n'
import type { LogEntry } from '../types'
import { IconCheck, IconCopy, IconTerminal } from '../icons'

interface Props {
  logs: LogEntry[]
  labels: Dict
  running: boolean
}

const stageLabel = (stage: string, L: Dict) => {
  const map: Record<string, string> = {
    dns: L.stageDns, tcp: L.stageTcp, tls: L.stageTls,
    http2: L.stageHttp2, dot: L.stageDot, parse: L.stageParse,
    done: L.stageDone, error: L.stageError,
  }
  return map[stage] ?? stage.toUpperCase()
}

export function CaptureLog({ logs, labels: L, running }: Props) {
  const endRef = useRef<HTMLDivElement>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: 'end' })
  }, [logs.length])

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(logs.map((e) => `[${e.time}] [${e.stage}] ${e.message}`).join('\n'))
      setCopied(true)
      setTimeout(() => setCopied(false), 1400)
    } catch { /* clipboard unavailable */ }
  }

  return (
    <div className="log-view">
      <div className="log-toolbar">
        <span className="log-title"><IconTerminal width={13} height={13} /> {L.logTab} <b>{logs.length}</b></span>
        <button className="log-copy" onClick={copy} disabled={!logs.length}>
          <IconCopy width={12} height={12} /> {copied ? L.copied : L.copyLog}
        </button>
      </div>
      <div className="log-rows">
        {logs.length === 0 ? (
          <div className="empty-pane">{running ? L.waiting : L.logEmpty}</div>
        ) : logs.map((e, i) => (
          <div key={i} className={`log-row log-${e.level}`}>
            <span className="log-time">{e.time}</span>
            <span className={`log-stage st-${e.stage}`}>{stageLabel(e.stage, L)}</span>
            <span className="log-msg">
              {e.level === 'ok' && <IconCheck width={11} height={11} />}
              {e.message}
            </span>
          </div>
        ))}
        {running && <div className="log-cursor"><span className="spinner tiny" /> {L.capturing}...</div>}
        <div ref={endRef} />
      </div>
    </div>
  )
}
