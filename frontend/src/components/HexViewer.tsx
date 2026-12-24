import { useMemo } from 'react'
import type { Field, Packet } from '../types'
import { byteLayers, formatOffset, hexToBytes, layerColor } from '../protocol'
import { Dict } from '../i18n'

interface Props {
  packet: Packet
  selectedField: Field | undefined
  hoveredField: Field | undefined
  onByteClick: (offset: number) => void
  onByteHover: (offset: number | null) => void
  labels: Dict
}

export function HexViewer({ packet, selectedField, hoveredField, onByteClick, onByteHover, labels }: Props) {
  const bytes = useMemo(() => hexToBytes(packet.hex), [packet.hex])
  const layers = useMemo(() => byteLayers(packet), [packet])
  const rowCount = Math.ceil(bytes.length / 16)
  const rows = Array.from({ length: rowCount }, (_, i) => i * 16)

  const inRange = (f: Field | undefined, idx: number) =>
    !!f && f.length > 0 && idx >= f.start && idx < f.start + f.length

  const decryptedBoundary = packet.segments.find((s) => s.kind === 'decrypted' && s.start > 0)?.start ?? -1
  const dividerBefore = (rowStart: number) =>
    decryptedBoundary > rowStart && decryptedBoundary <= rowStart + 16 ? decryptedBoundary : -1

  return (
    <div className="hex-view">
      <div className="hex-head">
        <span className="hex-col-off">{labels.offset}</span>
        <div className="hex-col-bytes">
          {Array.from({ length: 16 }, (_, i) => (
            <span key={i} className="hex-col-idx">{i.toString(16).padStart(2, '0')}</span>
          ))}
        </div>
        <span className="hex-col-ascii">{labels.ascii}</span>
      </div>
      <div className="hex-rows">
        {rows.map((start) => {
          const div = dividerBefore(start)
          return (
            <div key={start}>
              {div > 0 && (
                <div className="hex-divider">
                  <span className="hex-divider-line" />
                  <span className="hex-divider-label">{labels.decryptedDivider} @ 0x{div.toString(16).padStart(4, '0')}</span>
                  <span className="hex-divider-line" />
                </div>
              )}
              <div className="hex-row">
                <span className="hex-col-off">{formatOffset(start)}</span>
                <div className="hex-col-bytes">
                  {Array.from({ length: 16 }, (_, k) => {
                    const idx = start + k
                    if (idx >= bytes.length) return <span key={k} className="hex-cell empty" />
                    const layer = layers[idx]
                    const color = layer ? layer.color : layerColor('frame')
                    const sel = inRange(selectedField, idx)
                    const hov = inRange(hoveredField, idx)
                    return (
                      <span
                        key={k}
                        className={`hex-cell${sel ? ' sel' : ''}${hov ? ' hov' : ''}${idx === decryptedBoundary ? ' seg-start' : ''}`}
                        style={{ ['--tint' as string]: color }}
                        title={`${formatOffset(idx)} · ${layer?.name ?? 'Frame'} · 0x${bytes[idx].toString(16).padStart(2, '0')}`}
                        onClick={() => onByteClick(idx)}
                        onMouseEnter={() => onByteHover(idx)}
                        onMouseLeave={() => onByteHover(null)}
                      >
                        {bytes[idx].toString(16).padStart(2, '0')}
                      </span>
                    )
                  })}
                </div>
                <span className="hex-col-ascii">
                  {Array.from({ length: 16 }, (_, k) => {
                    const idx = start + k
                    if (idx >= bytes.length) return <span key={k} className="ascii-cell empty" />
                    const b = bytes[idx]
                    const layer = layers[idx]
                    const color = layer ? layer.color : layerColor('frame')
                    const sel = inRange(selectedField, idx)
                    const hov = inRange(hoveredField, idx)
                    return (
                      <span
                        key={k}
                        className={`ascii-cell${sel ? ' sel' : ''}${hov ? ' hov' : ''}`}
                        style={{ ['--tint' as string]: color }}
                        onClick={() => onByteClick(idx)}
                        onMouseEnter={() => onByteHover(idx)}
                        onMouseLeave={() => onByteHover(null)}
                      >
                        {b >= 32 && b <= 126 ? String.fromCharCode(b) : '·'}
                      </span>
                    )
                  })}
                </span>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
