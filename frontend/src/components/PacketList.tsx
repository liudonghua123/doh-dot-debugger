import type { Packet } from '../types'
import { Dict } from '../i18n'
import { IconSearch } from '../icons'

interface Props {
  packets: Packet[]
  selectedId: number | null
  filter: string
  onFilter: (v: string) => void
  onSelect: (id: number) => void
  labels: Dict
}

export function PacketList({ packets, selectedId, filter, onFilter, onSelect, labels }: Props) {
  const q = filter.toLowerCase().trim()
  const visible = q
    ? packets.filter((p) =>
        [p.id, p.direction, p.protocol, p.summary, p.length, ...(p.layers.map((l) => l.name))]
          .join(' ').toLowerCase().includes(q),
      )
    : packets

  return (
    <div className="packet-list">
      <div className="pane-toolbar">
        <span className="pane-title">{labels.packets}</span>
        <span className="pane-count">{visible.length}/{packets.length}</span>
        <div className="filter-box">
          <IconSearch width={13} height={13} />
          <input value={filter} onChange={(e) => onFilter(e.target.value)} placeholder={labels.filter} />
        </div>
      </div>
      <div className="packet-table-wrap">
        <table className="packet-table">
          <thead>
            <tr>
              <th style={{ width: 46 }}>{labels.no}</th>
              <th style={{ width: 78 }}>{labels.time}</th>
              <th style={{ width: 46 }}>{labels.direction}</th>
              <th style={{ width: 108 }}>{labels.protocol}</th>
              <th style={{ width: 66 }}>{labels.length}</th>
              <th>{labels.summary}</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => (
              <tr
                key={p.id}
                className={`${selectedId === p.id ? 'active ' : ''}dir-${p.direction.toLowerCase()}`}
                onClick={() => onSelect(p.id)}
              >
                <td className="mono dim">{p.id}</td>
                <td className="mono dim">{p.timestamp}</td>
                <td><span className={`dir-badge dir-${p.direction.toLowerCase()}`}>{p.direction}</span></td>
                <td className="proto-cell">{p.protocol}</td>
                <td className="mono">{p.length}</td>
                <td className="summary-cell" title={p.summary}>{p.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {visible.length === 0 && <div className="empty-list">{labels.noPackets}</div>}
      </div>
    </div>
  )
}
