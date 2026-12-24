import { useEffect, useRef } from 'react'
import type { Field } from '../types'
import { layerColor } from '../protocol'
import { IconChevron } from '../icons'

interface Props {
  fields: Field[]
  selectedId: string | null
  expanded: Set<string>
  onToggle: (id: string) => void
  onSelect: (field: Field) => void
  selectedFieldId?: string | null
}

export function ProtocolTree({ fields, selectedId, expanded, onToggle, onSelect, selectedFieldId }: Props) {
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!selectedFieldId) return
    const el = containerRef.current?.querySelector(`[data-field-id="${selectedFieldId}"]`)
    el?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [selectedFieldId])

  const render = (list: Field[], depth: number) =>
    list.map((f) => {
      const hasChildren = !!f.children?.length
      const isOpen = expanded.has(f.id)
      const isSelected = selectedId === f.id
      const color = layerColor(f.layer)
      const span = f.length > 0 ? `${f.start.toString(16).padStart(4, '0')}..${(f.start + f.length - 1).toString(16).padStart(4, '0')}` : `@${f.start.toString(16).padStart(4, '0')}`
      return (
        <div key={f.id}>
          <div
            className={`tree-row${isSelected ? ' selected' : ''}${f.severity ? ' severity-' + f.severity : ''}`}
            data-field-id={f.id}
            style={{ paddingLeft: 10 + depth * 16 }}
            onClick={() => onSelect(f)}
          >
            <span
              className={`tree-caret${hasChildren ? '' : ' empty'}`}
              onClick={(e) => {
                e.stopPropagation()
                if (hasChildren) onToggle(f.id)
              }}
            >
              {hasChildren && <IconChevron width={13} height={13} style={{ transform: isOpen ? 'rotate(90deg)' : 'none' }} />}
            </span>
            <span className="tree-dot" style={{ background: color }} />
            <span className="tree-label" title={f.label}>{f.label}</span>
            {f.value && <span className="tree-value" title={f.value}>{f.value}</span>}
            <span className="tree-offset">{span}</span>
          </div>
          {hasChildren && isOpen && render(f.children!, depth + 1)}
        </div>
      )
    })

  return <div className="tree-container" ref={containerRef}>{render(fields, 0)}</div>
}
