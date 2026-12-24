import type { Field, Layer, Packet } from './types'

export function flattenFields(fields: Field[]): Field[] {
  const out: Field[] = []
  const walk = (list: Field[]) => {
    for (const f of list) {
      out.push(f)
      if (f.children?.length) walk(f.children)
    }
  }
  walk(fields)
  return out
}

export function ancestorsOf(fields: Field[], targetId: string): string[] {
  const path: string[] = []
  const walk = (list: Field[], chain: string[]): boolean => {
    for (const f of list) {
      if (f.id === targetId) {
        path.push(...chain)
        return true
      }
      if (f.children?.length && walk(f.children, [...chain, f.id])) return true
    }
    return false
  }
  walk(fields, [])
  return path
}

export function fieldById(fields: Field[], id: string | null): Field | undefined {
  if (!id) return undefined
  return flattenFields(fields).find((f) => f.id === id)
}

// Deepest field covering byte offset (last in tree order at greatest depth).
export function deepestFieldAt(fields: Field[], offset: number): Field | undefined {
  let best: Field | undefined
  let bestDepth = -1
  const walk = (list: Field[], depth: number) => {
    for (const f of list) {
      if (f.length > 0 && offset >= f.start && offset < f.start + f.length && depth >= bestDepth) {
        best = f
        bestDepth = depth
      }
      if (f.children?.length) walk(f.children, depth + 1)
    }
  }
  walk(fields, 0)
  return best
}

// Most specific protocol layer for each byte: later layers (DNS/JSON) override earlier (HTTP/2 DATA).
export function byteLayers(packet: Packet): (Layer | undefined)[] {
  const arr: (Layer | undefined)[] = new Array(packet.length).fill(undefined)
  for (const layer of packet.layers) {
    const start = Math.max(0, layer.start)
    const end = Math.min(packet.length, layer.start + layer.length)
    for (let i = start; i < end; i++) arr[i] = layer
  }
  return arr
}

export function uniqueLayers(packet: Packet): Layer[] {
  const seen = new Set<string>()
  const out: Layer[] = []
  for (const l of packet.layers) {
    const key = `${l.key}:${l.name}`
    if (!seen.has(key)) {
      seen.add(key)
      out.push(l)
    }
  }
  return out
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function formatOffset(n: number): string {
  return n.toString(16).padStart(4, '0')
}

export function layerColor(layerKey: string): string {
  switch (layerKey) {
    case 'tcp': return '#3b82f6'
    case 'tls': return '#a855f7'
    case 'http': return '#0ea5e9'
    case 'http2': return '#f59e0b'
    case 'dns': return '#10b981'
    case 'json': return '#06b6d4'
    case 'decrypted': return '#ec4899'
    default: return '#64748b'
  }
}
