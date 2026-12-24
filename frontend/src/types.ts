export interface Field {
  id: string
  label: string
  value?: string
  start: number
  length: number
  layer: string
  severity?: string
  children?: Field[]
}

export interface Layer {
  key: string
  name: string
  start: number
  length: number
  color: string
  summary?: string
}

export interface Segment {
  start: number
  length: number
  kind: 'wire' | 'decrypted'
  label: string
}

export interface Packet {
  id: number
  timestamp: string
  timeMs: number
  direction: 'TX' | 'RX' | 'INFO'
  protocol: string
  length: number
  summary: string
  hex: string
  segments: Segment[]
  layers: Layer[]
  fields: Field[]
  flags?: string[]
}

export interface Timing {
  label: string
  ms: number
}

export interface LogEntry {
  time: string
  stage: string
  level: string // info | ok | warn | error
  message: string
}

export interface Answer {
  name: string
  type: string
  class: string
  ttl: number
  data: string
}

export interface Session {
  id: string
  mode: string
  endpoint: string
  queryName: string
  queryType: string
  status: 'ok' | 'error'
  error?: string
  startedAt: string
  totalMs: number
  packets: Packet[]
  timings: Timing[]
  logs?: LogEntry[]
  summary: string
  jsonText?: string
  tlsServer?: string
  alpn?: string
  tlsVersion?: string
  cipher?: string
  httpStatus?: number
  dnsStatus?: string
  answers?: Answer[]
}

export interface QueryRequest {
  mode: string
  endpoint: string
  name: string
  qtype: string
  method: string
  rd: boolean
  cd: boolean
  do: boolean
  edns: boolean
  ednsSubnet: string
  insecureSkipVerify: boolean
  timeoutMs: number
}

export interface Preset {
  id: string
  name: string
  endpoint: string
  mode: string
  note: string
}

export interface UpdateConfig {
  autoCheck: boolean
  checkedAt: number
}

export interface ReleaseAsset {
  name: string
  downloadUrl: string
  size: number
  contentType: string
}

export interface UpdateInfo {
  hasUpdate: boolean
  currentVersion: string
  latestVersion: string
  tagName: string
  releaseUrl: string
  publishedAt: string
  notes: string
  prerelease: boolean
  assets: ReleaseAsset[]
  suggestedAsset?: ReleaseAsset
  checkedAt: number
  fromCache: boolean
  error: string
}
