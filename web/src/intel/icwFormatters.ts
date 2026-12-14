import { ICW_PROVIDER_OPTIONS, type IcpRow, type InvestmentRow } from './icwTypes.js'

const TERMINAL_STATUSES = new Set(['succeeded', 'partial', 'failed', 'cancelled'])

export function isTerminalIcwStatus(status?: string | null): boolean {
  return !!status && TERMINAL_STATUSES.has(status)
}

export function formatIcwDate(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date)
}

export function formatIcwShortTime(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}

export function formatIcwDuration(startedAt?: string | null, finishedAt?: string | null): string {
  if (!startedAt) return '—'
  const started = new Date(startedAt).getTime()
  const finished = finishedAt ? new Date(finishedAt).getTime() : Date.now()
  if (!Number.isFinite(started) || !Number.isFinite(finished)) return '—'

  const milliseconds = Math.max(0, finished - started)
  if (milliseconds < 1000) return `${milliseconds} 毫秒`
  const seconds = Math.round(milliseconds / 1000)
  if (seconds < 60) return `${seconds} 秒`
  const minutes = Math.floor(seconds / 60)
  const remainder = seconds % 60
  return remainder ? `${minutes} 分 ${remainder} 秒` : `${minutes} 分钟`
}

export function formatDurationMs(milliseconds?: number | null): string {
  if (milliseconds == null || !Number.isFinite(milliseconds) || milliseconds <= 0) return '0 秒'
  if (milliseconds < 1000) return `${Math.round(milliseconds)} 毫秒`
  const seconds = Math.round(milliseconds / 1000)
  if (seconds < 60) return `${seconds} 秒`
  const minutes = Math.floor(seconds / 60)
  const remainder = seconds % 60
  return remainder ? `${minutes} 分 ${remainder} 秒` : `${minutes} 分钟`
}

export function formatPercent(value?: number | string | null, maximumFractionDigits = 2): string {
  if (value == null || value === '') return '—'
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return '—'
  return `${new Intl.NumberFormat('zh-CN', { maximumFractionDigits }).format(numeric)}%`
}

export function isHoldingUnknown(row: Pick<InvestmentRow, 'holding_percent' | 'holding_unknown'>): boolean {
  if (row.holding_unknown) return true
  if (row.holding_percent == null || row.holding_percent === '') return true
  return !Number.isFinite(Number(row.holding_percent))
}

export function formatHoldingPercent(
  value?: number | string | null,
  maximumFractionDigits = 2,
  holdingUnknown = false,
): string {
  if (holdingUnknown || value == null || value === '') return '比例未知'
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return '比例未知'
  return formatPercent(numeric, maximumFractionDigits)
}

export function providerLabel(id: string): string {
  return (
    ICW_PROVIDER_OPTIONS.find((item) => item.value === id)?.label ??
    (id === 'tianyancha-anonymous' ? '天眼查' : id)
  )
}

export function sourceTags(value?: string | null): string[] {
  if (!value) return []
  return [
    ...new Set(
      value
        .split(/[、,]/)
        .map((item) => providerLabel(item.trim()))
        .filter(Boolean),
    ),
  ]
}

export function safeHttpUrl(raw?: string | null): string | undefined {
  const value = String(raw ?? '').trim()
  if (!value) return undefined
  try {
    const parsed = new URL(value)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString()
    }
  } catch {
    return undefined
  }
  return undefined
}

export function icpRowKey(row: IcpRow): string {
  return [
    row.domain,
    row.unit_name,
    row.main_licence,
    row.service_licence,
    row.update_time,
  ].join('\0')
}

export function parseDomains(text: string): {
  domains: string[]
  invalid: { line: number; value: string }[]
  duplicates: number
} {
  const valid = new Set<string>()
  const invalid: { line: number; value: string }[] = []
  let candidates = 0

  text.split(/\r?\n/).forEach((lineText, index) => {
    for (const raw of lineText
      .split(/[,，;；]+/)
      .map((value) => value.trim())
      .filter(Boolean)) {
      candidates += 1
      try {
        const value = raw.toLowerCase().replace(/^\*\./, '')
        const url = new URL(value.includes('://') ? value : `https://${value}`)
        const domain = url.hostname.replace(/\.$/, '')
        if (
          !['http:', 'https:'].includes(url.protocol) ||
          url.username ||
          url.password ||
          url.port ||
          url.pathname !== '/' ||
          url.search ||
          url.hash ||
          domain.length > 253 ||
          !domain.includes('.') ||
          /^\d+(\.\d+){3}$/.test(domain) ||
          !domain
            .split('.')
            .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
        ) {
          throw new Error('invalid domain')
        }
        valid.add(domain)
      } catch {
        invalid.push({ line: index + 1, value: raw })
      }
    }
  })

  return {
    domains: [...valid],
    invalid,
    duplicates: Math.max(0, candidates - valid.size - invalid.length),
  }
}

export type SortState = { key: string; order: 'ascend' | 'descend' } | null

export function filterAndSortInvestments(
  investments: InvestmentRow[],
  {
    term = '',
    holdingFilter = 'all',
    depthFilter = 'all',
    sort = null,
  }: {
    term?: string
    holdingFilter?: string
    depthFilter?: string
    sort?: SortState
  } = {},
): InvestmentRow[] {
  const normalizedTerm = term.trim().toLowerCase()
  const rows = investments.filter((row) => {
    if (
      normalizedTerm &&
      !`${row.parent_name} ${row.child_name} ${row.source}`.toLowerCase().includes(normalizedTerm)
    ) {
      return false
    }
    const unknown = isHoldingUnknown(row)
    if (holdingFilter !== 'all') {
      if (holdingFilter === 'unknown') {
        if (!unknown) return false
      } else {
        if (unknown) return false
        const holding = Number(row.holding_percent)
        if (!Number.isFinite(holding)) return false
        if (holdingFilter === '100' && holding < 100) return false
        if (holdingFilter !== '100' && holding < Number(holdingFilter)) return false
      }
    }
    if (depthFilter !== 'all') {
      if (depthFilter === '3' && row.depth < 3) return false
      if (depthFilter !== '3' && row.depth !== Number(depthFilter)) return false
    }
    return true
  })

  if (!sort) return rows
  return [...rows].sort((a, b) => {
    if (sort.key === 'holding_percent') {
      const left = isHoldingUnknown(a) ? null : Number(a.holding_percent)
      const right = isHoldingUnknown(b) ? null : Number(b.holding_percent)
      if (left === null && right === null) return 0
      if (left === null) return 1
      if (right === null) return -1
      return sort.order === 'descend' ? right - left : left - right
    }
    if (sort.key === 'depth') {
      const left = Number(a.depth ?? 0)
      const right = Number(b.depth ?? 0)
      return sort.order === 'descend' ? right - left : left - right
    }
    const left = String(a[sort.key as keyof InvestmentRow] ?? '')
    const right = String(b[sort.key as keyof InvestmentRow] ?? '')
    const result = left.localeCompare(right, 'zh-CN')
    return sort.order === 'descend' ? -result : result
  })
}

export type InvestmentTreeRow = InvestmentRow & { key: string; children?: InvestmentTreeRow[] }

export function investmentTree(rows: InvestmentRow[]): InvestmentTreeRow[] {
  const outgoing = new Map<string, number[]>()
  const parentKeys = new Set<string>()
  rows.forEach((row, index) => {
    const key = `${row.depth}\0${row.parent_name}`
    outgoing.set(key, [...(outgoing.get(key) ?? []), index])
    parentKeys.add(`${row.depth + 1}\0${row.child_name}`)
  })
  const used = new Set<number>()
  const build = (row: InvestmentRow, index: number, ancestors: Set<string>): InvestmentTreeRow => {
    used.add(index)
    const next = new Set(ancestors).add(row.child_name)
    const children = (outgoing.get(`${row.depth + 1}\0${row.child_name}`) ?? [])
      .filter((childIndex) => !used.has(childIndex) && !next.has(rows[childIndex].child_name))
      .map((childIndex) => build(rows[childIndex], childIndex, next))
    return {
      ...row,
      key: `${index}-${[...ancestors].join('/')}`,
      ...(children.length ? { children } : {}),
    }
  }
  const roots = rows.flatMap((row, index) =>
    !parentKeys.has(`${row.depth}\0${row.parent_name}`)
      ? [build(row, index, new Set([row.parent_name]))]
      : [],
  )
  rows.forEach((row, index) => {
    if (!used.has(index)) {
      roots.push(build(row, index, new Set([row.parent_name])))
    }
  })
  return roots
}
