import type { IcpRow, SubdomainResultItem } from './icwTypes.js'

export type AddressBlockReason =
  | 'public'
  | 'invalid'
  | 'documentation'
  | 'unspecified'
  | 'metadata'
  | 'loopback'
  | 'link_local'
  | 'multicast'
  | 'private'

export interface AddressGuardResult {
  raw: string
  normalized: string
  valid: boolean
  allowed: boolean
  family: 'ipv4' | 'ipv6' | null
  reason: AddressBlockReason
  label: string
}

export interface ProtectedTargetEntry {
  target: string
  kind: 'ip' | 'url' | 'cidr'
  reason: AddressBlockReason
  label: string
}

export interface SendToScanExtraction {
  kind: 'collection' | 'subdomain'
  urls: string[]
  domains: string[]
  publicIps: string[]
  wildcardHosts: string[]
  wildcardCount: number
  protectedIps: ProtectedTargetEntry[]
  protectedUrls: ProtectedTargetEntry[]
  invalidEntries: string[]
}

export interface BucketSelection {
  urls: boolean
  domains: boolean
  publicIps: boolean
}

export interface TargetValidationSummary {
  targets: string[]
  urlCount: number
  domainCount: number
  ipv4Count: number
  ipv6Count: number
  hasDomainOrUrl: boolean
  hasIpv6: boolean
  requiresHttp: boolean
  forbidsPort: boolean
  blockedTargets: ProtectedTargetEntry[]
  invalidTargets: string[]
  errors: string[]
  canSubmit: boolean
}

interface CidrRange {
  start: bigint
  end: bigint
  reason: Exclude<AddressBlockReason, 'public' | 'invalid'>
  label: string
}

function bytesToBigInt(bytes: readonly number[]): bigint {
  let value = 0n
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte & 0xff)
  }
  return value
}

function parseIpv4Bytes(raw: string): number[] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const num = Number(part)
    if (num < 0 || num > 255) return null
    out.push(num)
  }
  return out
}

function parseIpv6Bytes(raw: string): number[] | null {
  let addr = raw
  const zoneIndex = addr.indexOf('%')
  if (zoneIndex !== -1) {
    const zone = addr.slice(zoneIndex + 1)
    if (!zone) return null
    addr = addr.slice(0, zoneIndex)
  }
  if (!addr.includes(':') || addr.includes(':::')) return null

  const doubleColonParts = addr.split('::')
  if (doubleColonParts.length > 2) return null

  const parseSegment = (segment: string, allowIpv4Tail: boolean): number[] | null => {
    if (!segment) return []
    const tokens = segment.split(':')
    const groups: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]
      if (!token) return null
      if (token.includes('.')) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null
        const v4 = parseIpv4Bytes(token)
        if (!v4) return null
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null
        groups.push(Number.parseInt(token, 16))
      }
    }
    return groups
  }

  let groups: number[]
  if (doubleColonParts.length === 2) {
    const left = parseSegment(doubleColonParts[0], false)
    const right = parseSegment(doubleColonParts[1], true)
    if (!left || !right) return null
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    groups = [...left, ...new Array<number>(missing).fill(0), ...right]
  } else {
    const all = parseSegment(addr, true)
    if (!all || all.length !== 8) return null
    groups = all
  }

  const bytes: number[] = []
  for (const group of groups) {
    bytes.push((group >> 8) & 0xff, group & 0xff)
  }
  return bytes
}

function unmapIpv4FromIpv6(bytes: readonly number[]): number[] | null {
  if (bytes.length !== 16) return null
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) return null
  }
  if (bytes[10] !== 0xff || bytes[11] !== 0xff) return null
  return bytes.slice(12, 16)
}

function formatIpv4(bytes: readonly number[]): string {
  return bytes.join('.')
}

function formatIpv6Canonical(bytes: readonly number[]): string {
  const groups: number[] = []
  for (let i = 0; i < 16; i += 2) {
    groups.push((bytes[i] << 8) | bytes[i + 1])
  }
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i
        curLen = 1
      } else {
        curLen++
      }
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':')
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':')
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':')
  return `${left}::${right}`
}

function makeRange(
  baseBytes: readonly number[],
  prefixLen: number,
  bits: 32 | 128,
  reason: CidrRange['reason'],
  label: string,
): CidrRange {
  const hostBits = BigInt(bits - prefixLen)
  const mask = hostBits === 0n ? (1n << BigInt(bits)) - 1n : (((1n << BigInt(bits)) - 1n) ^ ((1n << hostBits) - 1n))
  const start = bytesToBigInt(baseBytes) & mask
  const end = start | ((1n << hostBits) - 1n)
  return { start, end, reason, label }
}

const IPV4_BLOCKED_RANGES: readonly CidrRange[] = [
  makeRange([192, 0, 2, 0], 24, 32, 'documentation', '文档保留网段 (192.0.2.0/24)'),
  makeRange([198, 51, 100, 0], 24, 32, 'documentation', '文档保留网段 (198.51.100.0/24)'),
  makeRange([203, 0, 113, 0], 24, 32, 'documentation', '文档保留网段 (203.0.113.0/24)'),
  makeRange([0, 0, 0, 0], 32, 32, 'unspecified', '未指定地址 (0.0.0.0)'),
  makeRange([100, 100, 100, 200], 32, 32, 'metadata', '云元数据地址 (100.100.100.200)'),
  makeRange([169, 254, 169, 254], 32, 32, 'metadata', '云元数据地址 (169.254.169.254)'),
  makeRange([127, 0, 0, 0], 8, 32, 'loopback', '回环地址 (127.0.0.0/8)'),
  makeRange([169, 254, 0, 0], 16, 32, 'link_local', '链路本地地址 (169.254.0.0/16)'),
  makeRange([224, 0, 0, 0], 4, 32, 'multicast', '组播地址 (224.0.0.0/4)'),
  makeRange([10, 0, 0, 0], 8, 32, 'private', 'RFC1918 内网地址 (10.0.0.0/8)'),
  makeRange([172, 16, 0, 0], 12, 32, 'private', 'RFC1918 内网地址 (172.16.0.0/12)'),
  makeRange([192, 168, 0, 0], 16, 32, 'private', 'RFC1918 内网地址 (192.168.0.0/16)'),
]

const IPV6_BLOCKED_RANGES: readonly CidrRange[] = [
  makeRange(
    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    32,
    128,
    'documentation',
    '文档保留网段 (2001:db8::/32)',
  ),
  makeRange(
    [0x3f, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    20,
    128,
    'documentation',
    '文档保留网段 (3fff::/20)',
  ),
  makeRange(new Array<number>(16).fill(0), 128, 128, 'unspecified', '未指定地址 (::)'),
  makeRange([...new Array<number>(15).fill(0), 1], 128, 128, 'loopback', '回环地址 (::1)'),
  makeRange(
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    10,
    128,
    'link_local',
    '链路本地地址 (fe80::/10)',
  ),
  makeRange(
    [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    8,
    128,
    'multicast',
    '组播地址 (ff00::/8)',
  ),
  makeRange(
    [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    7,
    128,
    'private',
    'ULA 内网地址 (fc00::/7)',
  ),
]

function findBlockedRange(
  start: bigint,
  end: bigint,
  ranges: readonly CidrRange[],
): CidrRange | undefined {
  for (const range of ranges) {
    if (start <= range.end && end >= range.start) {
      return range
    }
  }
  return undefined
}

/**
 * Classifies an IPv4 or IPv6 literal against shen-scan's production
 * `allowedAddress(addr, false)` and metadata guard rules.
 */
export function classifyAddress(rawIp: string): AddressGuardResult {
  const trimmed = String(rawIp ?? '').trim()
  if (!trimmed) {
    return {
      raw: trimmed,
      normalized: '',
      valid: false,
      allowed: false,
      family: null,
      reason: 'invalid',
      label: '无效 IP',
    }
  }

  const v4Bytes = parseIpv4Bytes(trimmed)
  if (v4Bytes) {
    const val = bytesToBigInt(v4Bytes)
    const blocked = findBlockedRange(val, val, IPV4_BLOCKED_RANGES)
    const normalized = formatIpv4(v4Bytes)
    if (blocked) {
      return {
        raw: trimmed,
        normalized,
        valid: true,
        allowed: false,
        family: 'ipv4',
        reason: blocked.reason,
        label: blocked.label,
      }
    }
    return {
      raw: trimmed,
      normalized,
      valid: true,
      allowed: true,
      family: 'ipv4',
      reason: 'public',
      label: '公网 IPv4',
    }
  }

  const v6Bytes = parseIpv6Bytes(trimmed)
  if (v6Bytes) {
    const unmapped = unmapIpv4FromIpv6(v6Bytes)
    if (unmapped) {
      const val = bytesToBigInt(unmapped)
      const blocked = findBlockedRange(val, val, IPV4_BLOCKED_RANGES)
      const normalized = formatIpv4(unmapped)
      if (blocked) {
        return {
          raw: trimmed,
          normalized,
          valid: true,
          allowed: false,
          family: 'ipv4',
          reason: blocked.reason,
          label: blocked.label,
        }
      }
      return {
        raw: trimmed,
        normalized,
        valid: true,
        allowed: true,
        family: 'ipv4',
        reason: 'public',
        label: '公网 IPv4',
      }
    }

    const val = bytesToBigInt(v6Bytes)
    const blocked = findBlockedRange(val, val, IPV6_BLOCKED_RANGES)
    const normalized = formatIpv6Canonical(v6Bytes)
    if (blocked) {
      return {
        raw: trimmed,
        normalized,
        valid: true,
        allowed: false,
        family: 'ipv6',
        reason: blocked.reason,
        label: blocked.label,
      }
    }
    return {
      raw: trimmed,
      normalized,
      valid: true,
      allowed: true,
      family: 'ipv6',
      reason: 'public',
      label: '公网 IPv6',
    }
  }

  return {
    raw: trimmed,
    normalized: '',
    valid: false,
    allowed: false,
    family: null,
    reason: 'invalid',
    label: '无效 IP',
  }
}

export function isPublicIp(rawIp: string): boolean {
  const result = classifyAddress(rawIp)
  return result.valid && result.allowed
}

/**
 * Validates a CIDR block against `allowedAddress` (including IPv4-mapped IPv6
 * CIDRs like `::ffff:192.0.2.0/126` and supernets like `203.0.112.0/23`).
 */
export function classifyCidr(rawCidr: string): {
  valid: boolean
  allowed: boolean
  family: 'ipv4' | 'ipv6' | null
  reason: AddressBlockReason
  label: string
} {
  const trimmed = String(rawCidr ?? '').trim()
  const slash = trimmed.indexOf('/')
  if (slash <= 0 || slash === trimmed.length - 1) {
    return { valid: false, allowed: false, family: null, reason: 'invalid', label: '无效 CIDR' }
  }
  const ipPart = trimmed.slice(0, slash)
  const maskPart = trimmed.slice(slash + 1)
  if (!/^(?:0|[1-9]\d{0,2})$/.test(maskPart)) {
    return { valid: false, allowed: false, family: null, reason: 'invalid', label: '无效 CIDR 掩码' }
  }
  const mask = Number(maskPart)

  const v4Bytes = parseIpv4Bytes(ipPart)
  if (v4Bytes) {
    if (mask < 0 || mask > 32) {
      return { valid: false, allowed: false, family: null, reason: 'invalid', label: '无效 IPv4 掩码' }
    }
    const range = makeRange(v4Bytes, mask, 32, 'private', '')
    const blocked = findBlockedRange(range.start, range.end, IPV4_BLOCKED_RANGES)
    if (blocked) {
      return { valid: true, allowed: false, family: 'ipv4', reason: blocked.reason, label: blocked.label }
    }
    return { valid: true, allowed: true, family: 'ipv4', reason: 'public', label: '公网 IPv4 CIDR' }
  }

  if (ipPart.includes('%')) {
    return { valid: false, allowed: false, family: null, reason: 'invalid', label: 'CIDR 不支持区域标识符' }
  }
  const v6Bytes = parseIpv6Bytes(ipPart)
  if (v6Bytes) {
    if (mask < 0 || mask > 128) {
      return { valid: false, allowed: false, family: null, reason: 'invalid', label: '无效 IPv6 掩码' }
    }
    const range = makeRange(v6Bytes, mask, 128, 'private', '')
    const v4MappedPrefixStart = 0xffffn << 32n
    const v4MappedPrefixEnd = v4MappedPrefixStart | 0xffffffffn
    if (range.start <= v4MappedPrefixEnd && range.end >= v4MappedPrefixStart) {
      const overlapStart = range.start > v4MappedPrefixStart ? range.start - v4MappedPrefixStart : 0n
      const overlapEnd = (range.end < v4MappedPrefixEnd ? range.end : v4MappedPrefixEnd) - v4MappedPrefixStart
      const mappedBlocked = findBlockedRange(overlapStart, overlapEnd, IPV4_BLOCKED_RANGES)
      if (mappedBlocked) {
        return {
          valid: true,
          allowed: false,
          family: 'ipv6',
          reason: mappedBlocked.reason,
          label: mappedBlocked.label,
        }
      }
    }
    const blocked = findBlockedRange(range.start, range.end, IPV6_BLOCKED_RANGES)
    if (blocked) {
      return { valid: true, allowed: false, family: 'ipv6', reason: blocked.reason, label: blocked.label }
    }
    return { valid: true, allowed: true, family: 'ipv6', reason: 'public', label: '公网 IPv6 CIDR' }
  }

  return { valid: false, allowed: false, family: null, reason: 'invalid', label: '无效 CIDR' }
}

/**
 * Matches `validHostname` in `internal/control/admin.go`, additionally
 * rejecting bare IP literals and local-only `localhost` names.
 */
export function isValidScanHostname(raw: string): boolean {
  const value = String(raw ?? '').trim().replace(/\.$/, '').toLowerCase()
  if (!value || value.length > 253) return false
  if (value === 'localhost' || value.endsWith('.localhost')) return false
  if (parseIpv4Bytes(value) || parseIpv6Bytes(value)) return false
  const labels = value.split('.')
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false
  }
  return true
}

function stripIpv6Brackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1)
  }
  return host
}

export function sanitizeScanHttpUrl(
  rawUrl: string,
):
  | { ok: true; url: string }
  | { ok: false; reason: 'invalid' | 'protected'; guardReason?: AddressBlockReason; detail: string } {
  const trimmed = String(rawUrl ?? '').trim()
  if (!trimmed || !trimmed.includes('://')) {
    return { ok: false, reason: 'invalid', detail: '无效 URL' }
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return { ok: false, reason: 'invalid', detail: 'URL 格式不合法' }
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'invalid', detail: `不支持协议 ${parsed.protocol}` }
  }
  if (!parsed.hostname) {
    return { ok: false, reason: 'invalid', detail: 'URL 缺少主机名' }
  }

  const host = decodeURIComponent(stripIpv6Brackets(parsed.hostname))
  const ipGuard = classifyAddress(host)
  if (ipGuard.valid) {
    if (!ipGuard.allowed) {
      return {
        ok: false,
        reason: 'protected',
        guardReason: ipGuard.reason,
        detail: ipGuard.label,
      }
    }
    return { ok: true, url: parsed.toString() }
  }

  if (!isValidScanHostname(host)) {
    return { ok: false, reason: 'invalid', detail: 'URL 主机名不合法' }
  }
  return { ok: true, url: parsed.toString() }
}

/**
 * Extracts and deduplicates valid root domains from ICW ICP records.
 */
export function extractFromIcpRecords(records: readonly IcpRow[]): SendToScanExtraction {
  const domainSet = new Set<string>()
  const protectedIps: ProtectedTargetEntry[] = []
  const seenProtected = new Set<string>()
  const invalidEntries: string[] = []

  for (const row of records) {
    const candidate = String(row.domain ?? '').trim().replace(/^\*\./, '').replace(/\.$/, '').toLowerCase()
    if (!candidate) continue

    const ipGuard = classifyAddress(candidate)
    if (ipGuard.valid) {
      if (!ipGuard.allowed && !seenProtected.has(ipGuard.normalized)) {
        seenProtected.add(ipGuard.normalized)
        protectedIps.push({
          target: candidate,
          kind: 'ip',
          reason: ipGuard.reason,
          label: ipGuard.label,
        })
      }
      continue
    }

    if (isValidScanHostname(candidate)) {
      domainSet.add(candidate)
    } else {
      invalidEntries.push(candidate)
    }
  }

  return {
    kind: 'collection',
    urls: [],
    domains: [...domainSet],
    publicIps: [],
    wildcardHosts: [],
    wildcardCount: 0,
    protectedIps,
    protectedUrls: [],
    invalidEntries: [...new Set(invalidEntries)],
  }
}

/**
 * Extracts URLs (prioritizing active HTTP status), valid hostnames (excluding
 * wildcards by default), and public IPs (excluding protected/private IPs by default).
 */
export function extractFromSubdomainResults(
  items: readonly SubdomainResultItem[],
  options: { includeWildcard?: boolean } = {},
): SendToScanExtraction {
  const includeWildcard = Boolean(options.includeWildcard)
  const wildcardHostSet = new Set<string>()
  let wildcardCount = 0

  const aliveUrls: string[] = []
  const otherUrls: string[] = []
  const urlSet = new Set<string>()
  const domainSet = new Set<string>()
  const publicIpSet = new Set<string>()
  const protectedIpMap = new Map<string, ProtectedTargetEntry>()
  const protectedUrlMap = new Map<string, ProtectedTargetEntry>()
  const invalidSet = new Set<string>()

  for (const item of items) {
    const rawHost = String(item.hostname ?? '').trim().replace(/\.$/, '').toLowerCase()
    if (item.wildcard) {
      wildcardCount += 1
      if (rawHost) wildcardHostSet.add(rawHost)
      if (!includeWildcard) continue
    }

    if (item.http_url) {
      const checked = sanitizeScanHttpUrl(item.http_url)
      if (checked.ok) {
        if (!urlSet.has(checked.url)) {
          urlSet.add(checked.url)
          if (item.http_status != null && item.http_status > 0) {
            aliveUrls.push(checked.url)
          } else {
            otherUrls.push(checked.url)
          }
        }
      } else if (checked.reason === 'protected') {
        if (!protectedUrlMap.has(item.http_url)) {
          protectedUrlMap.set(item.http_url, {
            target: item.http_url,
            kind: 'url',
            reason: checked.guardReason ?? 'private',
            label: checked.detail,
          })
        }
      } else {
        invalidSet.add(item.http_url)
      }
    }

    if (rawHost) {
      if (isValidScanHostname(rawHost)) {
        domainSet.add(rawHost)
      } else if (classifyAddress(rawHost).valid) {
        const guard = classifyAddress(rawHost)
        if (guard.allowed) publicIpSet.add(guard.normalized)
        else if (!protectedIpMap.has(guard.normalized)) {
          protectedIpMap.set(guard.normalized, {
            target: rawHost,
            kind: 'ip',
            reason: guard.reason,
            label: guard.label,
          })
        }
      } else {
        invalidSet.add(rawHost)
      }
    }

    for (const rawIp of item.ips ?? []) {
      const guard = classifyAddress(rawIp)
      if (!guard.valid) {
        if (String(rawIp).trim()) invalidSet.add(String(rawIp).trim())
        continue
      }
      if (guard.allowed) {
        publicIpSet.add(guard.normalized)
      } else if (!protectedIpMap.has(guard.normalized)) {
        protectedIpMap.set(guard.normalized, {
          target: guard.raw,
          kind: 'ip',
          reason: guard.reason,
          label: guard.label,
        })
      }
    }
  }

  return {
    kind: 'subdomain',
    urls: [...aliveUrls, ...otherUrls],
    domains: [...domainSet],
    publicIps: [...publicIpSet],
    wildcardHosts: [...wildcardHostSet],
    wildcardCount,
    protectedIps: [...protectedIpMap.values()],
    protectedUrls: [...protectedUrlMap.values()],
    invalidEntries: [...invalidSet],
  }
}

export function defaultBucketSelection(extraction: SendToScanExtraction): BucketSelection {
  if (extraction.kind === 'collection') {
    return {
      urls: false,
      domains: extraction.domains.length > 0,
      publicIps: false,
    }
  }
  return {
    urls: extraction.urls.length > 0,
    domains: extraction.domains.length > 0,
    publicIps: extraction.publicIps.length > 0,
  }
}

export function buildSelectedTargets(
  extraction: SendToScanExtraction,
  selection: BucketSelection,
): string[] {
  const combined: string[] = []
  if (selection.urls) combined.push(...extraction.urls)
  if (selection.domains) combined.push(...extraction.domains)
  if (selection.publicIps) combined.push(...extraction.publicIps)
  return [...new Set(combined)]
}

export function parseTargetLines(text: string): string[] {
  const ignored = new Set(['target', 'targets', 'ip', 'domain', 'url', '目标'])
  return [
    ...new Set(
      String(text ?? '')
        .split(/[\r\n,;\t]+/)
        .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
        .filter((item) => item && !ignored.has(item.toLowerCase())),
    ),
  ]
}

export function recommendedModesForTargets(targets: readonly string[]): ('port' | 'http')[] {
  const summary = validateSendToScanTargets(targets, ['port', 'http'])
  if (summary.hasDomainOrUrl) {
    if (summary.ipv4Count > 0 && !summary.hasIpv6) {
      return ['port', 'http']
    }
    return ['http']
  }
  if (summary.ipv4Count > 0 && !summary.hasIpv6) {
    return ['port', 'http']
  }
  return ['http']
}

export function validateSendToScanTargets(
  targets: readonly string[],
  modes: readonly ('port' | 'http')[],
): TargetValidationSummary {
  let urlCount = 0
  let domainCount = 0
  let ipv4Count = 0
  let ipv6Count = 0
  const blockedTargets: ProtectedTargetEntry[] = []
  const invalidTargets: string[] = []

  for (const raw of targets) {
    const target = raw.trim()
    if (!target) continue

    if (target.includes('://')) {
      const checked = sanitizeScanHttpUrl(target)
      if (checked.ok) {
        urlCount += 1
      } else if (checked.reason === 'protected') {
        blockedTargets.push({
          target,
          kind: 'url',
          reason: checked.guardReason ?? 'private',
          label: checked.detail,
        })
      } else {
        invalidTargets.push(target)
      }
      continue
    }

    if (target.includes('/')) {
      const cidr = classifyCidr(target)
      if (!cidr.valid) {
        invalidTargets.push(target)
      } else if (!cidr.allowed) {
        blockedTargets.push({
          target,
          kind: 'cidr',
          reason: cidr.reason,
          label: cidr.label,
        })
      } else if (cidr.family === 'ipv6') {
        ipv6Count += 1
      } else {
        ipv4Count += 1
      }
      continue
    }

    const ipGuard = classifyAddress(target)
    if (ipGuard.valid) {
      if (!ipGuard.allowed) {
        blockedTargets.push({
          target,
          kind: 'ip',
          reason: ipGuard.reason,
          label: ipGuard.label,
        })
      } else if (ipGuard.family === 'ipv6') {
        ipv6Count += 1
      } else {
        ipv4Count += 1
      }
      continue
    }

    if (isValidScanHostname(target)) {
      domainCount += 1
    } else {
      invalidTargets.push(target)
    }
  }

  const hasDomainOrUrl = urlCount > 0 || domainCount > 0
  const hasIpv6 = ipv6Count > 0
  const requiresHttp = hasDomainOrUrl
  const forbidsPort = hasIpv6
  const errors: string[] = []

  if (targets.length === 0) {
    errors.push('请至少选择或输入 1 条有效扫描目标')
  }
  if (targets.length > 65536) {
    errors.push('单次送扫目标数不能超过 65,536 条')
  }
  if (modes.length === 0) {
    errors.push('请至少选择一种扫描模式')
  }
  if (blockedTargets.length > 0) {
    errors.push(`包含 ${blockedTargets.length} 条受目标守卫保护的内网/保留地址，移除后方可提交`)
  }
  if (invalidTargets.length > 0) {
    errors.push(`包含 ${invalidTargets.length} 条无效目标（如非 HTTP/HTTPS 协议或非法主机名）`)
  }
  if (requiresHttp && !modes.includes('http')) {
    errors.push('当前目标包含域名或 URL，后端校验强制要求开启「HTTP 指纹」模式')
  }
  if (forbidsPort && modes.includes('port')) {
    errors.push('当前目标包含 IPv6 地址，端口扫描模式仅支持 IPv4，请取消勾选「端口扫描」')
  }

  return {
    targets: [...targets],
    urlCount,
    domainCount,
    ipv4Count,
    ipv6Count,
    hasDomainOrUrl,
    hasIpv6,
    requiresHttp,
    forbidsPort,
    blockedTargets,
    invalidTargets,
    errors,
    canSubmit: errors.length === 0,
  }
}

export function buildDefaultScanTaskName(sourceTitle: string): string {
  const clean = String(sourceTitle ?? '').trim()
  const base = clean ? `[情报] ${clean}` : '[情报] 资产送扫'
  return base.slice(0, 120)
}
