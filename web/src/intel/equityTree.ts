import { isHoldingUnknown } from './icwFormatters.js'
import type { IcpRow, InvestmentRow } from './icwTypes.js'

export interface EquityTreeNode {
  key: string
  name: string
  parentName: string | null
  depth: number
  holdingPercent: number | string | null
  holdingUnknown: boolean
  source: string
  isRoot: boolean
  isCycle: boolean
  isSharedRef: boolean
  directChildCount: number
  descendantCount: number
  icpDomains: string[]
  icpDomainCount: number
  children: EquityTreeNode[]
}

export interface EquityTreeBuildResult {
  roots: EquityTreeNode[]
  totalNodes: number
  uniqueCompanyCount: number
  maxDepth: number
  cycleCount: number
  sharedRefCount: number
}

export interface EquityTreeFilterOptions {
  term?: string
  holdingFilter?: string
  depthFilter?: string
}

export interface EquityTreeFilterResult {
  roots: EquityTreeNode[]
  matchedKeys: Set<string>
  autoExpandKeys: Set<string>
  matchedCount: number
}

export interface FlatEquityTreeRow {
  node: EquityTreeNode
  guides: boolean[]
  isLast: boolean
  expanded: boolean
  matched: boolean
}

function mergeSources(left: string, right: string): string {
  const parts = new Set(
    `${left},${right}`
      .split(/[、,]/)
      .map((item) => item.trim())
      .filter(Boolean),
  )
  return [...parts].join(',')
}

function deduplicateEdges(rows: InvestmentRow[]): InvestmentRow[] {
  const byEdge = new Map<string, InvestmentRow>()
  for (const row of rows) {
    const parent = row.parent_name?.trim()
    const child = row.child_name?.trim()
    if (!parent || !child) continue
    const key = `${parent}\0${child}`
    const existing = byEdge.get(key)
    if (!existing) {
      byEdge.set(key, { ...row, parent_name: parent, child_name: child })
      continue
    }
    const preferNewDepth = row.depth < existing.depth
    const existingUnknown = isHoldingUnknown(existing)
    const nextUnknown = isHoldingUnknown(row)
    byEdge.set(key, {
      ...existing,
      ...(preferNewDepth ? { depth: row.depth } : {}),
      ...((existingUnknown && !nextUnknown) || (preferNewDepth && !nextUnknown)
        ? {
            holding_percent: row.holding_percent,
            holding_unknown: row.holding_unknown,
          }
        : {}),
      source: mergeSources(existing.source, row.source),
    })
  }
  return [...byEdge.values()]
}

function buildIcpDomainMap(icpRecords: IcpRow[] = []): Map<string, string[]> {
  const byCompany = new Map<string, Set<string>>()
  for (const row of icpRecords) {
    const company = row.unit_name?.trim()
    const domain = row.domain?.trim()
    if (!company || !domain) continue
    let domains = byCompany.get(company)
    if (!domains) {
      domains = new Set()
      byCompany.set(company, domains)
    }
    domains.add(domain)
  }
  const result = new Map<string, string[]>()
  for (const [company, domains] of byCompany.entries()) {
    result.set(company, [...domains])
  }
  return result
}

function resolveInitialRoots(edges: InvestmentRow[], rootName?: string): {
  rootNames: string[]
  synthesizeParent?: string
} {
  const normalizedRoot = rootName?.trim() ?? ''
  const parents = new Set<string>()
  const children = new Set<string>()
  let minDepth = Infinity
  for (const edge of edges) {
    parents.add(edge.parent_name)
    children.add(edge.child_name)
    if (edge.depth < minDepth) minDepth = edge.depth
  }

  const minDepthParents: string[] = []
  const seenMin = new Set<string>()
  for (const edge of edges) {
    if (edge.depth === minDepth && !seenMin.has(edge.parent_name)) {
      seenMin.add(edge.parent_name)
      minDepthParents.push(edge.parent_name)
    }
  }

  if (normalizedRoot) {
    if (parents.has(normalizedRoot)) {
      return { rootNames: [normalizedRoot] }
    }
    if (minDepthParents.length === 1) {
      return { rootNames: [minDepthParents[0]] }
    }
    if (minDepthParents.length > 1) {
      return { rootNames: minDepthParents, synthesizeParent: normalizedRoot }
    }
  }

  const topParents = [...parents].filter((name) => !children.has(name))
  if (topParents.length > 0) {
    return { rootNames: topParents }
  }
  return { rootNames: minDepthParents }
}

/**
 * Build a multi-level equity penetration tree rooted at the target enterprise,
 * with explicit ancestor cycle detection (`isCycle`) and DAG shared-subtree
 * deduplication (`isSharedRef`) so 1,200+ subsidiary graphs stay bounded and fast.
 */
export function buildEquityTree(
  investments: InvestmentRow[],
  options: {
    rootName?: string
    icpRecords?: IcpRow[]
  } = {},
): EquityTreeBuildResult {
  const edges = deduplicateEdges(investments)
  if (edges.length === 0) {
    return {
      roots: [],
      totalNodes: 0,
      uniqueCompanyCount: 0,
      maxDepth: 0,
      cycleCount: 0,
      sharedRefCount: 0,
    }
  }

  const icpMap = buildIcpDomainMap(options.icpRecords)
  const outgoing = new Map<string, InvestmentRow[]>()
  for (const edge of edges) {
    const list = outgoing.get(edge.parent_name)
    if (list) list.push(edge)
    else outgoing.set(edge.parent_name, [edge])
  }

  // Sort siblings deterministically: higher holding percentage first, then name.
  for (const list of outgoing.values()) {
    list.sort((a, b) => {
      const aUnknown = isHoldingUnknown(a)
      const bUnknown = isHoldingUnknown(b)
      if (aUnknown !== bUnknown) return aUnknown ? 1 : -1
      const diff = Number(b.holding_percent ?? 0) - Number(a.holding_percent ?? 0)
      if (Number.isFinite(diff) && diff !== 0) return diff
      return a.child_name.localeCompare(b.child_name, 'zh-CN')
    })
  }

  const { rootNames, synthesizeParent } = resolveInitialRoots(edges, options.rootName)

  // BFS from resolved roots to record the shallowest tree depth of each company,
  // so shared subsidiaries expand at their shallowest occurrence rather than deep branches.
  const bestDepth = new Map<string, number>()
  const queue: Array<{ name: string; depth: number }> = []
  const seedDepth = synthesizeParent ? 1 : 0
  for (const name of rootNames) {
    if (!bestDepth.has(name)) {
      bestDepth.set(name, seedDepth)
      queue.push({ name, depth: seedDepth })
    }
  }
  for (let head = 0; head < queue.length; head++) {
    const { name, depth } = queue[head]
    for (const edge of outgoing.get(name) ?? []) {
      if (!bestDepth.has(edge.child_name)) {
        bestDepth.set(edge.child_name, depth + 1)
        queue.push({ name: edge.child_name, depth: depth + 1 })
      }
    }
  }

  const expandedEntities = new Set<string>()
  const visitedCompanies = new Set<string>()
  const visitedEdges = new Set<string>()
  let totalNodes = 0
  let maxDepth = 0
  let cycleCount = 0
  let sharedRefCount = 0

  const makeNode = (
    name: string,
    parentName: string | null,
    depth: number,
    holdingPercent: number | string | null,
    holdingUnknown: boolean,
    source: string,
    isRoot: boolean,
    ancestors: Set<string>,
    pathKey: string,
    isCycle = false,
  ): EquityTreeNode => {
    totalNodes += 1
    if (depth > maxDepth) maxDepth = depth
    visitedCompanies.add(name)

    const icpDomains = icpMap.get(name) ?? []
    if (isCycle) {
      cycleCount += 1
      return {
        key: pathKey,
        name,
        parentName,
        depth,
        holdingPercent,
        holdingUnknown,
        source,
        isRoot,
        isCycle: true,
        isSharedRef: false,
        directChildCount: 0,
        descendantCount: 0,
        icpDomains,
        icpDomainCount: icpDomains.length,
        children: [],
      }
    }

    const rawChildren = outgoing.get(name) ?? []
    const canonicalDepth = bestDepth.get(name)
    const canExpandHere =
      rawChildren.length > 0 &&
      !expandedEntities.has(name) &&
      (canonicalDepth === undefined || depth === canonicalDepth)

    let isSharedRef = false
    let children: EquityTreeNode[] = []

    if (rawChildren.length > 0 && !canExpandHere) {
      if (expandedEntities.has(name) || (canonicalDepth !== undefined && depth > canonicalDepth)) {
        isSharedRef = true
        sharedRefCount += 1
      }
    }

    if (canExpandHere) {
      expandedEntities.add(name)
      const nextAncestors = new Set(ancestors)
      nextAncestors.add(name)

      children = rawChildren.map((edge, idx) => {
        visitedEdges.add(`${edge.parent_name}\0${edge.child_name}`)
        const childCycle = nextAncestors.has(edge.child_name)
        const childKey = `${pathKey}/${idx}:${edge.child_name}`
        return makeNode(
          edge.child_name,
          name,
          depth + 1,
          edge.holding_percent ?? null,
          isHoldingUnknown(edge),
          edge.source,
          false,
          nextAncestors,
          childKey,
          childCycle,
        )
      })
    }

    const descendantCount = children.reduce(
      (sum, child) => sum + 1 + child.descendantCount,
      0,
    )

    return {
      key: pathKey,
      name,
      parentName,
      depth,
      holdingPercent,
      holdingUnknown,
      source,
      isRoot,
      isCycle: false,
      isSharedRef,
      directChildCount: children.length,
      descendantCount,
      icpDomains,
      icpDomainCount: icpDomains.length,
      children,
    }
  }

  let roots: EquityTreeNode[] = []
  if (synthesizeParent) {
    const childRoots = rootNames.map((name, idx) =>
      makeNode(
        name,
        synthesizeParent,
        1,
        null,
        true,
        '',
        false,
        new Set([synthesizeParent]),
        `root:0/${idx}:${name}`,
      ),
    )
    const rootIcp = icpMap.get(synthesizeParent) ?? []
    totalNodes += 1
    visitedCompanies.add(synthesizeParent)
    roots.push({
      key: 'root:0',
      name: synthesizeParent,
      parentName: null,
      depth: 0,
      holdingPercent: null,
      holdingUnknown: true,
      source: '',
      isRoot: true,
      isCycle: false,
      isSharedRef: false,
      directChildCount: childRoots.length,
      descendantCount: childRoots.reduce((sum, child) => sum + 1 + child.descendantCount, 0),
      icpDomains: rootIcp,
      icpDomainCount: rootIcp.length,
      children: childRoots,
    })
  } else {
    roots = rootNames.map((name, idx) =>
      makeNode(name, null, 0, null, true, '', true, new Set(), `root:${idx}:${name}`),
    )
  }

  // Attach any disconnected components not reachable from the primary root(s).
  const remainingParents: string[] = []
  const remainingChildren = new Set<string>()
  const seenRemaining = new Set<string>()
  for (const edge of edges) {
    if (!visitedEdges.has(`${edge.parent_name}\0${edge.child_name}`)) {
      remainingChildren.add(edge.child_name)
      if (!seenRemaining.has(edge.parent_name)) {
        seenRemaining.add(edge.parent_name)
        remainingParents.push(edge.parent_name)
      }
    }
  }
  const extraRoots = remainingParents.filter((name) => !remainingChildren.has(name))
  const fallbackRoots = extraRoots.length > 0 ? extraRoots : remainingParents
  fallbackRoots.forEach((name, idx) => {
    if (expandedEntities.has(name)) return
    const unvisitedEdges = (outgoing.get(name) ?? []).filter(
      (edge) => !visitedEdges.has(`${edge.parent_name}\0${edge.child_name}`),
    )
    if (!unvisitedEdges.length) return
    roots.push(
      makeNode(
        name,
        null,
        0,
        null,
        true,
        '',
        roots.length === 0,
        new Set(),
        `extra:${idx}:${name}`,
      ),
    )
  })

  return {
    roots,
    totalNodes,
    uniqueCompanyCount: visitedCompanies.size,
    maxDepth,
    cycleCount,
    sharedRefCount,
  }
}

function matchesHoldingFilter(node: EquityTreeNode, holdingFilter: string): boolean {
  if (holdingFilter === 'all') return true
  if (node.isRoot) return false
  if (holdingFilter === 'unknown') return node.holdingUnknown
  if (node.holdingUnknown) return false
  const holding = Number(node.holdingPercent)
  if (!Number.isFinite(holding)) return false
  if (holdingFilter === '100') return holding >= 100
  return holding >= Number(holdingFilter)
}

function matchesDepthFilter(node: EquityTreeNode, depthFilter: string): boolean {
  if (depthFilter === 'all') return true
  if (depthFilter === '3') return node.depth >= 3
  return node.depth === Number(depthFilter)
}

/**
 * Filter an equity tree by search keyword, holding range, and depth while
 * preserving ancestor paths to matched descendants and reporting keys that
 * should auto-expand and highlight.
 */
export function filterEquityTree(
  roots: EquityTreeNode[],
  options: EquityTreeFilterOptions = {},
): EquityTreeFilterResult {
  const normalizedTerm = (options.term ?? '').trim().toLowerCase()
  const holdingFilter = options.holdingFilter ?? 'all'
  const depthFilter = options.depthFilter ?? 'all'
  const hasFilter =
    Boolean(normalizedTerm) || holdingFilter !== 'all' || depthFilter !== 'all'

  const matchedKeys = new Set<string>()
  const autoExpandKeys = new Set<string>()

  if (!hasFilter) {
    return { roots, matchedKeys, autoExpandKeys, matchedCount: 0 }
  }

  const walk = (node: EquityTreeNode): EquityTreeNode | null => {
    const termMatch =
      !normalizedTerm ||
      node.name.toLowerCase().includes(normalizedTerm) ||
      node.icpDomains.some((domain) => domain.toLowerCase().includes(normalizedTerm))
    const selfMatches =
      termMatch &&
      matchesHoldingFilter(node, holdingFilter) &&
      matchesDepthFilter(node, depthFilter)

    const keptChildren: EquityTreeNode[] = []
    for (const child of node.children) {
      const kept = walk(child)
      if (kept) keptChildren.push(kept)
    }

    if (!selfMatches && keptChildren.length === 0) {
      return null
    }

    if (selfMatches) {
      matchedKeys.add(node.key)
    }
    if (keptChildren.length > 0) {
      autoExpandKeys.add(node.key)
    }

    return keptChildren.length === node.children.length
      ? node
      : { ...node, children: keptChildren }
  }

  const filteredRoots: EquityTreeNode[] = []
  for (const root of roots) {
    const kept = walk(root)
    if (kept) filteredRoots.push(kept)
  }

  return {
    roots: filteredRoots,
    matchedKeys,
    autoExpandKeys,
    matchedCount: matchedKeys.size,
  }
}

/**
 * Compute node keys that should be expanded to reveal levels `0..maxExpandDepth`.
 * For example: `maxExpandDepth = 1` expands roots (depth 0) so depth-1 subsidiaries
 * are visible; `Infinity` expands all expandable nodes.
 */
export function computeExpandedKeysForLevel(
  roots: EquityTreeNode[],
  maxExpandDepth: number,
): Set<string> {
  const expanded = new Set<string>()
  if (maxExpandDepth <= 0) return expanded

  const stack = [...roots]
  while (stack.length > 0) {
    const node = stack.pop()!
    if (node.children.length > 0 && node.depth < maxExpandDepth) {
      expanded.add(node.key)
      for (const child of node.children) {
        stack.push(child)
      }
    }
  }
  return expanded
}

/**
 * Flatten the currently expanded portion of the tree into visible rows with
 * precomputed tree connector guide booleans (`│`, `├─`, `└─`).
 */
export function flattenEquityTree(
  roots: EquityTreeNode[],
  expandedKeys: Set<string>,
  matchedKeys: Set<string> = new Set(),
): FlatEquityTreeRow[] {
  const rows: FlatEquityTreeRow[] = []

  const visit = (nodes: EquityTreeNode[], guides: boolean[]) => {
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i]
      const isLast = i === nodes.length - 1
      const expanded = node.children.length > 0 && expandedKeys.has(node.key)
      rows.push({
        node,
        guides,
        isLast,
        expanded,
        matched: matchedKeys.has(node.key),
      })
      if (expanded) {
        const nextGuides = node.depth === 0 ? [] : [...guides, !isLast]
        visit(node.children, nextGuides)
      }
    }
  }

  visit(roots, [])
  return rows
}

/**
 * Collect the company names of a node and all of its non-empty descendants.
 */
export function collectSubtreeCompanyNames(node: EquityTreeNode): string[] {
  const names = new Set<string>()
  const stack = [node]
  while (stack.length > 0) {
    const current = stack.pop()!
    if (current.name) names.add(current.name)
    for (const child of current.children) {
      stack.push(child)
    }
  }
  return [...names]
}
