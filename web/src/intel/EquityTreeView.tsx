import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { App as AntApp, Button, Checkbox, Tag, Tooltip } from 'antd'
import {
  ArrowRightOutlined,
  CaretDownOutlined,
  CaretRightOutlined,
  CheckOutlined,
  CopyOutlined,
  SendOutlined,
} from '@ant-design/icons'
import { NoData, number } from '../ui'
import {
  buildEquityTree,
  collectSubtreeCompanyNames,
  computeExpandedKeysForLevel,
  filterEquityTree,
  flattenEquityTree,
  type EquityTreeNode,
} from './equityTree'
import { formatHoldingPercent } from './icwFormatters'
import type { IcpRow, InvestmentRow } from './icwTypes'

const ROW_HEIGHT = 38
const VIRTUAL_THRESHOLD = 100
const VIEWPORT_HEIGHT = 540
const OVERSCAN = 6

type ExpandPreset = '1' | '2' | 'all' | 'none' | 'custom'

function HighlightText({ text, query }: { text: string; query: string }): ReactNode {
  const trimmed = query.trim()
  if (!trimmed) return text
  const lowerText = text.toLowerCase()
  const lowerQuery = trimmed.toLowerCase()
  const index = lowerText.indexOf(lowerQuery)
  if (index === -1) return text
  const before = text.slice(0, index)
  const match = text.slice(index, index + trimmed.length)
  const after = text.slice(index + trimmed.length)
  return (
    <>
      {before}
      <mark className="eq-tree-mark">{match}</mark>
      {after}
    </>
  )
}

function CopyIconButton({ value }: { value: string }) {
  const { message } = AntApp.useApp()
  const [copied, setCopied] = useState(false)

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation()
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      message.success('已复制')
      window.setTimeout(() => setCopied(false), 1200)
    } catch {
      message.error('复制失败')
    }
  }

  return (
    <Tooltip title={copied ? '已复制' : '复制企业名称'}>
      <button
        type="button"
        className="eq-tree-copy-btn"
        aria-label={`复制 ${value}`}
        onClick={(e) => void handleCopy(e)}
      >
        {copied ? <CheckOutlined /> : <CopyOutlined />}
      </button>
    </Tooltip>
  )
}

export function EquityTreeView({
  investments,
  icpRecords,
  rootCompanyName,
  term,
  holdingFilter,
  depthFilter,
  onToggleControlOnly,
  onSendToScan,
  onLaunchSubdomain,
}: {
  investments: InvestmentRow[]
  icpRecords: IcpRow[]
  rootCompanyName?: string
  term: string
  holdingFilter: string
  depthFilter: string
  onToggleControlOnly: (onlyControl: boolean) => void
  onSendToScan: (rows: IcpRow[], selectionLabel: string) => void
  onLaunchSubdomain: (domains: string[]) => void
}) {
  const treeBuilt = useMemo(
    () => buildEquityTree(investments, { rootName: rootCompanyName, icpRecords }),
    [investments, rootCompanyName, icpRecords],
  )

  const defaultLevel = treeBuilt.totalNodes > 100 ? 1 : 2
  const [expandPreset, setExpandPreset] = useState<ExpandPreset>(
    defaultLevel === 1 ? '1' : '2',
  )
  const [manualExpandedKeys, setManualExpandedKeys] = useState<Set<string>>(() =>
    computeExpandedKeysForLevel(treeBuilt.roots, defaultLevel),
  )
  const [cascadeSelect, setCascadeSelect] = useState(false)
  const [selectedCompanies, setSelectedCompanies] = useState<Set<string>>(() => new Set())
  const [scrollTop, setScrollTop] = useState(0)
  const viewportRef = useRef<HTMLDivElement>(null)

  // Reset default expansion depth when the underlying tree dataset changes.
  const prevRootSigRef = useRef('')
  useEffect(() => {
    const nextSig = `${rootCompanyName ?? ''}:${treeBuilt.totalNodes}:${treeBuilt.roots[0]?.key ?? ''}`
    if (prevRootSigRef.current === nextSig) return
    prevRootSigRef.current = nextSig
    const level = treeBuilt.totalNodes > 100 ? 1 : 2
    setExpandPreset(level === 1 ? '1' : '2')
    setManualExpandedKeys(computeExpandedKeysForLevel(treeBuilt.roots, level))
  }, [rootCompanyName, treeBuilt])

  const filtered = useMemo(
    () =>
      filterEquityTree(treeBuilt.roots, {
        term,
        holdingFilter,
        depthFilter,
      }),
    [treeBuilt.roots, term, holdingFilter, depthFilter],
  )

  const hasFilter =
    Boolean(term.trim()) || holdingFilter !== 'all' || depthFilter !== 'all'

  // When a filter/search is active, automatically expand matching paths;
  // allow users to still manually collapse/expand during filtered view too.
  const [filterOverrides, setFilterOverrides] = useState<Map<string, boolean>>(() => new Map())
  useEffect(() => {
    setFilterOverrides(new Map())
    setScrollTop(0)
    if (viewportRef.current) viewportRef.current.scrollTop = 0
  }, [term, holdingFilter, depthFilter])

  const effectiveExpandedKeys = useMemo(() => {
    if (!hasFilter) return manualExpandedKeys
    const merged = new Set(filtered.autoExpandKeys)
    for (const [key, open] of filterOverrides.entries()) {
      if (open) merged.add(key)
      else merged.delete(key)
    }
    return merged
  }, [hasFilter, manualExpandedKeys, filtered.autoExpandKeys, filterOverrides])

  const visibleRows = useMemo(
    () => flattenEquityTree(filtered.roots, effectiveExpandedKeys, filtered.matchedKeys),
    [filtered.roots, effectiveExpandedKeys, filtered.matchedKeys],
  )

  const applyExpandPreset = (preset: Exclude<ExpandPreset, 'custom'>) => {
    setExpandPreset(preset)
    const maxDepth =
      preset === 'none' ? 0 : preset === '1' ? 1 : preset === '2' ? 2 : Infinity
    const nextKeys = computeExpandedKeysForLevel(
      hasFilter ? filtered.roots : treeBuilt.roots,
      maxDepth,
    )
    if (hasFilter) {
      const nextOverrides = new Map<string, boolean>()
      for (const key of filtered.autoExpandKeys) {
        if (!nextKeys.has(key)) nextOverrides.set(key, false)
      }
      for (const key of nextKeys) {
        nextOverrides.set(key, true)
      }
      setFilterOverrides(nextOverrides)
    } else {
      setManualExpandedKeys(nextKeys)
    }
    if (viewportRef.current) viewportRef.current.scrollTop = 0
    setScrollTop(0)
  }

  const toggleNodeExpand = (key: string, currentlyExpanded: boolean) => {
    if (hasFilter) {
      setFilterOverrides((prev) => {
        const next = new Map(prev)
        next.set(key, !currentlyExpanded)
        return next
      })
    } else {
      setExpandPreset('custom')
      setManualExpandedKeys((prev) => {
        const next = new Set(prev)
        if (currentlyExpanded) next.delete(key)
        else next.add(key)
        return next
      })
    }
  }

  const toggleNodeSelection = (node: EquityTreeNode, forceSubtree = false) => {
    const names =
      forceSubtree || cascadeSelect ? collectSubtreeCompanyNames(node) : [node.name]
    setSelectedCompanies((prev) => {
      const next = new Set(prev)
      if (forceSubtree) {
        const allSelected = names.every((name) => next.has(name))
        for (const name of names) {
          if (allSelected) next.delete(name)
          else next.add(name)
        }
      } else {
        const shouldSelect = !next.has(node.name)
        for (const name of names) {
          if (shouldSelect) next.add(name)
          else next.delete(name)
        }
      }
      return next
    })
  }

  const selectedIcpRows = useMemo(() => {
    if (selectedCompanies.size === 0) return []
    return icpRecords.filter((row) => selectedCompanies.has(row.unit_name?.trim()))
  }, [icpRecords, selectedCompanies])

  const selectedDomains = useMemo(
    () => [...new Set(selectedIcpRows.map((row) => row.domain).filter(Boolean))],
    [selectedIcpRows],
  )

  const overDomainLimit = selectedDomains.length > 200
  const useVirtual = visibleRows.length > VIRTUAL_THRESHOLD
  const startIdx = useVirtual ? Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN) : 0
  const endIdx = useVirtual
    ? Math.min(
        visibleRows.length,
        Math.ceil((scrollTop + VIEWPORT_HEIGHT) / ROW_HEIGHT) + OVERSCAN,
      )
    : visibleRows.length
  const renderedRows = visibleRows.slice(startIdx, endIdx)
  const topSpacer = startIdx * ROW_HEIGHT
  const bottomSpacer = Math.max(0, (visibleRows.length - endIdx) * ROW_HEIGHT)

  if (treeBuilt.roots.length === 0) {
    return <NoData text="暂无符合条件的对外投资记录" />
  }

  return (
    <div className="eq-tree-container">
      <div className="eq-tree-controls">
        <div className="eq-tree-stats">
          <span>
            根节点：<b>{treeBuilt.roots[0]?.name}</b>
          </span>
          <span className="muted">
            {number(treeBuilt.uniqueCompanyCount)} 家企业 · 最深 {treeBuilt.maxDepth} 层 · 显示{' '}
            {number(visibleRows.length)} 行
          </span>
          {hasFilter && (
            <Tag color="blue">匹配 {number(filtered.matchedCount)} 个节点</Tag>
          )}
          {treeBuilt.cycleCount > 0 && (
            <Tooltip title="已自动阻断循环持股路径，防止无限递归">
              <Tag color="warning">循环关联 {number(treeBuilt.cycleCount)}</Tag>
            </Tooltip>
          )}
        </div>

        <div className="eq-tree-actions">
          <div className="wb-preset-pills" role="group" aria-label="展开层级">
            {(
              [
                ['1', '仅1层'],
                ['2', '展开2层'],
                ['all', '全部展开'],
                ['none', '全部折叠'],
              ] as const
            ).map(([preset, label]) => (
              <button
                key={preset}
                type="button"
                className={`wb-preset-pill${!hasFilter && expandPreset === preset ? ' active' : ''}`}
                onClick={() => applyExpandPreset(preset)}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className={`wb-preset-pill${holdingFilter === '51' ? ' active' : ''}`}
            onClick={() => onToggleControlOnly(holdingFilter !== '51')}
          >
            仅看控股 ≥51%
          </button>

          <Checkbox
            checked={cascadeSelect}
            onChange={(e) => setCascadeSelect(e.target.checked)}
          >
            <span className="muted">级联选子树</span>
          </Checkbox>
        </div>
      </div>

      {selectedCompanies.size > 0 && (
        <div className="library-selection">
          <span>
            已选 <b>{number(selectedCompanies.size)}</b> 家企业 · 关联{' '}
            <b>{number(selectedDomains.length)}</b> 个 ICP 域名
            {overDomainLimit ? '（单次子域名收集上限 200 个）' : ''}
          </span>
          <Tooltip
            title={selectedDomains.length === 0 ? '所选企业暂无关联 ICP 备案域名' : undefined}
          >
            <Button
              size="small"
              type="primary"
              ghost
              icon={<SendOutlined />}
              disabled={selectedDomains.length === 0}
              onClick={() =>
                onSendToScan(
                  selectedIcpRows,
                  `树形已选 ${selectedCompanies.size} 家企业（${selectedDomains.length} 个域名）`,
                )
              }
            >
              一键送扫 ({selectedDomains.length})
            </Button>
          </Tooltip>
          <Tooltip
            title={
              overDomainLimit
                ? `已选 ${selectedDomains.length} 个域名，单次最多支持 200 个`
                : selectedDomains.length === 0
                  ? '所选企业暂无关联 ICP 备案域名'
                  : undefined
            }
          >
            <Button
              size="small"
              type="primary"
              icon={<ArrowRightOutlined />}
              disabled={selectedDomains.length === 0 || overDomainLimit}
              onClick={() => onLaunchSubdomain(selectedDomains)}
            >
              发起子域名收集 ({selectedDomains.length})
            </Button>
          </Tooltip>
          <Button
            type="link"
            size="small"
            onClick={() => setSelectedCompanies(new Set())}
          >
            清空选择
          </Button>
        </div>
      )}

      {visibleRows.length === 0 ? (
        <NoData text="没有匹配的企业节点，请调整关键词或筛选条件" />
      ) : (
        <div
          ref={viewportRef}
          className={`eq-tree-viewport${useVirtual ? ' virtual' : ''}`}
          style={useVirtual ? { maxHeight: VIEWPORT_HEIGHT } : undefined}
          onScroll={
            useVirtual
              ? (e) => setScrollTop((e.currentTarget as HTMLDivElement).scrollTop)
              : undefined
          }
          role="tree"
          aria-label="企业股权穿透树"
        >
          {topSpacer > 0 && <div style={{ height: topSpacer }} aria-hidden="true" />}
          {renderedRows.map(({ node, guides, isLast, expanded, matched }) => {
            const hasChildren = node.children.length > 0
            const checked = selectedCompanies.has(node.name)
            const holdingNum = node.holdingUnknown ? null : Number(node.holdingPercent)
            const isControlling =
              holdingNum !== null && Number.isFinite(holdingNum) && holdingNum >= 51

            return (
              <div
                key={node.key}
                role="treeitem"
                aria-level={node.depth + 1}
                aria-expanded={hasChildren ? expanded : undefined}
                aria-selected={checked}
                className={`eq-tree-row${node.isRoot ? ' is-root' : ''}${matched ? ' is-match' : ''}${checked ? ' is-checked' : ''}`}
              >
                <div className="eq-tree-left">
                  <Checkbox
                    checked={checked}
                    aria-label={`选择 ${node.name}`}
                    onChange={() => toggleNodeSelection(node, false)}
                  />

                  <div className="eq-tree-indent" aria-hidden="true">
                    {guides.map((hasLine, guideIdx) => (
                      <span
                        key={guideIdx}
                        className={`eq-tree-guide${hasLine ? ' line' : ''}`}
                      />
                    ))}
                    {node.depth > 0 && (
                      <span className={`eq-tree-connector${isLast ? ' last' : ''}`} />
                    )}
                  </div>

                  {hasChildren ? (
                    <button
                      type="button"
                      className="eq-tree-toggle"
                      aria-label={expanded ? `折叠 ${node.name}` : `展开 ${node.name}`}
                      onClick={() => toggleNodeExpand(node.key, expanded)}
                    >
                      {expanded ? <CaretDownOutlined /> : <CaretRightOutlined />}
                    </button>
                  ) : (
                    <span className="eq-tree-leaf-slot" aria-hidden="true">
                      <span className="eq-tree-leaf-dot" />
                    </span>
                  )}

                  {node.isRoot && <span className="eq-root-pill">目标企业</span>}

                  <span
                    className={`eq-tree-name${node.isRoot ? ' strong' : ''}`}
                    title={node.name}
                    onClick={
                      hasChildren
                        ? () => toggleNodeExpand(node.key, expanded)
                        : undefined
                    }
                    style={hasChildren ? { cursor: 'pointer' } : undefined}
                  >
                    <HighlightText text={node.name} query={term} />
                  </span>

                  <CopyIconButton value={node.name} />

                  {node.isCycle && (
                    <Tooltip title="该企业已在当前穿透链路的上级中出现，已停止继续向下展开">
                      <Tag color="error" className="eq-tree-flag">
                        循环关联
                      </Tag>
                    </Tooltip>
                  )}

                  {node.isSharedRef && (
                    <Tooltip title="交叉持股：该企业的下级股权已在浅层主分支展开">
                      <Tag className="eq-tree-flag">交叉持股</Tag>
                    </Tooltip>
                  )}
                </div>

                <div className="eq-tree-meta">
                  {hasChildren && (
                    <button
                      type="button"
                      className="eq-tree-subtree-btn"
                      onClick={() => toggleNodeSelection(node, true)}
                      title={`连选当前节点及全部 ${number(node.descendantCount)} 家下级`}
                    >
                      选子树
                    </button>
                  )}

                  <span className={`eq-badge eq-depth${node.isRoot ? ' root' : ''}`}>
                    {node.isRoot ? '根主体' : `${node.depth}层`}
                  </span>

                  {node.isRoot ? (
                    <span className="eq-badge eq-holding muted">—</span>
                  ) : (
                    <span
                      className={`eq-badge eq-holding mono${
                        node.holdingUnknown
                          ? ' muted'
                          : isControlling
                            ? ' control'
                            : ''
                      }`}
                    >
                      {formatHoldingPercent(node.holdingPercent, 2, node.holdingUnknown)}
                    </span>
                  )}

                  {node.directChildCount > 0 ? (
                    <Tooltip
                      title={`直接下级 ${number(node.directChildCount)} 家 · 穿透全部下级 ${number(node.descendantCount)} 家`}
                    >
                      <span className="eq-badge eq-children">
                        {number(node.directChildCount)} 家下级
                      </span>
                    </Tooltip>
                  ) : (
                    <span className="eq-badge eq-children empty" aria-hidden="true" />
                  )}

                  {node.icpDomainCount > 0 ? (
                    <Tooltip
                      title={
                        node.icpDomains.slice(0, 8).join('、') +
                        (node.icpDomainCount > 8 ? ` 等 ${node.icpDomainCount} 个域名` : '')
                      }
                    >
                      <span className="eq-badge eq-icp mono">
                        {number(node.icpDomainCount)} 域名
                      </span>
                    </Tooltip>
                  ) : (
                    <span className="eq-badge eq-icp empty" aria-hidden="true" />
                  )}
                </div>
              </div>
            )
          })}
          {bottomSpacer > 0 && <div style={{ height: bottomSpacer }} aria-hidden="true" />}
        </div>
      )}
    </div>
  )
}
