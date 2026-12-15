import { formatHoldingPercent, formatIcwDate, isTerminalIcwStatus, sourceTags } from './icwFormatters.js'
import type { QueryResponse, SubdomainResultItem, SubdomainRun } from './icwTypes.js'

type ExportValue = string | number

export interface ExportSheet {
  name: string
  headers: string[]
  rows: ExportValue[][]
  widths?: number[]
}

export type ExportMode = 'complete' | 'snapshot' | 'partial'

export interface ExportOptions {
  partial?: boolean
  status?: string
  mode?: ExportMode
}

export function exportPlan(status: string): {
  mode: ExportMode
  label: string
  success: string
  suffix: string
  partial: boolean
} {
  if (status === 'succeeded') {
    return {
      mode: 'complete',
      label: '导出完整 Excel',
      success: '完整 Excel 已导出',
      suffix: '',
      partial: false,
    }
  }
  if (!isTerminalIcwStatus(status)) {
    return {
      mode: 'snapshot',
      label: '导出当前快照',
      success: '当前快照已导出（部分结果，任务仍在运行）',
      suffix: '-partial',
      partial: true,
    }
  }
  return {
    mode: 'partial',
    label: '导出部分结果',
    success: '部分结果已导出（任务未完整成功）',
    suffix: '-partial',
    partial: true,
  }
}

function escapeCell(value: string): string {
  return String(value)
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function renderCell(value: ExportValue, style?: string): string {
  const type = typeof value === 'number' && Number.isFinite(value) ? 'Number' : 'String'
  const styleAttr = style ? ` ss:StyleID="${style}"` : ''
  return `<ss:Cell${styleAttr}><ss:Data ss:Type="${type}">${escapeCell(String(value ?? ''))}</ss:Data></ss:Cell>`
}

function renderSheet(sheet: ExportSheet): string {
  const columns = (sheet.widths ?? []).map((width) => `<ss:Column ss:Width="${width}"/>`).join('')
  const header = `<ss:Row>${sheet.headers.map((value) => renderCell(value, 'Header')).join('')}</ss:Row>`
  const body = sheet.rows
    .map((row) => `<ss:Row>${row.map((value) => renderCell(value)).join('')}</ss:Row>`)
    .join('')
  return `<Worksheet ss:Name="${escapeCell(sheet.name)}"><ss:Table>${columns}${header}${body}</ss:Table></Worksheet>`
}

export function safeExportFilename(value: string): string {
  return value.replace(/[\\/:*?"<>|]/g, '_').trim() || '查询结果'
}

export function buildWorkbookXml(sheets: ExportSheet[], options: ExportOptions = {}): string {
  const meta: ExportSheet[] = options.partial
    ? [
        {
          name: '导出说明',
          widths: [140, 420],
          headers: ['项目', '内容'],
          rows: [
            ['任务状态', options.status || '未完成'],
            ['导出模式', options.mode === 'snapshot' ? '运行中快照' : '部分结果'],
            ['导出时间', formatIcwDate(new Date().toISOString())],
            ['完整性', '本工作簿不代表完整结果；完整结果须等待任务终态且完整成功后导出'],
          ],
        },
      ]
    : []

  return `<?xml version="1.0"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Styles>
    <Style ss:ID="Header">
      <Font ss:Bold="1" ss:Color="#202D43"/>
      <Interior ss:Color="#EEF2FF" ss:Pattern="Solid"/>
      <Alignment ss:Horizontal="Center" ss:Vertical="Center"/>
    </Style>
  </Styles>
  ${[...meta, ...sheets].map(renderSheet).join('')}
</Workbook>`
}

export function buildQuerySheets(query: QueryResponse): ExportSheet[] {
  return [
    {
      name: '对外投资',
      headers: ['投资方', '被投企业', '持股', '层级', '来源'],
      widths: [220, 220, 80, 80, 150],
      rows: query.investments.map((row) => [
        row.parent_name,
        row.child_name,
        formatHoldingPercent(row.holding_percent, 2, Boolean(row.holding_unknown)),
        `${row.depth} 层`,
        sourceTags(row.source).join('、'),
      ]),
    },
    {
      name: 'ICP备案',
      headers: ['公司', '主体备案号', '服务备案号', '域名', '主办单位性质', '更新时间'],
      widths: [180, 150, 180, 180, 120, 180],
      rows: query.icp_records.map((row) => [
        row.unit_name,
        row.main_licence,
        row.service_licence,
        row.domain,
        row.nature_name,
        row.update_time,
      ]),
    },
  ]
}

export function buildSubdomainSheets(rows: SubdomainResultItem[]): ExportSheet[] {
  return [
    {
      name: '子域名',
      headers: ['主域名', '子域名', 'IP', 'CNAME', 'HTTP状态', '访问地址', '标题', '来源', '泛解析', '发现时间'],
      widths: [140, 220, 180, 160, 80, 220, 180, 180, 70, 160],
      rows: rows.map((row) => [
        row.root_domain,
        row.hostname,
        row.ips.join('、'),
        row.canonical_name,
        row.http_status ?? '',
        row.http_url,
        row.title,
        row.sources.join('、'),
        row.wildcard ? '是' : '',
        formatIcwDate(row.discovered_at),
      ]),
    },
  ]
}

export function exportExcel(
  filename: string,
  sheets: ExportSheet[],
  options: ExportOptions = {},
): void {
  const xml = buildWorkbookXml(sheets, options)
  const blob = new Blob([xml], { type: 'application/vnd.ms-excel' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${safeExportFilename(filename)}${options.partial ? '-partial' : ''}.xls`
  link.click()
  URL.revokeObjectURL(url)
}

export function exportQuery(query: QueryResponse, options: ExportOptions = {}): void {
  exportExcel(`${query.run.keyword}-查询结果`, buildQuerySheets(query), options)
}

export function exportSubdomains(
  run: SubdomainRun,
  rows: SubdomainResultItem[],
  options: ExportOptions = {},
): void {
  const count = run.domain_count ?? run.domains.length
  const filename =
    count > 1
      ? `${run.domains[0] || '子域名'}等${count}个主域名-子域名`
      : `${run.domains[0] || '子域名'}-查询结果`
  exportExcel(filename, buildSubdomainSheets(rows), options)
}
