import { Tag } from 'antd'

export function RulePurpose({ value }: { value?: string }) { return <Tag color={value === 'verification' ? 'volcano' : undefined}>{value === 'verification' ? '漏洞验证' : value === 'check' ? '其他检查' : '发现检查'}</Tag> }
export const severityNames: Record<string, string> = { info: '信息', low: '低危', medium: '中危', high: '高危', critical: '严重' }
export function Severity({ value }: { value?: string }) {
  return <Tag color={value === 'critical' || value === 'high' ? 'error' : value === 'medium' ? 'warning' : value === 'low' ? 'processing' : undefined}>{severityNames[value || 'info'] || value}</Tag>
}
