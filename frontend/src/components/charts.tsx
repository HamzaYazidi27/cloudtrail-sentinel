import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { TrendPoint } from '../types/api'
import { SEVERITY_LABEL } from '../services/api'
import { categoryShort } from '../utils/format'

const SEVERITY_COLOR: Record<string, string> = {
  critical: '#fb7185',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
  informational: '#94a3b8',
}

const tooltipStyle = {
  contentStyle: {
    backgroundColor: '#0c1322',
    border: '1px solid #1c2a44',
    borderRadius: 10,
    fontSize: 11,
    color: '#e2e8f0',
  },
  itemStyle: { color: '#e2e8f0' },
  labelStyle: { color: '#94a3b8', fontSize: 11 },
}

export function TrendChart({ data }: { data: TrendPoint[] }) {
  return (
    <ResponsiveContainer width="100%" height={230}>
      <AreaChart data={data} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
        <defs>
          <linearGradient id="alertsFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.45} />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
          </linearGradient>
          <linearGradient id="eventsFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#64748b" stopOpacity={0.35} />
            <stop offset="100%" stopColor="#64748b" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="#1c2a44" strokeDasharray="3 3" vertical={false} />
        <XAxis
          dataKey="date"
          tick={{ fill: '#64748b', fontSize: 10 }}
          tickFormatter={(value: string) => value.slice(5)}
          stroke="#1c2a44"
        />
        <YAxis tick={{ fill: '#64748b', fontSize: 10 }} stroke="#1c2a44" allowDecimals={false} />
        <Tooltip {...tooltipStyle} />
        <Legend
          wrapperStyle={{ fontSize: 11, color: '#94a3b8' }}
          iconType="circle"
          formatter={(value) => <span className="text-slate-400">{value}</span>}
        />
        <Area isAnimationActive={false} type="monotone" dataKey="events" name="Événements" stroke="#64748b" fill="url(#eventsFill)" strokeWidth={1.5} />
        <Area isAnimationActive={false} type="monotone" dataKey="alerts" name="Alertes" stroke="#22d3ee" fill="url(#alertsFill)" strokeWidth={2} />
        <Area isAnimationActive={false} type="monotone" dataKey="critical" name="Critiques" stroke="#fb7185" fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
      </AreaChart>
    </ResponsiveContainer>
  )
}

export function SeverityDonut({ breakdown }: { breakdown: Record<string, number> }) {
  const data = Object.entries(breakdown)
    .filter(([, value]) => value > 0)
    .map(([name, value]) => ({ name, value }))
  if (!data.length) {
    return <p className="py-10 text-center text-[12px] text-slate-600">Aucune alerte.</p>
  }
  return (
    <ResponsiveContainer width="100%" height={200}>
      <PieChart>
        <Pie isAnimationActive={false} data={data} dataKey="value" nameKey="name" innerRadius={52} outerRadius={78} paddingAngle={3} stroke="none">
          {data.map((entry) => (
            <Cell key={entry.name} fill={SEVERITY_COLOR[entry.name] ?? '#94a3b8'} />
          ))}
        </Pie>
        <Tooltip
          {...tooltipStyle}
          formatter={(value: number, name: string) => [value, SEVERITY_LABEL[name] ?? name]}
        />
        <Legend
          verticalAlign="bottom"
          iconType="circle"
          wrapperStyle={{ fontSize: 10.5 }}
          formatter={(value) => <span className="text-slate-400">{SEVERITY_LABEL[value] ?? value}</span>}
        />
      </PieChart>
    </ResponsiveContainer>
  )
}

export function CategoryBars({ data }: { data: { category: string; count: number }[] }) {
  if (!data.length) return <p className="py-10 text-center text-[12px] text-slate-600">Aucune donnée.</p>
  return (
    <ResponsiveContainer width="100%" height={Math.max(140, data.length * 34)}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }}>
        <CartesianGrid stroke="#1c2a44" strokeDasharray="3 3" horizontal={false} />
        <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} stroke="#1c2a44" allowDecimals={false} />
        <YAxis
          type="category"
          dataKey="category"
          width={130}
          tick={{ fill: '#94a3b8', fontSize: 10 }}
          stroke="#1c2a44"
          tickFormatter={(value: string) => categoryShort(value)}
        />
        <Tooltip {...tooltipStyle} formatter={(value: number, name: string) => [value, name]} />
        <Bar isAnimationActive={false} dataKey="count" name="Alertes" fill="#22d3ee" radius={[0, 6, 6, 0]} maxBarSize={14} />
      </BarChart>
    </ResponsiveContainer>
  )
}

export function RuleBars({ data }: { data: { rule_id: string; count: number; max_score: number }[] }) {
  if (!data.length) return <p className="py-10 text-center text-[12px] text-slate-600">Aucune alerte.</p>
  return (
    <ResponsiveContainer width="100%" height={Math.max(150, data.length * 30)}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }}>
        <CartesianGrid stroke="#1c2a44" strokeDasharray="3 3" horizontal={false} />
        <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} stroke="#1c2a44" allowDecimals={false} />
        <YAxis type="category" dataKey="rule_id" width={62} tick={{ fill: '#94a3b8', fontSize: 10 }} stroke="#1c2a44" />
        <Tooltip {...tooltipStyle} />
        <Bar isAnimationActive={false} dataKey="count" name="Alertes" radius={[0, 6, 6, 0]} maxBarSize={12}>
          {data.map((entry) => (
            <Cell
              key={entry.rule_id}
              fill={entry.max_score >= 85 ? '#fb7185' : entry.max_score >= 70 ? '#fb923c' : '#22d3ee'}
            />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}
