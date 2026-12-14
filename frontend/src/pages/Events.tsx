import {ScoreDetail} from './Models'
import {user} from '../Session'
import { useCallback, useEffect, useState } from 'react'
import { ChevronDown, ChevronUp, Download, FileJson, RefreshCw, Search } from 'lucide-react'
import { api, ApiError, exportUrl } from '../services/api'
import type { CloudTrailEvent, CloudTrailEventDetail, Paged } from '../types/api'
import { Card, EmptyState, ErrorState, JsonBlock, Modal, Pagination, RiskMeter, SearchInput, Select, SeverityBadge, Spinner } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { fmtDateTime, fmtNumber } from '../utils/format'

type SortKey = 'event_time' | 'event_name' | 'risk_score' | 'source_ip'

export default function Events() {
  const [data, setData] = useState<Paged<CloudTrailEvent> | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const [sensitive, filterSensitive] = useState(new URLSearchParams(location.search).get('sensitive')==='true')
  const [search, setSearch] = useState('')
  const [risk, setRisk] = useState('')
  const [status, setStatus] = useState('')
  const [source, setSource] = useState('')
  const [region, setRegion] = useState('')
  const [scenario, setScenario] = useState('')
  const [sort, setSort] = useState<SortKey>('event_time')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [detail, setDetail] = useState<CloudTrailEventDetail | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.events({
        page,
        page_size: 25,
        search: search || undefined,
        risk_level: risk || undefined,
        status: status || undefined,
        event_source: source || undefined,
        region: region || undefined,
        sensitive,
        channel: scenario || undefined,
        sort,
        order,
      })
      setData(result)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Impossible de charger les événements.')
    } finally {
      setLoading(false)
    }
  }, [page, sensitive, search, risk, status, source, region, scenario, sort, order])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    setPage(1)
  }, [sensitive, search, risk, status, source, region, scenario])

  const toggleSort = (key: SortKey) => {
    if (sort === key) {
      setOrder((value) => (value === 'asc' ? 'desc' : 'asc'))
    } else {
      setSort(key)
      setOrder('desc')
    }
  }

  const openDetail = async (id: number) => {
    try {
      const detailData = await api.event(id)
      setDetail(detailData)
      setDetailOpen(true)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Impossible de charger le détail.')
    }
  }

  const SortIcon = ({ column }: { column: SortKey }) =>
    sort === column ? (
      order === 'asc' ? <ChevronUp size={12} className="inline" /> : <ChevronDown size={12} className="inline" />
    ) : null

  return (
    <div className="space-y-5">
      <PageHeader
        title="Événements CloudTrail"
        description="Journal normalisé des événements importés. Les données sensibles sont minimisées lors de l’import."
        actions={
          <>
            <a className={user.role==="reader"?"hidden":"btn"} href={exportUrl('events', 'json', {search, risk_level:risk, status, event_source:source, region, channel:scenario, sensitive:String(sensitive), sort, order})} download>
              <FileJson size={14} /> Export JSON
            </a>
            <a className={user.role==="reader"?"hidden":"btn"} href={exportUrl('events', 'csv', {search, risk_level:risk, status, event_source:source, region, channel:scenario, sensitive:String(sensitive), sort, order})} download>
              <Download size={14} /> Export CSV
            </a>
            <button className="btn" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Actualiser
            </button>
          </>
        }
      />

      <Card>
        <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
          <button className={sensitive?'btn-primary':'btn'} aria-pressed={sensitive} onClick={()=>filterSensitive(!sensitive)}>IAM sensible</button>
          <SearchInput value={search} onChange={setSearch} placeholder="Événement, identité, IP…" />
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:flex">
            <Select value={risk} onChange={setRisk} className="lg:w-36">
              <option value="">Tout risque</option>
              <option value="critical">Critique</option>
              <option value="high">Élevé</option>
              <option value="medium">Moyen</option>
              <option value="low">Faible</option>
              <option value="informational">Informationnel</option>
            </Select>
            <Select value={status} onChange={setStatus} className="lg:w-36">
              <option value="">Tout statut</option>
              <option value="success">Succès</option>
              <option value="failed">Échec</option>
              <option value="unknown">Inconnu</option>
            </Select>
            <Select value={source} onChange={setSource} className="lg:w-44">
              <option value="">Tous les services</option>
              <option value="s3.amazonaws.com">s3.amazonaws.com</option>
              <option value="iam.amazonaws.com">iam.amazonaws.com</option>
              <option value="cloudtrail.amazonaws.com">cloudtrail.amazonaws.com</option>
              <option value="signin.amazonaws.com">signin.amazonaws.com</option>
              <option value="sts.amazonaws.com">sts.amazonaws.com</option>
            </Select>
            <Select value={scenario} onChange={setScenario} className="lg:w-40">
              <option value="">Tous canaux</option>
              <option value="upload">Import local</option>
              <option value="public_replay">Rejeu public</option>
              <option value="lookup_events">Historique AWS</option>
              <option value="s3_read">Trail S3</option>
            </Select>
          </div>
        </div>
      </Card>

      {error && <ErrorState message={error} onRetry={load} />}

      <Card className="p-0">
        {loading && !data ? (
          <Spinner />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title="Aucun événement"
            description="Consultez la page Sources de données pour lancer un import."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-sentinel-border">
                    <th className="th">
                      <button className="flex items-center gap-1 uppercase" onClick={() => toggleSort('event_time')}>
                        Date <SortIcon column="event_time" />
                      </button>
                    </th>
                    <th className="th">
                      <button className="flex items-center gap-1 uppercase" onClick={() => toggleSort('event_name')}>
                        Event Name <SortIcon column="event_name" />
                      </button>
                    </th>
                    <th className="th">Identité</th>
                    <th className="th">Source IP</th>
                    <th className="th">Région</th>
                    <th className="th">Event Source</th>
                    <th className="th">
                      <button className="flex items-center gap-1 uppercase" onClick={() => toggleSort('risk_score')}>
                        Risque <SortIcon column="risk_score" />
                      </button>
                    </th>
                    <th className="th">Statut</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((event) => (
                    <tr
                      key={event.id}
                      tabIndex={0} onKeyDown={e=>{if(e.key==="Enter")void openDetail(event.id)}}
                      onClick={() => void openDetail(event.id)}
                      className="cursor-pointer border-b border-sentinel-border/50 last:border-0 hover:bg-white/[0.03]"
                    >
                      <td className="td whitespace-nowrap text-[11.5px] text-slate-400">{fmtDateTime(event.event_time)}</td>
                      <td className="td">
                        <span className="font-mono text-[12px] text-sky-200">{event.event_name}</span>
                        {event.is_synthetic && (
                          <span className="ml-2 rounded border border-amber-500/30 bg-amber-500/10 px-1 py-0.5 text-[8.5px] font-medium uppercase tracking-wide text-amber-300">
                            synth
                          </span>
                        )}
                      </td>
                      <td className="td">
                        <div className="text-[12px] text-slate-200">{event.identity_name ?? '—'}</div>
                        <div className="text-[10px] text-slate-500">{event.identity_type}</div>
                      </td>
                      <td className="td font-mono text-[11.5px] text-slate-400">{event.source_ip ?? '—'}</td>
                      <td className="td font-mono text-[11px] text-slate-500">{event.aws_region ?? '—'}</td>
                      <td className="td font-mono text-[10.5px] text-slate-500">{event.event_source ?? '—'}</td>
                      <td className="td">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={event.risk_level} size="xs" />
                          <RiskMeter score={event.risk_score} />
                        </div>
                      </td>
                      <td className="td">
                        <span
                          className={`font-mono text-[11px] ${
                            event.event_status === 'failed' ? 'text-rose-400' : 'text-emerald-400'
                          }`}
                        >
                          {event.event_status === 'failed' ? '✕ failed' : '✓ ok'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={data.page} pages={data.pages} total={data.total} onPage={setPage} />
          </>
        )}
      </Card>

      <Modal
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
        title={detail ? `Événement ${detail.event_name}` : 'Événement'}
        footer={<button className="btn" onClick={() => setDetailOpen(false)}>Fermer</button>}
      >
        {detail && <ScoreDetail event={detail.event_id}/>}
        {detail && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {[
                ['eventID', detail.event_id],
                ['eventTime', detail.event_time],
                ['Source IP', detail.source_ip ?? '—'],
                ['Région', detail.aws_region ?? '—'],
                ['Identité', detail.identity_name ?? '—'],
                ['Type', detail.identity_type ?? '—'],
                ['User agent', detail.user_agent ?? '—'],
                ['Statut', detail.event_status],
              ].map(([label, value]) => (
                <div key={label} className="rounded-lg border border-sentinel-border bg-sentinel-panel2 p-2.5">
                  <div className="label">{label}</div>
                  <div className="mt-1 truncate font-mono text-[10.5px] text-slate-300" title={String(value)}>
                    {value}
                  </div>
                </div>
              ))}
            </div>
            <div>
              <div className="label mb-1.5">requestParameters</div>
              <JsonBlock value={detail.request_parameters} maxHeight={180} />
            </div>
            <div>
              <div className="label mb-1.5">responseElements</div>
              <JsonBlock value={detail.response_elements} maxHeight={180} />
            </div>
            <div>
              <div className="label mb-1.5">Projection CloudTrail expurgée</div>
              <JsonBlock value={detail.raw_event} maxHeight={300} />
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
