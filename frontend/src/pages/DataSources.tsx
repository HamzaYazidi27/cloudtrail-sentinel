import {useEffect,useState} from 'react'
import {Link} from 'react-router-dom'
import {request,api} from '../services/api'
import {Card} from '../components/ui'
import {PageHeader} from '../components/Layout'
import {user} from '../Session'
import {labels,type Overview} from './Models'
import type {SourcesInfo} from '../types/api'
import {fmtDateTime,fmtNumber} from '../utils/format'
import {FileUp,Database,ShieldCheck} from 'lucide-react'

export default function DataSources(){
 const [data,set]=useState<SourcesInfo>(), [m,overview]=useState<Overview>()
 const [busy,run]=useState(false),[message,notify]=useState(''),[error,err]=useState(''),[file,select]=useState<File>()
 const [details,detail]=useState('')
 async function load(){
  try{const [s,d]=await Promise.all([api.sources(),request<Overview>('/models')]);set(s);overview(d)}
  catch(e){err((e as Error).message)}
 }
 useEffect(()=>{void load()},[])
 async function start(mode:string){
  run(true);err('');notify('Lecture, vérification et analyse en cours…')
  try{
   if(mode==='public'){
    const r=await request<{job:number,added:number,analysed:number,alerts:number}>('/sources/public',{method:'POST'})
    notify('Lot '+r.job+' · '+r.added+' nouveaux événements · '+r.analysed+' analysés · '+r.alerts+' nouvelles alertes')
   } else if(mode==='file'&&file){
    const imp=await api.importFile(file)
    const r=await api.analyze()
    notify('Lot '+imp.job_id+' · '+imp.events_imported+' ajouts · '+imp.events_skipped+' écartés · '+r.events_analysed+' analysés')
   } else if(mode==='aws'){
    await api.collectAws();notify('Collecte demandée. Suivre les tâches et les reçus.')
   } else if(mode.startsWith('retry/')){
    await request('/jobs/'+mode.slice(6)+'/retry',{method:'POST'});notify('Nouvelle tentative programmée.')
   }
  }catch(e){err((e as Error).message);notify('')}
  finally{run(false);await load()}
 }
 const lab=user.workspace==='lab', edit=user.role!=='reader'
 return <div className="space-y-5">
 <PageHeader title="Sources de données" description="Le canal d’arrivée et les vérifications de chaque lot sont consignés par le serveur." actions={<button className="btn" onClick={load}>Actualiser</button>}/>
 <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-3">{Object.entries(labels).filter(([k])=>k!=='legacy'||m?.channels.legacy).map(([k,v])=><div className="panel p-4" key={k}><div className="text-xs text-slate-400">{v}</div><b className="text-2xl block mt-2">{fmtNumber(m?.channels[k]||0)}</b></div>)}</div>
 {lab&&edit&&<div className="grid lg:grid-cols-2 gap-4">
 <Card title="Importer un journal" subtitle="JSON, JSONL ou gzip. L’origine AWS d’un fichier local reste non vérifiée.">
 <input type="file" aria-label="Journal CloudTrail" className="input text-xs" accept=".json,.jsonl,.gz" onChange={e=>select(e.target.files?.[0])}/>
 <button disabled={!file||busy} className="btn-primary mt-4" onClick={()=>start('file')}><FileUp size={16}/>Importer et analyser</button></Card>
 <Card title="Rejouer un corpus vérifié" subtitle="ArielCyber · train_labeled_a · 4 216 événements AWS de laboratoire. Les labels sont retirés avant analyse.">
 <div className="text-xs text-slate-400">Ce lot d’apprentissage sert à vérifier le parcours de traitement. Le test indépendant est consultable dans Modèles.</div>
 <button className="btn-primary mt-5" disabled={busy} onClick={()=>start('public')}><Database size={15}/>Analyser le lot public</button></Card>
 </div>}
 <div className="panel p-4 text-sm flex gap-3 flex-wrap items-center"><ShieldCheck className="text-emerald-300" size={18}/>{lab?'Espace laboratoire · collecte AWS désactivée':data?.modes.find(x=>x.id==='aws')?.available?'Espace AWS · lecture seule':'Connecteurs inactifs'}
 {!lab&&user.role==='admin'&&<button disabled={busy||!data?.modes.find(x=>x.id==='aws')?.available} className="btn ml-auto" onClick={()=>start('aws')}>Planifier une lecture</button>}</div>
 {m?.tasks.map(t=><div className="panel p-4 text-xs space-x-3" key={t.key}><b>{t.key}</b><span>{t.state}</span><span>{t.error} · {t.attempts} tentatives · dernier succès {t.last||'—'}</span>{t.state==='quarantine'&&user.role==='admin'&&<button className="btn" onClick={()=>start('retry/'+t.key)}>Réessayer</button>}</div>)}
 {message&&<div role="status" className="panel p-4 text-sm text-cyan-200">{message} {!busy&&<Link className="underline ml-3" to="/models">Voir les prédictions</Link>}</div>}
 {error&&<div role="alert" className="text-rose-300">{error}</div>}
 <Card title="Historique des imports" subtitle="Les 15 derniers lots · ouvrir un reçu pour examiner les rejets">
 <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr>{['Lot','Réception','Source','État','Lus','Ajouts','Écartés',''].map(x=><th key={x} className="th">{x}</th>)}</tr></thead><tbody>
 {data?.recent_jobs.map(j=><tr key={j.id} className="border-t border-slate-800">{[j.id,fmtDateTime(j.started_at),labels[j.source_type]||j.source_type,j.status,j.events_read,j.events_imported,j.events_skipped].map((x,i)=><td className="td" key={i}>{x}</td>)}<td><button className="text-cyan-200 text-xs" onClick={()=>request('/lots/'+j.id).then(d=>detail(JSON.stringify(d,null,2))).catch(e=>err(e.message))}>Reçu</button></td></tr>)}
 </tbody></table></div>{!data?.recent_jobs.length&&<p className="text-slate-400 text-sm py-4">Aucun lot enregistré.</p>}
 {details&&<pre className="text-xs overflow-auto max-h-60 mt-4 bg-slate-950 p-4">{details}</pre>}</Card></div>
}
