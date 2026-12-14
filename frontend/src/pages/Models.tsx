import {useEffect,useState} from 'react'
import {Link} from 'react-router-dom'
import {request} from '../services/api'
import {PageHeader} from '../components/Layout'
import {Card,Spinner,ErrorState} from '../components/ui'
import {fmtDateTime,fmtNumber} from '../utils/format'
import {BrainCircuit,ChevronRight} from 'lucide-react'

type Measure={n:number,positives:number,tp:number,fp:number,fn:number,tn:number,precision:number|null,recall:number|null,f1:number|null,AP:number|null}
type Table={eligible_windows:number,mixed:number,abstentions:number,windows:Record<string,Measure>,events:Record<string,Record<string,Measure>>}
export type Overview={version:string|null,error:string|null,mode:string,rf:number,total:number,windows:number,pending:number,flagged:number,abstentions:number,start:string|null,end:string|null,last:string|null,
  card:{at:string,train_events:number,positive_events:number,fit_windows:number,cal_windows:number,threshold:number,rf_threshold:number},
  report:{full?:Table,management?:Table},channels:Record<string,number>,tasks:{key:string,state:string,attempts:number,error:string|null,last:string|null,due:string}[]}
type Score={id:number,event_id:string,job_id:number,time:string,utc:string,closed_utc:string,version:string,sha256:string,scored:string,rule_score:number,source:string,actor:string,session:string,action:string,service:string,rf:number|null,anomaly:number|null,priority:number|null,rf_scope:boolean,rf_threshold:number,if_threshold:number,vector:Record<string,number>,reason:string|null}
const n=(v:number|null|undefined)=>v==null?'—':v.toFixed(4)
const titles:Record<string,string>={rf:'Random Forest',iforest:'Isolation Forest',hybrid:'Combinaison',volume:'Volume',rules:'Règles'}
export const labels:Record<string,string>={upload:'Fichier local',public_replay:'Rejeu public',lookup_events:'Historique AWS',s3_read:'Trail S3',legacy:'Origine indéterminée'}
export function OverviewLine(){
 const [m,set]=useState<Overview>()
 useEffect(()=>{request<Overview>('/models').then(set).catch(()=>set(undefined))},[])
 return <Link to="/models" className="flex flex-wrap items-center gap-4 rounded-xl border border-cyan-400/25 bg-cyan-400/5 px-5 py-4 text-sm">
 <BrainCircuit size={23} className="text-cyan-300"/><strong>Analyse comportementale</strong>
 <span className="text-cyan-200">{m?.version?'En observation':m?.error || 'État à vérifier'}</span>
 {m&&<span className="text-slate-300">{fmtNumber(m.rf)} prédictions RF · {m.windows} fenêtres évaluées · {m.pending} événements en attente · {m.abstentions} abstentions IF</span>}
 <ChevronRight className="ml-auto" size={16}/></Link>
}
export function ScoreDetail({event}:{event:string}){
 const [rows,set]=useState<Score[]>([])
 useEffect(()=>{request<{items:Score[]}>('/predictions?history=true&event_id='+encodeURIComponent(event)).then(x=>set(x.items)).catch(()=>set([]))},[event])
 return <Card title="Décisions statistiques" subtitle="Historique des calculs en observation">
 {rows.length===0&&<p className="text-sm text-slate-400">Aucun calcul disponible pour cet événement.</p>}
 {rows.map(r=><Explain key={r.id} r={r}/>)}</Card>
}
function Explain({r}:{r:Score}){
 return <div className="text-xs space-y-3 my-3 text-slate-300 break-words" data-testid="score-detail">
 <div className="flex gap-3 flex-wrap"><b className="text-cyan-200">Random Forest {n(r.rf)} / seuil {n(r.rf_threshold)}</b>
 <b className="text-violet-200">Isolation Forest {n(r.anomaly)} / seuil {n(r.if_threshold)}</b><b>Règles {r.rule_score}/100</b></div>
 <div>Fenêtre UTC · {r.utc} → {r.closed_utc} · calcul du {fmtDateTime(r.scored)}</div>
 <div>{labels[r.source] || r.source} · lot {r.job_id} · acteur {r.actor} · session {r.session}</div>
 <div className="flex flex-wrap gap-2">{Object.entries(r.vector).map(([k,v])=><span key={k} className="bg-slate-800 rounded px-2 py-1">{k} <strong>{+v.toFixed(3)}</strong></span>)}</div>
 <div className="font-mono break-all text-slate-400">Événement {r.event_id}<br/>Modèle {r.version}<br/>Variables {r.sha256}</div>
 <p className="text-amber-200">{r.reason} {!r.rf_scope?'RF hors du périmètre positif S3. ':''}Ces scores servent au tri et ne sont pas des probabilités de compromission.</p>
 </div>
}
export default function Models(){
 const [m,set]=useState<Overview>(),[error,err]=useState(''),[management,toggle]=useState(false)
 const [rows,show]=useState<Score[]>([]),[total,count]=useState(0),[q,search]=useState(''),[page,go]=useState(1)
 useEffect(()=>{request<Overview>('/models').then(set).catch(e=>err(e.message))},[])
 useEffect(()=>{let active=true;const t=setTimeout(()=>request<{total:number,items:Score[]}>('/predictions?size=12&page='+page+'&search='+encodeURIComponent(q)).then(x=>{if(active){show(x.items);count(x.total)}}).catch(e=>err(e.message)),160);return ()=>{active=false;clearTimeout(t)}},[q,page])
 if(error)return <ErrorState message={error}/>
 if(!m)return <Spinner/>
 const study=management?m.report.management:m.report.full
 return <div className="space-y-5">
 <PageHeader title="Modèles et évaluations" description="Les prédictions sont calculées localement. Les règles restent responsables des alertes opérationnelles."/>
 <Card title={m.version?'Deux modèles en observation':m.error||'Modèles indisponibles'} subtitle={m.version?'Version '+m.version.slice(0,16)+' · entraînement du '+fmtDateTime(m.card.at):'Mode dégradé · règles seules'}>
 <div className="grid grid-cols-2 lg:grid-cols-4 gap-5">
 {Object.entries({'Scores RF':m.rf,'Fenêtres IF':m.windows,'Au-dessus du seuil IF':m.flagged,'Événements sans score IF':m.abstentions}).map(([k,v])=><div key={k}><div className="text-slate-400 text-xs">{k}</div><div className="text-2xl font-semibold mt-1">{fmtNumber(v)}</div></div>)}</div>
 {m.card.at&&<p className="mt-4 text-xs text-slate-400">Entraînement RF sur {fmtNumber(m.card.train_events)} événements, dont {m.card.positive_events} positifs S3. IF sur {m.card.fit_windows} fenêtres de référence, calibrée sur {m.card.cal_windows} autres fenêtres. Seuil IF {n(m.card.threshold)}.</p>}</Card>
 <Card title="Prédictions enregistrées" subtitle="Priorité expérimentale décroissante · ouvrir une ligne pour examiner ses variables">
 <input className="input mb-3 max-w-lg" aria-label="Chercher une prédiction" placeholder="Action, identifiant d’événement ou acteur" value={q} onChange={e=>{search(e.target.value);go(1)}}/>
 <div className="overflow-x-auto">
 <div className="min-w-[610px]">
 <div className="grid grid-cols-[2fr_2fr_1fr_1fr_1fr] gap-3 text-slate-400 text-xs py-2"><span>Action</span><span>Heure UTC</span><span>RF</span><span>IF</span><span>Règles</span></div>
 {rows.map(r=><details key={r.id} className="border-t border-slate-800">
 <summary className="grid grid-cols-[2fr_2fr_1fr_1fr_1fr] gap-3 text-xs py-3 cursor-pointer hover:text-cyan-300"><span className="truncate font-medium">▸ {r.action}</span><span>{r.time.slice(0,19).replace('T',' ')}</span><span className="text-cyan-200">{n(r.rf)}{r.rf_scope?'':' *'}</span><span className="text-violet-200">{n(r.anomaly)}</span><span>{r.rule_score}/100</span></summary><Explain r={r}/></details>)}</div></div>
 {!total&&<p className="text-sm py-4">Aucun résultat. <Link className="text-cyan-300" to="/sources">Consulter les sources</Link></p>}
 <div className="flex flex-wrap items-center gap-3 mt-3 text-xs text-slate-400"><span>{fmtNumber(total)} résultats · * hors S3</span><button className="btn ml-auto" disabled={page<=1} onClick={()=>go(page-1)}>Précédent</button><button className="btn" disabled={page*12>=total} onClick={()=>go(page+1)}>Suivant</button></div>
 </Card>
 <Card title="Évaluation publique · ArielCyber" subtitle="TestOn · comparaison par scénarios sur fenêtres de 15 minutes, indépendante des imports affichés ci-dessus">
 {study?<><div className="flex gap-3 items-center mb-3 flex-wrap">
 <button className={!management?'btn-primary':'btn'} onClick={()=>toggle(false)}>Tous les événements</button>
 <button className={management?'btn-primary':'btn'} onClick={()=>toggle(true)}>Management uniquement</button>
 <span className="text-xs">{study.eligible_windows} fenêtres évaluées · {study.abstentions} exclues · {study.mixed} mixtes</span></div>
 <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr>{['Méthode','VP','FP','FN','VN','Précision','Rappel','F1','AP'].map(k=><th className="th" key={k}>{k}</th>)}</tr></thead>
 <tbody>{Object.entries(study.windows).map(([key,v])=><tr key={key} className="border-t border-slate-800">{[titles[key],v.tp,v.fp,v.fn,v.tn,n(v.precision),n(v.recall),n(v.f1),n(v.AP)].map((a,i)=><td key={i} className="td">{a}</td>)}</tr>)}</tbody></table></div>
 <p className="text-amber-200 text-xs mt-4 leading-5">Sur les {study.events.iam.rf.positives} événements IAM positifs, la Random Forest seule en identifie {study.events.iam.rf.tp}. Les fenêtres peuvent réunir plusieurs opérations. Les données de test précèdent l’apprentissage supervisé. Aucune validation métier sur un compte de production.</p></>:<p>Évaluation non disponible. Exécutez la commande d’évaluation locale.</p>}</Card>
 </div>
}
