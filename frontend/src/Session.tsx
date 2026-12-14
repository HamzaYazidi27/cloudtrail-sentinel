import {useEffect, useState, type ReactNode, type FormEvent} from 'react'
import {request} from './services/api'
import {Logo} from './components/Logo'
export type Session={name:string,role:'admin'|'analyst'|'reader',workspace:'live'|'lab'}
export let user:Session={name:'',role:'reader',workspace:'lab'}
export async function logout(){
  await request('/auth/logout',{method:'POST'})
  window.location.replace('/')
}
export function Gate({children}:{children:ReactNode}){
  const [ready,setReady]=useState(false), [loading,setLoading]=useState(true)
  const [error,setError]=useState('')
  function connect(u:Session){user=u;setReady(true)}
  useEffect(()=>{
    request<Session>('/auth/me').then(connect).catch(()=>setReady(false)).finally(()=>setLoading(false))
    const expire=()=>setReady(false)
    window.addEventListener('expired',expire)
    return ()=>window.removeEventListener('expired',expire)
  },[])
  async function login(ev:FormEvent<HTMLFormElement>){
    ev.preventDefault()
    const body=Object.fromEntries(new FormData(ev.currentTarget))
    setError('')
    try {connect(await request<Session>('/auth/login',{method:'POST',body:JSON.stringify(body)}))}
    catch(e){setError((e as Error).message)}
  }
  if(loading)return <p className="p-8">Vérification de la session…</p>
  if(ready)return <>{children}</>
  return <main className="min-h-screen grid place-items-center px-6">
  <form className="panel max-w-sm w-full p-8 space-y-6" onSubmit={login}>
    <div className="flex gap-3 items-center"><Logo className="w-10 h-10"/><div><div className="text-lg font-semibold">CloudTrail Sentinel</div><div className="text-xs text-sentinel-accent tracking-wider">ANALYSE DE SÉCURITÉ</div></div></div>
    <h1 className="text-2xl font-semibold">Connexion</h1>
    <label className="block text-sm">Identifiant<input required className="input mt-2" name="name" autoComplete="username"/></label>
    <label className="block text-sm">Mot de passe<input required type="password" name="password" className="input mt-2" autoComplete="current-password"/></label>
    {error&&<p role="alert" className="text-rose-300 text-sm">{error}</p>}
    <button className="btn-primary w-full justify-center">Se connecter</button>
    <p className="text-slate-400 text-xs">Utilisez votre compte Sentinel local. Aucun identifiant AWS n’est demandé.</p>
  </form></main>
}
