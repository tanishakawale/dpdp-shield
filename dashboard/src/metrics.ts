import type {AuditEntry,Counts} from "./api.ts";
export function calculateMetrics(entries:AuditEntry[]){
  const counts:Counts={};
  let total=0,failed=0;
  const latencies:number[]=[];
  for(const {payload:p} of entries){
    for(const [label,n] of Object.entries(p.counts??{})){
      if(Number.isFinite(n)&&n>=0){counts[label]=(counts[label]??0)+n;total+=n;}
    }
    if(p.outcome==="failed"||p.outcome==="blocked")failed++;
    if(Number.isFinite(p.latency_ms)&&p.latency_ms>=0) latencies.push(p.latency_ms);
  }
  latencies.sort((a,b)=>a-b);
  const p95=latencies.length?latencies[Math.ceil(latencies.length*.95)-1]:null;
  return {counts,total,failed,p95,events:entries.length};
}
export function dateLabel(s:string|null){
  if(!s)return "—";
  const d=new Date(s);
  return Number.isNaN(d.valueOf())?"—":d.toLocaleString(undefined,{dateStyle:"medium",timeStyle:"short"});
}
export const pretty=(s:string)=>s.replaceAll("_"," ");
export function short(s:string){return s.length>18?s.slice(0,8)+"…"+s.slice(-5):s;}
