export type Role = "admin" | "auditor" | "operator";
export type Principal = {tenant: string; role: Role};
export type Health = {status:string; detector:string; storage:string; live_fixture_demo:boolean};
export type Counts = Record<string,number>;
export type Finding = {label:string; start:number; end:number; confidence:string; reason:string};
export type Inspection = {request_id:string; sanitized_text:string; findings:Finding[]; counts:Counts};
export type Chat = {request_id:string; outcome:string; counts:Counts; output_counts?:Counts; response:string|null};
export type AuditPayload = {request_id:string; timestamp:string; operation:string; outcome:string; latency_ms:number; counts:Counts};
export type AuditEntry = {payload:AuditPayload; previous:string; digest:string};
export type Audit = {integrity_verified:boolean; entries:AuditEntry[]; total_entries?:number; retention:string};
export type Subject = {subject_id:string; status:"active"|"expired"|"erasure_pending"|"erased"; purpose:string; notice_version:string; expires_at:string; erasure_id:string|null; vault_records_deleted:number; vector_targets:number; completed_at:string|null; audit_metadata_retained:boolean; retry_required?:boolean};
export type Notice = {notice_version:string;purpose:string;text:string;retention_days:{minimum:number;maximum:number}};
export type Sweep = {processed:number;completed:number;pending:number;receipts:Subject[]};
export type Catalog = {enabled:boolean;fixtures:string[];providers:{name:string;model:string}[];max_attempts_per_provider_per_process?:number};
export type ProviderResult = Chat & {provider:string;model:string;fixture:string;usage:Record<string,number|null>;provider_latency_ms:number;sanitized_input:string};
export type RiskMatch = {request_id:string;similarity:number};
export const labels = ["AADHAAR","PAN","PHONE","EMAIL","UPI","BANK_ACCOUNT","IFSC","PERSON","ADDRESS"] as const;
export class ApiError extends Error {
  status:number;
  constructor(status:number,message:string){super(message);this.status=status;this.name="ApiError";}
}
export async function call<T>(path:string,token="",body?:unknown,signal?:AbortSignal):Promise<T>{
  if(!/^\/(v1\/|health$)/.test(path)) throw new Error("Unsupported endpoint.");
  const headers:Record<string,string>={Accept:"application/json"};
  if(token) headers.Authorization="Bearer "+token;
  if(body!==undefined) headers["Content-Type"]="application/json";
  const timeout=AbortSignal.timeout(85000);
  let response:Response;
  try {
    response=await fetch("/api"+path,{method:body===undefined?"GET":"POST",headers,
      body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",credentials:"omit",
      redirect:"error",signal:signal?AbortSignal.any([signal,timeout]):timeout});
  } catch(e) {
    if(signal?.aborted) throw e;
    throw new Error("Backend unavailable or request timed out. Check the local FastAPI terminal.");
  }
  let parsed:unknown;
  try{parsed=await response.json();}catch{throw new ApiError(response.status,"Invalid response from the backend.");}
  if(!response.ok){
    const message=typeof parsed==="object" && parsed!==null && "detail" in parsed && typeof parsed.detail==="string"
      ? parsed.detail : "Request failed.";
    throw new ApiError(response.status,message);
  }
  return parsed as T;
}
export const idPath=(id:string)=>encodeURIComponent(id.trim());
export const isUUID=(id:string)=>/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id.trim());
export function message(e:unknown){return e instanceof Error?e.message:"Unexpected error.";}
