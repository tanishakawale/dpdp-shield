import {test} from "node:test";
import assert from "node:assert/strict";
import {calculateMetrics} from "./metrics.ts";
import {call,isUUID,ApiError} from "./api.ts";
import type {AuditEntry} from "./api.ts";
const item=(latency_ms:number,counts:Record<string,number>,outcome="completed"):AuditEntry=>({payload:{request_id:"id",timestamp:"2026-12-25",operation:"inspect",outcome,latency_ms,counts},previous:"",digest:""});
test("aggregate returned rows and nearest-rank p95",()=>{
  const m=calculateMetrics([item(1,{EMAIL:2}),item(20,{PAN:1,EMAIL:1},"failed"),item(10,{PERSON:1},"blocked")]);
  assert.deepEqual(m.counts,{EMAIL:3,PAN:1,PERSON:1});
  assert.equal(m.total,5);assert.equal(m.failed,2);assert.equal(m.events,3);assert.equal(m.p95,20);
});
test("empty data never invents metrics",()=>assert.deepEqual(calculateMetrics([]),{counts:{},total:0,failed:0,p95:null,events:0}));
test("UUID validation",()=>{assert.ok(isUUID("2ac77c02-0038-4fd0-9d90-c1e0aa8c5889"));assert.ok(!isUUID("../audit"));});
test("local proxy uses a bearer header and no credentials or key in body",async()=>{
  const original=globalThis.fetch;
  try{
    globalThis.fetch=async(input,options)=>{
      assert.equal(input,"/api/v1/inspect");
      assert.equal((options?.headers as Record<string,string>).Authorization,"Bearer fictional-key");
      assert.equal(options?.credentials,"omit");assert.equal(options?.redirect,"error");
      assert.equal(options?.body,JSON.stringify({text:"demo"}));
      return new Response(JSON.stringify({ok:true}),{status:200});
    };
    assert.deepEqual(await call("/v1/inspect","fictional-key",{text:"demo"}),{ok:true});
  }finally{globalThis.fetch=original}
});
test("backend 403 remains a visible failure instead of fake success",async()=>{
  const original=globalThis.fetch;
  try{
    globalThis.fetch=async()=>new Response(JSON.stringify({detail:"Forbidden"}),{status:403});
    await assert.rejects(()=>call("/v1/audit","fictional-key"),(e:unknown)=>e instanceof ApiError&&e.status===403&&e.message==="Forbidden");
  }finally{globalThis.fetch=original}
});
test("external or unknown paths rejected",async()=>{
  await assert.rejects(()=>call("https://example.test/v1/chat","fictional-key"));
});
