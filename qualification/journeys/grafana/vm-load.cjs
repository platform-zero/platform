'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {launch,credential,origin:route}=require('../../journey_core/browser.cjs');
const {login}=require('../../journey_core/gateway.cjs');
const origin=route('grafana');
const [probe,cpu,kib,...expected]=fs.readFileSync(process.env.PW_SITE+'/metrics-baseline','utf8').trim().split('\n');
assert(expected.includes(probe) && /^load-check-[a-f0-9-]{36}$/.test(probe));
let stage='sign in';
async function instant(p,expr){
  const result=await p.evaluate(async expr=>{
    const reply=await fetch('/api/datasources/proxy/uid/p0-prometheus/api/v1/query?'+new URLSearchParams({query:expr}));
    if(!reply.ok) throw Error('datasource HTTP '+reply.status);
    return await reply.json();
  },expr); assert.equal(result.status,'success'); return result.data.result;
}
async function main(){const b=await launch(origin);try{
  const p=await login(b,origin+'/login','reader'),id=credential('reader','native');
  await p.locator('input[name=user]').fill(id.user);await p.locator('input[name=password]').fill(id.password);
  await p.getByRole('button',{name:/log in/i}).click();await p.waitForURL(u=>u.origin===origin&&u.pathname!=='/login');
  const queryFrames=new Map();
  p.on('response',async r=>{
    if(new URL(r.url()).pathname!=='/api/ds/query'||r.request().method()!=='POST'||!r.ok())return;
    const request=r.request().postDataJSON(),queries=request?.queries||[];
    const results=(await r.json().catch(()=>({}))).results||{};
    for(const q of queries){
      const res=results[q.refId];if(q.datasource?.uid!=='p0-prometheus'||!res)continue;
      if(q.expr==='p0_container_memory_usage_bytes' && !queryFrames.has(q.expr)){
        const f=res.frames?.[0];console.log(JSON.stringify({panel:'container memory',frames:res.frames?.length,error:res.error?.slice(0,120),fields:f?.schema?.fields?.map(s=>[s.name,s.type,Object.keys(s.labels||{})]),seriesWithProbe:res.frames?.filter(f=>JSON.stringify(f.schema).includes(probe)).length,range:[request.from,request.to],clientTime:Date.now()}));
      }
      queryFrames.set(q.expr,res);
    }
  });
  stage='find VM dashboard as Viewer';await p.goto(origin+'/dashboards');
  await p.getByRole('link',{name:'VM and container load',exact:true}).click();
  await p.getByText('VM CPU busy (%)',{exact:true}).first().waitFor();
  const panel=p.getByText('Container memory (bytes)',{exact:true}).first();await panel.scrollIntoViewIfNeeded();
  stage='compare native VM values';
  // Distinguish a healthy exporter scrape from a working textfile producer.
  const collector=await instant(p,'node_textfile_scrape_error');
  assert.equal(collector.length,1,'missing textfile collector');assert.equal(collector[0].value[1],'0','exporter rejected a sample file');
  assert.equal(Number((await instant(p,'count(node_cpu_seconds_total{mode="idle"})'))[0].value[1]),Number(cpu));
  assert.equal(Number((await instant(p,'node_memory_MemTotal_bytes'))[0].value[1]),Number(kib)*1024);
  for(const q of ['node_load5','node_pressure_io_waiting_seconds_total','node_disk_read_bytes_total','p0_vm_filesystem_avail_bytes{mountpoint="/var/lib/p0"}','p0_vm_network_receive_bytes_total','p0_container_network_receive_bytes_total','p0_container_block_read_bytes_total'])assert((await instant(p,q)).length>0,q);
  stage='wait for first scrape of new container';
  const expr=`p0_container_memory_usage_bytes{container="${probe}"}`;
  const firstDeadline=Date.now()+45000;
  while(!(await instant(p,expr)).length && Date.now()<firstDeadline)await p.waitForTimeout(2000);
  stage='compare every running container';
  for(const metric of ['p0_container_memory_usage_bytes','p0_container_cpu_seconds_total','p0_container_pids']){
    const rows=await instant(p,metric); assert.deepEqual(rows.map(r=>r.metric.container).sort(),expected.slice().sort());
    assert(Number(rows.find(r=>r.metric.container===probe).value[1])>0,metric);
  }
  console.log(JSON.stringify({matchedRunning:expected.length,vmCPUs:Number(cpu),sampleTime:(await instant(p,`timestamp(${expr})`))[0]?.value[1]}));
  stage='render live container panel';
  // Grafana's timeseries panel uses a canvas and can virtualize its legend. Compare
  // the visible panel's actual range-query frame, including a point for this run.
  const rendered=()=>queryFrames.get('p0_container_memory_usage_bytes')?.frames?.some(f=>
    f.schema.fields.some((field,i)=>field.labels?.container===probe && f.data.values[i].some(v=>Number.isFinite(v)&&v>0)));
  const panelDeadline=Date.now()+100000;
  while(!rendered()&&Date.now()<panelDeadline){
    await p.waitForTimeout(5000);
    const refresh=p.getByRole('button',{name:'Refresh dashboard',exact:true});
    if(await refresh.isVisible())await refresh.click();
    else {await p.reload();await panel.scrollIntoViewIfNeeded();}
  }
  const last=queryFrames.get('p0_container_memory_usage_bytes');
  const hadPanelData=rendered() && await panel.isVisible();
  stage='observe removal without reload';const deadline=Date.now()+195000;
  while((await instant(p,expr)).length && Date.now()<deadline) await p.waitForTimeout(4000);
  assert.equal((await instant(p,expr)).length,0);assert.equal((await instant(p,'p0_container_pids')).length,expected.length-1);
  assert(Number((await instant(p,'time() - p0_vm_snapshot_timestamp_seconds'))[0].value[1])<40);
  console.log(JSON.stringify({dashboard:'p0-vm-load',datasource:'p0-prometheus',vcpu:Number(cpu),memoryKiB:Number(kib),running:expected.length,dynamic:probe,removed:true,panelData:!!hadPanelData}));
  assert(hadPanelData,`no chart frame for probe; frames=${last?.frames?.length}, matching schema=${last?.frames?.filter(f=>JSON.stringify(f.schema).includes(probe)).length}, error=${last?.error?.slice(0,120)}`);
} finally {await b.close();}}
main().catch(e=>{console.error('VM-load journey failed:',stage,e.message.substring(0,400));process.exitCode=1;});
