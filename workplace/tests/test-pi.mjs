// node --experimental-strip-types --test workplace/tests/test-pi.mjs
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {register} from '../clients/workplace.ts';

function tools(call){
  const rows=new Map();
  register({registerTool(t){assert(!rows.has(t.name)); rows.set(t.name,t);}},call);
  return rows;
}

test('every Pi operation parses with the real p0 CLI; no caller credentials or routing',async()=>{
  const calls=[];
  const rows=tools(async (argv,body)=>{calls.push([argv,body]);return '{"result":true}';});
  for(const [name,tool] of rows){
    const {required,properties}=tool.parameters;
    assert.equal(tool.parameters.additionalProperties,false);
    const data={};
    for(const key of required){
      assert(!/token|password|grant|origin|credential|endpoint/i.test(key));
      const spec=properties[key];
      data[key]=spec.enum?.[0]??spec.const??({object:{},array:[{}],integer:1}[spec.type]??'1');
      if(['site','page','library','item'].includes(key) && !(name==='wikijs_draft'&&key==='page')) data[key]='01234567-89ab-4cde-8fab-0123456789ab';
    }
    const result=await tool.execute('test',data);
    assert.equal(result.content[0].text,'true',name);
  }
  assert.equal(rows.size,calls.length);
  const check=spawnSync('python3',['-IB','-c',`
import argparse,json,sys
sys.path.insert(0,'.')
from services import commands
p=argparse.ArgumentParser(); commands(p)
seen=set()
for argv,body in json.load(sys.stdin):
    args=p.parse_args(argv)
    seen.add((args.service,args.action))
    if body: assert isinstance(json.loads(body),dict)
assert len({s for s,a in seen})==15 and len(seen)==63
`],{cwd:fileURLToPath(new URL('../clients',import.meta.url)),input:JSON.stringify(calls)});
  assert.equal(check.status,0,check.stderr.toString());
});

test('one invocation, no shell or fallback, sanitized errors and bounded responses',async()=>{
  const calls=[];
  const rows=tools(async(args,body)=>{calls.push({args,body});throw Error('synthetic private data');});
  const text='--help ; $(exit 1)';
  const r=await rows.get('matrix_send').execute('test',{room:'!room',text});
  assert.equal(r.isError,true);assert(!JSON.stringify(r).includes('synthetic'));
  assert.deepEqual(calls,[{args:['matrix','send'],body:JSON.stringify({room:'!room',text})}]);
  const large=tools(async()=>JSON.stringify({result:'x'.repeat(51000)}));
  assert.equal((await large.get('forgejo_issues').execute('test',{owner:'a',repo:'b'})).details.omitted,true);
});
