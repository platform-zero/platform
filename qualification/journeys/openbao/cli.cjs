'use strict';
const fs=require('node:fs');
const {spawn,spawnSync}=require('node:child_process');
const {once}=require('node:events');
const b=require('./browser.cjs');
const c=require('./contract.cjs');
const {need,origin,cliReturn,oidc,role,kv}=c;
const {stale,missing}=require('./exercise.cjs');
const loginArgs=['login','-no-print','-method=oidc','-path='+oidc,'role='+role,'callbackmode=client',
  'listenaddress=127.0.0.1','callbackhost=127.0.0.1','port=8250','skip_browser=true'];
function environment(home) {
  return {HOME:home,TMPDIR:home,XDG_CONFIG_HOME:home,XDG_CACHE_HOME:home,PATH:'/usr/bin:/bin',LANG:'C',
    BAO_ADDR:origin,BAO_CACERT:home+'/ca.pem',BAO_TOKEN_PATH:home+'/.vault-token',BAO_MAX_RETRIES:'0',
    BAO_DISABLE_REDIRECTS:'true',BAO_CLIENT_TIMEOUT:'20s',BAO_CLI_NO_COLOR:'true'};
}
function failure(stderr,path) {
  const match=/URL: (GET|PUT|POST|LIST|DELETE) (\S+)\nCode: (400|403)\. Errors:\n\n\* (?:1 error occurred:\n\t\* )?([^\n]+)\s*$/.exec(stderr);
  need(match);
  const u=new URL(match[2]);
  need(b.base(u)===origin+'/v1/'+path && [stale,missing,'permission denied'].includes(match[4]));
  return {status:Number(match[3]),body:{errors:[match[4]]}};
}
async function prompt(stream) {
  // OpenBao 2.7.3 writes the authorization URL to stderr, not stdout.
  let raw='';
  for await(const chunk of stream.iterator({destroyOnReturn:false})) {
    raw+=chunk.toString('utf8');need(raw.length<65536);
    const m=/\n\s*(https:\/\/\S+)\r?\n/.exec(raw);
    if(m) {b.checkAuthorization(m[1],cliReturn);stream.resume();return m[1];}
  }
  throw Error('native callback unavailable');
}
async function cli(browser,api,f,actor,tool,ca,cleanup) {
  const {ctx,verify}=await b.context(browser,cliReturn);
  const data=c.paths(f.record).data;
  return async mode=>{
    const home=fs.mkdtempSync('/dev/shm/p0-bao-');
    const erase=()=>fs.rmSync(home,{recursive:true,force:true}); cleanup.push(erase);
    const env=environment(home);
    fs.writeFileSync(env.BAO_CACERT,ca,{flag:'wx',mode:0o400});
    const child=spawn(tool,loginArgs,{cwd:home,env,stdio:['ignore','ignore','pipe'],timeout:80000,killSignal:'SIGKILL'});
    const exit=once(child,'close'); exit.catch(()=>{});
    const page=await ctx.newPage();
    try {
      const url=await prompt(child.stderr);
      await b.signIn(ctx,actor,cliReturn,mode,async()=>{await page.goto(url);return page;});
      need((await exit)[0]===0); verify();
    } finally {if(child.exitCode===null) child.kill('SIGKILL');await page.close();}
    const cached=()=>{
      const file=env.BAO_TOKEN_PATH, stat=fs.lstatSync(file);
      need(stat.isFile() && stat.uid===process.getuid() && stat.nlink===1 && (stat.mode&0o777)===0o600 && stat.size<=8192);
      return fs.readFileSync(file,'utf8').trim();
    };
    const token=cached(); need(token.length>12);
    let retired=false;
    function command(args,input,path) {
      need(!retired && cached()===token);
      const r=spawnSync(tool,args,{cwd:home,env,input,encoding:'utf8',timeout:25000,killSignal:'SIGKILL',maxBuffer:1024*1024});
      need(!r.error && !r.signal);
      if(r.status===0) return {status:200,body:r.stdout.trim()?JSON.parse(r.stdout):{}};
      need(r.status===2); return failure(r.stderr,path);
    }
    // Raw CLI read/write avoids a kv preflight denial hiding the requested
    // application operation. Verify the server's actual URL/status/error.
    async function call(method,path,body) {
      if(retired) {need(method==='GET'&&path===c.self);return api.session(token)(method,path);}
      const op={GET:'read',LIST:'list',POST:'write',DELETE:'delete'}[method];
      const r=command([op,'-format=json',path,...(body?['-']:[])],body?JSON.stringify(body):undefined,path);
      if(method==='LIST'&&Array.isArray(r.body)) r.body={data:{keys:r.body}};
      return r;
    }
    return {token,call,
      async save(n,value) {
        const args=['kv','put','-format=json','-mount='+kv,'-cas='+n,f.record,'value=-'];
        need(c.decision(command(args,value,data),200).data.version===n+1);
      },
      async reveal(n,value) {
        const args=['kv','get','-format=json','-mount='+kv,'-version='+n,f.record];
        c.value(c.decision(command(args,undefined,data),200).data,n,value);
      },
      async reject(body,error) {c.decision(await call('POST',data,body),400,error);},
      async logout() {
        need(cached()===token);
        const r=spawnSync(tool,['token','revoke','-self'],{cwd:home,env,stdio:'ignore',timeout:25000});
        need(!r.error&&r.status===0);retired=true;erase();
      },
      logoutIssuer:()=>b.logoutIssuer(ctx,cliReturn,api.authUrl,verify)
    };
  };
}
module.exports={cli,loginArgs,environment,prompt,failure};
