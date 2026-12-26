'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {launch,origin:route}=require('../../journey_core/browser.cjs');
const origin=route('jellyfin');
async function page(b){const c=await b.newContext({serviceWorkers:'block',viewport:{width:1480,height:940}});await c.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());const p=await c.newPage();p.setDefaultTimeout(supervision.limit(17000));await p.goto(origin+'/web/');return p;}
// First-use setup only. Each native login is minted for its own actor and stays in this client.
function client(p){const id=randomBytes(12).toString('hex');let token;return async(method,url,data,allow=[200,204],statusOnly=false)=>{
 const result=await p.evaluate(async({method,url,data,id,token,statusOnly})=>{let h={Authorization:`MediaBrowser Client="Private library setup", Device="Chromium", DeviceId="${id}", Version="1"`+(token?`, Token="${token}"`:'')};if(data!==undefined)h['Content-Type']='application/json';const r=await fetch(url,{method,headers:h,body:data!==undefined?JSON.stringify(data):undefined,redirect:'error',cache:'no-store'});return {code:r.status,json:!statusOnly&&r.headers.get('content-type')?.includes('json')?await r.json():null};},{method,url,data,id,token,statusOnly});if(!allow.includes(result.code))throw Error('Jellyfin '+method+' returned '+result.code);
 if(statusOnly)return result.code;
 if(url==='/Users/AuthenticateByName'){assert.equal(result.json.User.Name,data.Username);token=result.json.AccessToken;assert(token);return result.json.User.Id;}return result.json;};}
async function setup(b){const p=await page(b),api=client(p),admin={Username:'siteoperator',Pw:randomBytes(22).toString('hex')};const people={member:{Username:'viewer',Pw:randomBytes(22).toString('hex')},outsider:{Username:'visitor',Pw:randomBytes(22).toString('hex')}};
 let info=await api('GET','/System/Info/Public');assert.equal(info.StartupWizardCompleted,false);
 await api('POST','/Startup/Configuration',{UICulture:'en-US',MetadataCountryCode:'US',PreferredMetadataLanguage:'en'});await api('GET','/Startup/User');await api('POST','/Startup/User',{Name:admin.Username,Password:admin.Pw});await api('POST','/Startup/RemoteAccess',{EnableRemoteAccess:false,EnableAutomaticPortMapping:false});await api('POST','/Startup/Complete',{});await api('POST','/Users/AuthenticateByName',admin);
 const config=await api('GET','/System/Configuration');if(config.PluginRepositories.some(r=>r.Enabled)){config.PluginRepositories=config.PluginRepositories.map(r=>({...r,Enabled:false}));await api('POST','/System/Configuration',config);}assert((await api('GET','/System/Configuration')).PluginRepositories.every(r=>!r.Enabled));assert.deepEqual(await api('GET','/Library/VirtualFolders'),[]);
 await api('POST','/Library/VirtualFolders?name=Screening&collectionType=homevideos&refreshLibrary=true',{LibraryOptions:{PathInfos:[{Path:'/media/field-clips'}],EnableRealtimeMonitor:false,EnableInternetProviders:false,TypeOptions:[{Type:'Video',MetadataFetchers:[],ImageFetchers:[]}]}});
 const [folder]=await api('GET','/Library/VirtualFolders');assert.equal(folder.Name,'Screening');assert(folder.ItemId);
 for(const [role,user] of Object.entries(people)){const created=await api('POST','/Users/New',{Name:user.Username,Password:user.Pw},[200,201]);const record=await api('GET','/Users/'+created.Id),policy={...record.Policy,EnableAllFolders:false,EnabledFolders:role==='member'?[folder.ItemId]:[],EnableContentDeletion:false};assert(!policy.IsAdministrator);await api('POST','/Users/'+created.Id+'/Policy',policy);const back=await api('GET','/Users/'+created.Id);assert.deepEqual(back.Policy.EnabledFolders,policy.EnabledFolders);assert(!back.Policy.EnableAllFolders&&!back.Policy.IsAdministrator);assert.equal(back.Policy.EnableMediaPlayback,true);assert.equal(back.Policy.EnableContentDownloading,true);}
 // The stock home screen takes its first snapshot immediately after login.
 // Let the initial native library scan finish before the member opens it.
 const indexed=async()=>{
  const list=await api('GET','/Items/Latest?Limit=16');
  return Array.isArray(list)&&list.some(x=>x.Name==='Field Clock'&&x.Type==='Video');
 };
 for(let i=0;i<supervision.polls(60);i++){
  if(await indexed()){await p.context().close();return people;}
  // This fresh site has exactly one library. If the add-library scan has
  // not made the clip visible, request the normal admin refresh once and
  // still wait for the exact result. Neither request is the scored action.
  if(i===15)await api('POST','/Library/Refresh',undefined,[204]);
  await p.waitForTimeout(1000);
 }
 throw Error('Jellyfin fixture media was not indexed');
}
module.exports={launch,origin,page,client,setup};
