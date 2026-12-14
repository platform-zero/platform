'use strict';
const assert=require('node:assert/strict');const {page,client}=require('./site.cjs');
async function login(b,user){
  const p=await page(b), tile=p.getByText(user.Username,{exact:true}).filter({visible:true});
  const manual=p.getByText('Manual Login',{exact:true}).filter({visible:true});
  const pass=p.locator('input[type=password]:visible');
  // Jellyfin replaces the initial form asynchronously when public account tiles arrive.
  // Commit only once the form accepts input; do not assume a tile is still attached after a visibility check.
  await pass.or(tile).or(manual).first().waitFor();
  const deadline=Date.now()+25000;
  while(!await pass.isVisible() && Date.now()<deadline){
    const choice=await tile.isVisible()?tile:manual;
    try{await choice.click({timeout:750});}catch(e){if(e.name!=='TimeoutError')throw e;}
  }
  await pass.waitFor();const name=p.locator('#txtManualName:visible');if(await name.isVisible())await name.fill(user.Username);
  await pass.fill(user.Pw);
  const auth=p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname.toLowerCase()==='/users/authenticatebyname');
  await pass.press('Enter');assert.equal((await auth).status(),200);
  await p.waitForFunction(()=>location.hash.includes('home'));return p;
}
// Finding the fixture is distinct from playback, which writes watch history.
async function clipCard(p,title){
  assert(typeof title==='string'&&title.trim());
  const card=p.locator('.card').filter({has:p.getByRole('link',{name:title,exact:true})}).first();
  await card.waitFor();return card;
}
async function clip(p){
  const card=await clipCard(p,'Field Clock');await card.hover();
  await card.locator('button[data-action="resume"]').click();
  const v=p.locator('video:visible');await v.waitFor();
  await p.waitForFunction(()=>{const v=document.querySelector('video');return v&&v.readyState>=2&&v.currentTime>0;});
  return v;
}
async function sample(v){return v.evaluate(el=>{const c=document.createElement('canvas');c.width=c.height=1;const x=c.getContext('2d');x.drawImage(el,0,0,1,1);return {t:el.currentTime,duration:el.duration,frames:el.getVideoPlaybackQuality().totalVideoFrames,rgb:[...x.getImageData(0,0,1,1).data].slice(0,3)};});}
async function seekAndStop(p,v){const initial=await sample(v);assert(initial.rgb[0]>190&&initial.rgb[2]<50&&initial.t<30);assert(Math.abs(initial.duration-420)<2);await p.mouse.move(700,500);const s=p.locator('input.osdPositionSlider:visible').first();await s.waitFor();const r=await s.boundingBox();await p.mouse.click(r.x+r.width*.36,r.y+r.height/2);console.error('seek',Math.round((await sample(v)).t));
 await p.waitForFunction(()=>document.querySelector('video')?.currentTime>100);const first=await sample(v);await p.waitForTimeout(2200);const last=await sample(v);assert(first.t>=100&&last.t<205&&last.t>first.t+1&&last.frames>first.frames&&last.rgb[2]>190&&last.rgb[0]<50);await p.goBack();await v.waitFor({state:'hidden'});return last.t;}
async function deny(b,user,id){const p=await login(b,user);const api=client(p);await api('POST','/Users/AuthenticateByName',user);const status=await api('GET','/Videos/'+id+'/stream?static=true',undefined,[403,404],true);await p.context().close();return status;}
function browserResume(frame,stop){
  assert(Math.abs(frame.t-stop)<9&&frame.rgb[2]>190&&frame.frames>0);
}
function phoneResume(first,next,stop,mark=()=>{}){
  mark('resume clock');assert(Math.abs(first.t-stop)<9&&next.t>first.t+1,'not resumed at the phone stop time');
  mark('resume decode');assert(next.frames>first.frames&&next.rgb[2]>190&&next.rgb[0]<55);
}
module.exports={login,clipCard,clip,sample,seekAndStop,deny,browserResume,phoneResume};
