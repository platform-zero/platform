'use strict';
// Phase body for the existing v2 boundary. No CLI, case admission, native API,
// receiver for sessions, or producer of receipts. Inputs are private v2 custody.
const fs=require('node:fs'), path=require('node:path');
const {createHash,randomBytes}=require('node:crypto');
const {need,fresh}=require('./guest_multi_origin.cjs');
const {wire,requireStockHandlers}=require('./guest_firefly_wire.cjs');
const {CORE,issuer,login,session}=require('./guest_firefly_login.cjs');
const roles=['holder','outsider'];
const uuid=x=>typeof x==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(x);
const id=x=>Number.isSafeInteger(x) && x>0;
const keys=(o,names)=>o && typeof o==='object' && !Array.isArray(o) && Object.keys(o).length===names.length && names.every(k=>Object.hasOwn(o,k));
// Same sorted compact ASCII record + newline as qualified-runner.save. Private
// sourcePin must arrive independently from the controller, never from this UI.
const canonical=x=>Array.isArray(x)?x.map(canonical):x!==null && typeof x==='object'?
    Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])])):x;
const pin=x=>createHash('sha256').update(JSON.stringify(canonical(x))+'\n').digest('hex');
// projectRoster consumes ONLY the v2 host's original commissioned source projection:
// full policy bytes/hash, nonsecret realm rows, and the retained users-init ACK.
// It is not a guest call and cannot derive a native ID from a name or SSO response.
function projectRoster(site,policy,policySha256,realmPeople,ack) {
    need(Buffer.isBuffer(policy) && policy.length<=49152 && createHash('sha256').update(policy).digest('hex')===policySha256);
    const [kind,owner,ownerEmail,notice,mail,holder,outsider,...text]=policy.toString('utf8').split('\n');
    need(ownerEmail==='owner-email='+owner?.slice('owner-login='.length)+'@p0.invalid' && text.some(s=>s.trim()) &&
        text.every(s=>! /^(?:wiki-|seafile-|finance-|P0-COMMISSION-|owner-mail=)/.test(s)));
    need(kind==='P0-COMMISSION-FINANCE-V1' && mail==='owner-mail=private-delivery' &&
        ['qbittorrent=accept-notice','qbittorrent=not-accepted'].includes(notice)); // observe; never choose consent
    function field(line,prefix) {need(line?.startsWith(prefix));return line.slice(prefix.length);}
    need(ack?.issuer===issuer && ack.ownerRole==='owner' && keys(ack.financePeople,roles) && realmPeople.length===3);
    const p={site,policySha256,generation:ack.generation,
        operator:{subject:ack.ownerSub,login:field(owner,'owner-login='),user:ack.ownerId,administration:ack.ownerGroupId},people:{}};
    need(realmPeople.filter(u=>u.id===p.operator.subject && u.username===p.operator.login).length===1);
    for(const [r,line] of [['holder',holder],['outsider',outsider]]) {
        const a=ack.financePeople[r], login=field(line,'finance-'+r+'=');
        const matches=realmPeople.filter(u=>u.id===a.subject && u.username===login && u.email===login+'@p0.home.arpa' &&
            u.groups?.length===1 && u.groups[0]==='/finance-web' && u.emailVerified===false &&
            u.requiredActions?.length===2 && ['UPDATE_PASSWORD','CONFIGURE_TOTP'].every(x=>u.requiredActions.includes(x)));
        need(matches.length===1); p.people[r]={subject:a.subject,user:a.user,administration:a.administration,login};
    }
    actorBinding(p); return p;
}
function actorBinding(p) {
    need(keys(p,['site','policySha256','generation','operator','people']) && uuid(p.site) && keys(p.people,roles) &&
        /^[a-f0-9]{64}$/.test(p.policySha256) && /^q-[a-f0-9]{12}$/.test(p.generation));
    const rows=[p.operator,...roles.map(r=>p.people[r])];
    for(const a of rows) need(keys(a,['subject','login','user','administration']) && uuid(a.subject) &&
        /^[a-z][a-z0-9]{2,23}$/.test(a.login) && id(a.user) && id(a.administration));
    for(const key of ['subject','login','user','administration']) need(new Set(rows.map(a=>a[key])).size===3);
    return pin(['firefly-private-v1',p.site,p.policySha256,p.generation,issuer,...rows.map(a=>[a.subject,a.login,a.user,a.administration])]);
}
function names(n) {
    need(typeof n==='string' && /^[a-f0-9]{24}$/.test(n));
    return {holder:'Private wallet '+n,outsider:'Separate wallet '+n,expense:'Grocery expense '+n,merchant:'Local grocer '+n};
}
function validateOriginal(p,o,sourcePin) {
    need(keys(o,['binding','nonce','wallets','withdrawal']) && pin(o)===sourcePin && o.binding===actorBinding(p) &&
        keys(o.wallets,roles) && id(o.withdrawal)); names(o.nonce);
    for(const role of roles) {
        const w=o.wallets[role], a=p.people[role];
        need(keys(w,['id','subject','user','administration']) && id(w.id) && w.subject===a.subject &&
            w.user===a.user && w.administration===a.administration);
    }
    need(o.wallets.holder.id!==o.wallets.outsider.id);
}
// Use the existing case's protected controller directory. A stale/uncertain
// phase claim is terminal, even if the process died between intent and click.
function installIntents(root,binding,nonce) {
    const {O_RDONLY,O_DIRECTORY,O_NOFOLLOW,O_CREAT,O_EXCL,O_WRONLY}=fs.constants;
    need(path.isAbsolute(root) && fs.realpathSync(root)===root && /^[a-f0-9]{64}$/.test(binding)); names(nonce);
    const fd=fs.openSync(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    try {
        const st=fs.fstatSync(fd); need(st.uid===process.getuid() && (st.mode&0o7777)===0o700);
        function write(name,data) {
            const f=fs.openSync(`/proc/self/fd/${fd}/firefly-${name}.intent`,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0o600);
            try { fs.writeFileSync(f,JSON.stringify(data)+'\n'); fs.fsyncSync(f); } finally {fs.closeSync(f);}
            fs.fsyncSync(fd);
        }
        write('first-use',{binding,nonce});
        return {spend(role,action,detail=null) {
            need(roles.includes(role) && (['temporary-login','change-password','enroll-totp','redeem-mail','wallet'].includes(action) ||
                role==='holder' && action==='withdrawal'));
            write(role+'-'+action,{binding,nonce,role,action,detail});
        },close:()=>fs.closeSync(fd)};
    } catch(e) {fs.closeSync(fd);throw e;}
}
const detail=(kind,idValue)=>{need(['accounts','transactions'].includes(kind) && id(idValue));return `${CORE}/${kind}/show/${idValue}`;};
async function doc(page,url,status=[200]) {
    const r=await page.goto(url,{waitUntil:'domcontentloaded'});
    need(r && status.includes(r.status()) && r.url()===url && page.url()===url && !r.request().redirectedFrom() &&
        (await r.headerValue('content-type'))?.split(';')[0]==='text/html');
}
const visible=(p,s)=>p.getByText(s,{exact:true}).first().waitFor({state:'visible'});
function observedId(url,kind) {
    const n=Number(url.split('/').pop()); need(detail(kind,n)===url); return n;
}
async function firstWallet(page,role,person,label,spend,arm,allowDetail) {
    // A genuine NewUserController bank account, NOT importer consent or local
    // registration. This one account is also the holder's funded source wallet.
    need(roles.includes(role) && id(person.user) && id(person.administration) && uuid(person.subject));
    await page.goto(CORE+'/'); need(page.url()===CORE+'/new-user');
    const bank=page.locator('input[name=bank_name]'), amount=page.locator('input[name=bank_balance]');
    const opening=role==='holder'?'100.00':'50.00';
    await bank.fill(label); await amount.fill(opening);
    const form=page.locator('form#store[method=post]');
    need(new URL(await form.getAttribute('action'),page.url()).href===CORE+'/new-user/submit');
    const currency=form.locator('input[type=hidden][name=amount_currency_id_bank_balance]');
    await form.locator('#currency_dropdown_bank_balance').click();
    const euro=form.locator('a.currency-option[data-name=bank_balance][data-currency=EUR]');
    need(await euro.count()===1); const value=await euro.getAttribute('data-id'); need(/^[1-9]\d*$/.test(value));
    await euro.click(); await page.locator('select[name=language]').selectOption('en_US');
    need(await currency.inputValue()===value && await bank.inputValue()===label && await amount.inputValue()===opening);
    const intent={subject:person.subject,administration:person.administration,label,opening,currency:'EUR',currencyId:value};
    spend(role,'wallet',intent); await arm(role,'wallet',intent);
    await page.locator('input[type=submit][name=submit]').click(); await page.waitForURL(CORE+'/');
    await doc(page,CORE+'/accounts/asset');
    const link=page.getByRole('link',{name:label,exact:true}); need(await link.count()===1);
    const account=observedId(new URL(await link.getAttribute('href'),page.url()).href,'accounts');
    allowDetail('accounts',account); await link.click(); need(page.url()===detail('accounts',account)); await doc(page,detail('accounts',account));
    await visible(page,label); await visible(page,'€'+opening);
    return {id:account,subject:person.subject,user:person.user,administration:person.administration};
}
async function expense(page,w,n,spend,arm) {
    await doc(page,CORE+'/transactions/create/withdrawal');
    const source=page.locator('#source_0[role=combobox]'), dest=page.locator('#dest_0[role=combobox]');
    await page.locator('#description_0').fill(n.expense);
    await source.fill(''); await source.pressSequentially(n.holder);
    const menu=await source.getAttribute('aria-controls'); need(/^ac-menu-[0-9]+$/.test(menu));
    await page.locator('#'+menu).getByText(n.holder,{exact:true}).click();
    await dest.pressSequentially(n.merchant); await page.locator('#amount_0').fill('12.34');
    const date=new Date().toISOString().slice(0,10)+'T12:00'; await page.locator('#date_0').fill(date);
    for (const field of ['returnButton','rulesButton','webhooksButton']) await page.locator('#'+field).uncheck();
    need(await source.inputValue()===n.holder && await dest.inputValue()===n.merchant &&
        await page.locator('#description_0').inputValue()===n.expense && await page.locator('#amount_0').inputValue()==='12.34' &&
        await page.locator('#date_0').inputValue()===date);
    const intent={wallet:w,source:n.holder,merchant:n.merchant,expense:n.expense,currency:'EUR',amount:'12.34',date};
    spend('holder','withdrawal',intent); await arm('holder','withdrawal',intent);
    await page.getByRole('button',{name:'Submit',exact:true}).click();
    await page.waitForURL(/^https:\/\/firefly\.p0\.home\.arpa\/transactions\/show\/[1-9]\d*\?transaction_group_id=[1-9]\d*&message=created$/);
    const url=new URL(page.url()), group=observedId(url.origin+url.pathname,'transactions');
    need(url.searchParams.get('transaction_group_id')===String(group));return group;
}
async function ownWallet(page,idValue,name,balance) {
    await doc(page,detail('accounts',idValue)); await visible(page,name); await visible(page,'€'+balance);
}
async function denied(page,url,privateText) {
    // Stock 404 uses layout.v3.blank, not an account-navigation sidebar.
    // Known-existing private ID + exact product denial + own-wallet bracket;
    // an anonymous redirect or generic edge error must never count.
    await doc(page,url,[404]); const body=await page.locator('body').innerText();
    need(privateText.every(s=>!body.includes(s)));
    await visible(page,'Firefly III - 404 Page not found');
    await visible(page,'Firefly III cannot find this page.');
}
async function readOriginal(holder,other,p,o,sourcePin) {
    validateOriginal(p,o,sourcePin); const n=names(o.nonce);
    const wallet=detail('accounts',o.wallets.holder.id), tx=detail('transactions',o.withdrawal);
    await doc(holder,tx); for(const text of [n.expense,n.holder,n.merchant,'-€12.34']) await visible(holder,text);
    await ownWallet(holder,o.wallets.holder.id,n.holder,'87.66'); await visible(holder,n.expense);
    await ownWallet(other,o.wallets.outsider.id,n.outsider,'50.00');
    for(const url of [wallet,tx]) await denied(other,url,[n.holder,n.expense,n.merchant,'87.66','12.34']);
    await ownWallet(other,o.wallets.outsider.id,n.outsider,'50.00');
    await denied(holder,detail('accounts',o.wallets.outsider.id),[n.outsider]);
    await ownWallet(holder,o.wallets.holder.id,n.holder,'87.66');
}
// The outer v2 owner supplies its admitted browser + private custody only.
// Stock submit arming needs reviewed method/path/body; the wire stays closed.
async function financePhase({phase,projection:p,browser,custody,root,original,sourcePin}) {
    const first=phase==='install', binding=actorBinding(p); let journal; const gates={};
    const arm=(role,action,intent)=> {
        if(action==='wallet') return gates[role].armWallet(intent);
        return requireStockHandlers(); // no credential substitution for a refused stock write
    };
    need(browser && custody);
    if(first) {
        need(original==null && sourcePin==null);
        requireStockHandlers(); // no identity or wallet effects before wire provenance
    }
    else {need(['reboot','restore'].includes(phase) && root==null); validateOriginal(p,original,sourcePin);}
    const nonce=first?randomBytes(12).toString('hex'):original.nonce, n=names(nonce);
    if(first) journal=installIntents(root,binding,nonce);
    try {
        const spend=journal?.spend, auth=new URL(issuer).origin;
        const paths=first?[]:[...roles.map(r=>'/accounts/show/'+original.wallets[r].id),'/transactions/show/'+original.withdrawal];
        const actor=(role,fn)=>{
            const gate=gates[role]=wire(phase,paths);
            return fresh(browser,[CORE,auth],auth,gate.policy,async page=>{
                const channel={...custody,armForm:(r,url)=>{need(r===role);gate.armForm(url);},
                    verificationLink:async r=>{need(first && r===role);const url=await custody.verificationLink(r);gate.armLink(url);return url;}};
                await login(page,role,p.people[role],phase,channel,spend);
                const result=await fn(page);gate.done();return result;
            });
        };
        return await actor('holder',h=>actor('outsider',async other=>{
            let o=original;
            if(first) {
                const wallets={}; const learn=(kind,value)=>Object.values(gates).forEach(g=>g.allowDetail(detail(kind,value)));
                // No unbounded detail wildcard on INSTALL: both contexts may read
                // the exact original account links for the bilateral denial checks.
                for(const [role,page] of [['holder',h],['outsider',other]])
                    wallets[role]=await firstWallet(page,role,p.people[role],n[role],spend,arm,learn);
                need(wallets.holder.id!==wallets.outsider.id);
                o={binding,nonce,wallets,withdrawal:await expense(h,wallets.holder,n,spend,arm)};
                learn('transactions',o.withdrawal);
            }
            await readOriginal(h,other,p,o,first?pin(o):sourcePin);
            await session(other,p.people.outsider); await session(h,p.people.holder);
            return o; // Private source oracle for the outer v2 owner. Not a receipt.
        }));
    } catch {
        // Playwright diagnostics can contain callback URLs and form values.
        // Never forward them as a phase failure, and never repeat an uncertain action.
        throw Error('firefly-phase-incomplete-no-replay');
    } finally {journal?.close();}
}
module.exports={financePhase,projectRoster,actorBinding,validateOriginal,installIntents,firstWallet,expense,readOriginal,names,pin,detail};
