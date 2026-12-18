'use strict';
// Private PLANKA Community 2.2.1 extension. Bind provisioned native IDs
// transactionally after the stock migration and seed; never consult token mail.
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const {randomBytes} = require('node:crypto');
const PROJECT_LEAD = false;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const issuer = 'https://auth.p0.home.arpa/realms/p0v3';
const disposableNotice = 'Disposable browser test site.\n';

async function initializeDisposableBoard(db, notice) {
 // A physical-site commission may initialize an empty fixture instance, but
 // it never accepts terms on a user's behalf, opens a session, or creates a board.
 if (notice !== disposableNotice) throw Error('Invalid disposable board notice');
 const [current, ...other] = await db('internal_config').select('id','is_initialized').forUpdate();
 if (other.length || Number(current?.id) !== 1 || current.is_initialized !== false ||
     await db('session').first('id') || await db('project').first('id'))
   throw Error('Board is not a fresh uninitialized fixture');
 const changed = await db('internal_config').where({id:1,is_initialized:false}).update({is_initialized:true});
 if (changed !== 1) throw Error('Board initialization did not affect one native row');
}
function validate(bindings){
 const {owner,people}=bindings;
 const fields=(v,keys)=>v && typeof v==='object' && !Array.isArray(v) && Object.keys(v).sort().join(',')===keys;
 const operatorMode=PROJECT_LEAD && fields(bindings,'owner,people,profile') && bindings.profile==='operator-only-v1';
 const names=['boardeditor','boardviewer','boardoutsider']; if(PROJECT_LEAD) names.push('boardlead');
 const email=operatorMode ? /^[a-z][a-z0-9]{3,19}@p0\.invalid$/ : /^[a-z0-9][a-z0-9._+-]*@p0\.invalid$/;
 if(!(operatorMode || fields(bindings,'owner,people')) || !fields(owner,'email,subject') ||
    typeof owner.subject!=='string' || !uuid.test(owner.subject) || typeof owner.email!=='string' || !email.test(owner.email) ||
    !Array.isArray(people) || !(operatorMode ? people.length===0 : (people.length===names.length || (!PROJECT_LEAD && people.length===0))) ||
    people.some(p=>!fields(p,'subject,username') || typeof p.subject!=='string' || !uuid.test(p.subject) || !names.includes(p.username) || owner.email===p.username+'@p0.invalid') ||
    new Set([owner.subject,...people.map(p=>p.subject)]).size!==people.length+1 ||
    new Set(people.map(p=>p.username)).size!==people.length) throw Error('commissioned board roster invalid');
 return {owner,people:people.map(p=>({...p,role:PROJECT_LEAD && p.username==='boardlead'?'projectOwner':'boardUser'})),operatorMode};
}
async function main(){
 const {owner,people,operatorMode}=validate(JSON.parse(fs.readFileSync('/run/secrets/planka-oidc-subjects.json','utf8')));
 const bcrypt = require('/app/node_modules/bcrypt');
 const knex = require('/app/node_modules/knex');
 execFileSync('/usr/local/bin/node',['db/init.js'],{cwd:'/app',stdio:'inherit'});
 const config=require('/app/db/knexfile');
 const target=new URL(config.connection.connectionString);
 if(target.protocol!=='postgresql:' || target.hostname!=='postgres' || target.port!=='5432' || target.pathname!=='/planka' ||
    target.search!=='?sslmode=verify-full' || target.hash || config.searchPath ||
    ![undefined,null,true].includes(config.connection.ssl) &&
      !(typeof config.connection.ssl==='object' && config.connection.ssl!==null &&
        Object.keys(config.connection.ssl).every(key=>key==='rejectUnauthorized') && config.connection.ssl.rejectUnauthorized!==false))
   throw Error('Invalid board database TLS configuration');
 const db=knex({client:config.client,connection:config.connection});
 try{await db.transaction(async t=>{
   const accounts=t('user_account');
   const admin=await accounts.clone().where({email:owner.email,role:'admin',is_deactivated:false}).first('id');
   if(!admin) throw Error('missing board administrator');
   await t.schema.createTable('p0_board_subject',tbl=>{
     tbl.text('issuer').notNullable();tbl.uuid('subject').notNullable();
     tbl.bigInteger('user_id').notNullable().unique().references('id').inTable('user_account').onDelete('CASCADE');
     tbl.text('role').notNullable();tbl.primary(['issuer','subject']);
   });
   await t('p0_board_subject').insert({issuer,subject:owner.subject,user_id:admin.id,role:'admin'});
   for(const {subject,username,role:expectedRole} of people){
     const password=await bcrypt.hash(randomBytes(32).toString('hex'),10);
     const [{id,role}]=await accounts.clone().insert({email:username+'@p0.invalid',username,name:username,
       password,role:expectedRole,is_deactivated:false,created_at:new Date(),
       subscribe_to_own_cards:false,subscribe_to_card_when_commenting:true,turn_off_recent_card_highlighting:false,
       enable_favorites_by_default:true,default_editor_mode:'wysiwyg',default_home_view:'groupedProjects',default_projects_order:'byDefault'}).returning(['id','role']);
     if(role!==expectedRole) throw Error('unexpected board role');
     await t('p0_board_subject').insert({issuer,subject,user_id:id,role});
   }
   if (PROJECT_LEAD && !operatorMode) await initializeDisposableBoard(t, fs.readFileSync('/app/terms/custom/en-US.md','utf8'));
 });}finally{await db.destroy();}
}
module.exports={validate,initializeDisposableBoard};
if(require.main===module) main().catch(()=>{console.error('Commissioned board roster setup failed');process.exitCode=1;});
