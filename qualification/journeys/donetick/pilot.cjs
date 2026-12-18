'use strict';
const {readTask}=require('./readback.cjs');
module.exports=Object.freeze({
  ...require('../../journey_core/repeat.cjs').definition(__dirname),
  validate({task,expected}){
    if(!Number.isSafeInteger(task?.id)||task.id<=0||typeof task.title!=='string'||!task.title||
       !Number.isSafeInteger(expected?.member)||expected.member<=0||!Number.isFinite(expected.dueMs))throw Error('missing assignment witness');
    return {task:{id:task.id,title:task.title},expected:{member:expected.member,dueMs:expected.dueMs}};
  },
  async prepare(browser,plan,mark){
    const direct=plan.profile==='small-direct';
    const driver=require('./web.cjs').journey({site:plan.origin,direct,sso:direct?null:require('./sso.cjs')});
    try{return await driver.prepareReadback(browser);}
    finally{
      const names=require('../../full_stack/failure-steps.json').donetick;
      mark(names.find(([label])=>label===driver.stage)?.[1]??'native-login');
    }
  },
  async observe(page,plan,{task,expected},mark){mark('task');await readTask(page,plan.origin,task,expected);},
  allow({task},method,u){
    if(method!=='GET'&&method!=='HEAD')return false;
    const p=u.pathname;
    return (!u.search&&['/config.js',`/chores/${task.id}`,`/api/v1/chores/${task.id}`,
      `/api/v1/chores/${task.id}/details`,'/api/v1/users/profile'].includes(p))||
      /^\/(?:assets|locales|icons|fonts)\//.test(p)||/^\/(?:favicon\.ico|manifest\.json)$/.test(p);
  },
});
