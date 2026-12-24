'use strict';
const {origin}=require('../journey_core/routes.cjs');
const profiles=require('../journey_core/profiles.json');
const cases=require('../journey_core/repeat.cjs').readers();
// The private gateway may refresh at 60 seconds. Stop before it can rotate.
const edge=Object.freeze({name:'_p0v3_edge',lifetime:900,readSeconds:50});
function cookiePolicy(app,profile='integrated-sso'){
  if(!Object.hasOwn(cases,app))throw Error('unknown reader');
  return profile==='integrated-sso'?edge:null;
}
const behaviors=Object.fromEntries(Object.entries(cases).flatMap(([app,c])=>[[c.setup,[app,c.effect]],[c.read,[app,'read']]]));
function plan(profile,id,requestedRoute){
  if(!Object.hasOwn(profiles,profile)||!Object.hasOwn(behaviors,id))throw Error('unknown plan');
  const [app,effect]=behaviors[id];
  const policy=profiles[profile],route=policy.readers[cases[app].read];
  if(!route)throw Error('unsupported entry');
  if(requestedRoute!==undefined&&requestedRoute!==route)throw Error('unsupported route');
  if(['live-repeat','installed-direct'].includes(profile)&&effect!=='read')throw Error('fixture action refused');
  if(profile==='installed-direct'&&process.env.PW_JOURNEY_SITE!=='scoped-arpa')throw Error('private assignment site required');
  if(profile!=='live-repeat'&&route!=='private')throw Error('unsupported route');
  const spec=require(`../journeys/${app}/journey.json`);
  if(policy.auth==='direct'&&!spec.direct)throw Error('unsupported entry');
  const labels=policy.auth==='direct'?spec.direct.labels:spec.clients.web.labels;
  if(labels?.length!==1)throw Error('unreviewed reader authority');
  return Object.freeze({id,app,effect,profile,route,origin:origin(labels[0])});
}
function disposablePlans(profile,app){
  if(profile==='live-repeat')throw Error('live execution disabled');
  if(!['small-direct','integrated-sso'].includes(profile)||!Object.hasOwn(cases,app))throw Error('unknown case');
  return [plan(profile,cases[app].setup),plan(profile,cases[app].read)];
}
module.exports={plan,disposablePlans,cases,cookiePolicy};
