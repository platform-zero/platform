'use strict';
const assert=require('node:assert/strict');
function nextAssignment(before){
  assert.equal(before.frequencyType,'daily');
  const dueMs=Date.parse(before.nextDueDate)+86400000;
  assert(Number.isFinite(dueMs)&&Number.isSafeInteger(before.assignedTo)&&before.assignedTo>0);
  return Object.freeze({member:before.assignedTo,dueMs});
}
function verifyAssignment(row,expected){
  assert(Number.isSafeInteger(expected.member)&&expected.member>0&&Number.isFinite(expected.dueMs));
  assert.equal(row.assignedTo,expected.member);assert.equal(Date.parse(row.nextDueDate),expected.dueMs);
}
// Observe the ordinary client's authenticated detail request; never inject a token.
async function readTask(page,origin,task,expected){
  assert(Number.isSafeInteger(task.id)&&task.id>0&&typeof task.title==='string'&&task.title.length>0);
  const path='/chores/'+task.id;
  const [response]=await Promise.all([page.waitForResponse(r=>{
    const u=new URL(r.url());return u.origin===origin&&r.request().method()==='GET'&&
      [path,path+'/details'].some(p=>u.pathname==='/api/v1'+p);
  }),page.goto(origin+path)]);
  assert.equal(response.status(),200);const {res:row}=await response.json();assert.equal(row.name,task.title);
  await page.getByText(task.title,{exact:true}).first().waitFor();
  if(expected)verifyAssignment(row,expected);
  return row;
}
module.exports={readTask,nextAssignment,verifyAssignment};
