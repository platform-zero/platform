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
  assert.equal(response.status(),200);const {res:row}=await response.json();
  assert.equal(row.id,task.id);assert.equal(row.name,task.title);
  await page.getByText(task.title,{exact:true}).first().waitFor();
  if(expected)verifyAssignment(row,expected);
  return row;
}
// Compare the owner's independent history response with PostgreSQL on every
// cold trial. Keep PostgreSQL's microseconds; Date.parse alone rounds them away.
function instant(value){
  assert.equal(typeof value,'string');
  const parts=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,6}))?(?:Z|[+-]\d\d:\d\d)$/.exec(value);
  assert(parts,'invalid task timestamp');
  const us=Math.floor(Date.parse(value)/1000)*1e6+Number((parts[1]||'').padEnd(6,'0'));
  assert(Number.isSafeInteger(us)&&us>0);
  return us;
}
function completionDigest(task,before,after,history,assignee){
  assert.match(task.title,/^Water basil [0-9a-f]{10}$/);
  assert.equal(assignee,'taskdoer');
  for(const id of [task.id,history.id,before.assignedTo])assert(Number.isSafeInteger(id)&&id>0);
  for(const detail of [before,after]){
    assert.equal(detail.id,task.id);assert.equal(detail.name,task.title);
  }
  assert.equal(history.choreId,task.id);assert.equal(history.status,1);
  assert.equal(history.completedBy,before.assignedTo);assert.equal(history.assignedTo,before.assignedTo);
  assert.equal(after.assignedTo,before.assignedTo);
  assert.equal(before.frequencyType,'daily');assert.equal(after.frequencyType,'daily');
  const due=instant(before.nextDueDate),next=instant(after.nextDueDate);
  assert.equal(instant(history.dueDate),due);assert.equal(next-due,86400e6);
  const row=[task.title,task.id,history.id,history.completedBy,assignee,due,next,instant(history.performedAt)];
  return require('node:crypto').createHash('sha256').update(JSON.stringify(row)).digest('hex');
}
module.exports={readTask,nextAssignment,verifyAssignment,completionDigest};
