'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {completionDigest}=require('../../qualification/journeys/donetick/readback.cjs');

// Same timestamps and IDs as the independent PostgreSQL test in test_trial.py.
const task={title:'Water basil 123456abcd',id:42};
const before={id:task.id,name:task.title,assignedTo:7,frequencyType:'daily',nextDueDate:'2027-01-15T08:00:00Z'};
const after={...before,nextDueDate:'2027-01-16T08:00:00Z'};
const history={id:1,choreId:42,status:1,assignedTo:7,completedBy:7,dueDate:before.nextDueDate,
               performedAt:'2027-01-15T08:00:30.123456Z'};
const pin='cc1de630221a71c25b96f1c5560fe96ef37884759c925983d53429d5c531b81d';

test('owner history binds the record and preserves database timestamp precision',()=>{
  const digest=fields=>completionDigest(task,before,after,{...history,...fields},'taskdoer');
  assert.equal(digest({}),pin);
  assert.equal(digest({performedAt:'2027-01-15T19:00:30.123456+11:00'}),pin);
  assert.notEqual(digest({performedAt:'2027-01-15T08:00:30.123457Z'}),pin);
  assert.notEqual(digest({id:2}),pin);
  for(const bad of [{status:2},{choreId:43},{completedBy:8},{assignedTo:8},{id:0},{id:true},
                    {dueDate:after.nextDueDate},{performedAt:null},{performedAt:'2027-01-15T08:00:30.1234567Z'}]){
    assert.throws(()=>digest(bad));
  }
  for(const bad of [{id:43},{name:'Water basil 123456abce'},{assignedTo:8},{frequencyType:'weekly'},{nextDueDate:before.nextDueDate}]){
    assert.throws(()=>completionDigest(task,before,{...after,...bad},history,'taskdoer'));
  }
  assert.throws(()=>completionDigest(task,before,after,history,'visitor'));
});
