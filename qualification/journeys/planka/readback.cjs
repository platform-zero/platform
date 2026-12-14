'use strict';
const assert=require('node:assert/strict');
const app=require('../../journey_core/routes.cjs').origin('planka');
function boardList(page,id){
  assert(/^\d+$/.test(id));
  return page.locator(`[data-rbd-draggable-id="list:${id}"]`);
}
async function readCard(reader,{boardId,listId,cardId,title,comment}){
  assert([boardId,listId,cardId].every(id=>/^\d+$/.test(id)));
  const page=reader.p;
  await page.goto(app+'/boards/'+boardId);
  const inDest=boardList(page,listId).getByText(title,{exact:true});
  await inDest.click();await page.waitForURL(app+'/cards/'+cardId);
  await page.getByText(comment,{exact:true}).waitFor();
  const result=await reader.api('/cards/'+cardId);
  assert([200,201].includes(result.status));assert.equal(result.item.listId,listId);
}
module.exports={boardList,readCard};
