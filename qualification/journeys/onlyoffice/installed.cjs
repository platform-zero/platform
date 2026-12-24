'use strict';
require('../seafile/installed.cjs').main(process.argv[2],true).catch(()=>{
  const stages=new Map(require('../../full_stack/failure-steps.json').onlyoffice);
  require('../../full_stack/client-stage.cjs').markClient('onlyoffice',stages.get(require('./web.cjs').stage()));
  process.exitCode=1;
});
