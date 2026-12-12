'use strict';
const steps = require("./failure-steps.json");
// Only opted-in failing Web clients return a catalog index. Never encode an error or URL.
module.exports = function failureExit(journey, stage) {
  if (process.env.PW_FULL_FAILURE_STEP !== journey || !Object.hasOwn(steps, journey)) return 1;
  const index = steps[journey].findIndex(([name]) => name === stage);
  return index >= 0 && index < 24 ? 40 + index : 1;
};
