'use strict';
const {origin}=require('../journey_core/routes.cjs');
module.exports=Object.freeze({native:origin('donetick-native'),tasks:origin('donetick'),metrics:origin('prometheus')});
