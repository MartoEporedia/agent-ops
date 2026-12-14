'use strict';
// Stable CommonJS entry point. Importing the SDK does not start a sender.
const {historyPoints,webSnapshot,assess}=require('../brief/model');
const {summarize}=require('./assessment');
const {prepare,publish}=require('./sync');

module.exports=Object.freeze({
  apiVersion:1,historyPoints,webSnapshot,assess,summarize,prepare,publish
});
