// I02 private second stage. Only core/decode.py accepts untrusted wire bytes.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const deps = process.env.EW_DEPS || fileURLToPath(new URL('../../deps/',import.meta.url));
const require = createRequire(import.meta.url);
const Ajv2020 = require(path.join(deps,'js/node_modules/ajv/dist/2020.js')).default;
const registry = JSON.parse(readFileSync(new URL('../contracts/v1/index.json',import.meta.url)));
const {$defs,ports} = registry;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
class Rejection extends Error {}
const fail = (reason='INCOMPATIBLE') => { throw new Rejection(reason); };
const ajv = new Ajv2020({strict:true,ownProperties:true,useDefaults:false,
  coerceTypes:false,removeAdditional:false,inlineRefs:false});

function validPath(value) {
  return value.normalize('NFC')===value && value.split('/').every(s => s &&
    !/[\\:*?"<>|\x00-\x1f]|[. ]$/u.test(s) &&
    !/^(?:aux|con|prn|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/iu.test(s));
}
ajv.addFormat('relative-path',validPath);
ajv.addFormat('utc',s=>{
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(s)) return false;
  const date = new Date(s);
  return Number.isFinite(+date) && date.toISOString().slice(0,19)===s.slice(0,19);
});
ajv.addSchema({$defs},'urn:ew:core');
const validators = new Map();
function check(kind,value) {
  if (!Object.hasOwn($defs,kind)) fail();
  if (!validators.has(kind))
    validators.set(kind,ajv.compile({$ref:'urn:ew:core#/$defs/'+kind}));
  if (!validators.get(kind)(value)) fail();
}

function checkRefs(root, request) {
  // A request names an identity once. Results may share an immutable object
  // across records (e.g. T001 licenses), but never disagree on its digest.
  const seen = new Map();
  function visit(value, siblings) {
    if (!value || typeof value!=='object') return;
    if (Array.isArray(value)) {
      const ids = new Set();
      for (const item of value) visit(item,ids);
      return;
    }
    if (value.kind && value.key && value.version && value.digest) {
      const id=[value.kind,value.key,value.version].join('/');
      if (siblings?.has(id) || (seen.has(id) && (request || seen.get(id)!==value.digest)))
        fail('CONFLICT');
      siblings?.add(id);
      seen.set(id,value.digest);
    }
    for (const child of Object.values(value)) visit(child);
  }
  visit(root);
}

function checkPatch(files) {
  const paths = new Set();
  let total=0;
  for (const file of files) {
    const key=file.path.toUpperCase();
    if(paths.has(key)) fail('CONFLICT');
    paths.add(key);
    if((file.action==='CREATE')!==(file.before===null)) fail();
    const b=Buffer.from(file.bytesB64,'base64');
    total+=b.length;
    if (total>2*1024*1024 || b.length!==file.length ||
        b.toString('base64')!==file.bytesB64 || digest(b)!==file.sha256 || b.includes(0)) fail();
    try { new TextDecoder('utf-8',{fatal:true}).decode(b); }
    catch { fail(); }
  }
}

const workflowActions = new Set(['runWorkflow','I24','route','audit','design','readiness',
  'implement','integrate','verify','resume','stop','authorize','grant','revoke','plan']);
const technicalActions = {
  DIAGNOSE:['Origin','FirstFailure','Environment'], LOOKUP:['Incident'],
  PUBLIC_QUERY:['Query'], TRIAL:['Hypothesis','Route','Observation'],
  CONSULT:['Hypothesis','Observation'], REPLY:['Handoff'], CONSUME:['Handoff'],
  CLOSE:['Handoff'], VERIFY_FIX:['Handoff','Observation'],
  KNOWLEDGE_WRITE:['Lesson'], PROMOTE:['Lesson'], REPORT:['Sufficiency']
};
function checkRequest(x) {
  if ((x.card==='PLAN')!==(x.attempt===0)) fail();
  const {payload,action}=x;
  if (x.grantRef===null && ['WRITE','IMPLEMENT','INTEGRATE','DISPATCH','PUBLIC_QUERY',
    'TRIAL','KNOWLEDGE_WRITE','PROMOTE','TRANSMIT','PUBLISH','RELEASE',
    'PREPARESANDBOX','RESERVEANDDISPATCH','BINDHOSTRUN','I18','I19','I20'].includes(action.toUpperCase())) fail();
  const kinds=technicalActions[action];
  if (Object.keys(payload).length===0) {
    if (action==='runWorkflow'||action==='I24') fail();
    // The consuming controller resolves referenced records and checks their
    // phase against the trusted event log before any effect.
    if (kinds && !x.inputs.some(r=>kinds.includes(r.kind))) fail();
    return;
  }
  if (workflowActions.has(action)||workflowActions.has(action.toLowerCase())) {
    check('UserRequest',payload);
  } else if (['routeGoal','I06'].includes(action)) {
    check('Intent',payload);
  } else {
    const port=ports[action]??Object.values(ports).find(p=>p.action===action);
    const allowed = {Incident:['Origin','FirstFailure','Environment'],Research:['Query','Source'],
      Experiment:['Hypothesis','Route','Observation'],Resolution:['Handoff'],
      BlockReport:['Sufficiency'],LessonRecord:['Lesson']};
    const {kind,...body}=payload;
    if (!(kinds??allowed[port?.kind])?.includes(kind)) fail();
    // Inputs cannot stand in for issued incident records.
    if (action==='LOOKUP') fail();
    check(kind,body);
    if (kind==='Handoff') {
      if (body.nextAttempt<=body.priorAttempt) fail();
      if (action==='REPLY' && body.consumptionRef!==null) fail();
      if (['CONSUME','CLOSE'].includes(action) && body.consumptionRef===null) fail();
    }
  }
}

function checkResponse(x,kind) {
  if (!Object.values(ports).some(p=>p.kind===kind)) fail();
  check('Response',x);
  if(x.status==='OK'){
    check(kind,x.result);
    if(kind==='Permit'&&!x.result.allowed) fail();
  } else if(x.result!==null || !x.reasons.length) fail();
}

export function validateChecked(bytes,expected,kind) {
  if(!Buffer.isBuffer(bytes)||bytes.length>4194304||digest(bytes)!==expected) fail();
  const x=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
  if(kind.startsWith('Response.')) checkResponse(x,kind.slice(9));
  else {
    if(kind==='Response') fail();
    check(kind,x);
    if(kind==='Envelope') checkRequest(x);
    if(kind==='PatchProposal') checkPatch(x.files);
    if(kind==='WorkNote'){
      if(Object.hasOwn(x,'payload')===Object.hasOwn(x,'payloadRef')) fail();
      if(x.payloadRef){
        if(x.payloadRef.kind!==x.type) fail();
      } else check(x.type,x.payload);
    }
  }
  checkRefs(x,['Envelope','WorkNote','PatchProposal'].includes(kind));
  return x;
}

if (process.argv[1]===fileURLToPath(import.meta.url)) {
  try {
    const chunks=[];
    let size=0;
    for await (const b of process.stdin) {
      size+=b.length;
      if(size>4194304) fail();
      chunks.push(b);
    }
    const [, , expected,kind]=process.argv;
    validateChecked(Buffer.concat(chunks),expected,kind);
    process.stdout.write(expected);
  } catch (err) {
    const denied=err instanceof Rejection;
    process.stderr.write(denied?err.message:'UNAVAILABLE');
    process.exitCode=denied?2:4;
  }
}
