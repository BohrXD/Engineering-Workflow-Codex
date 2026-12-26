import {createHash} from 'node:crypto';

export function need(condition, code) {
  if (!condition) throw Object.assign(new Error(code), {code});
}

export function sha(buffer) {
  need(buffer instanceof Uint8Array, 'BYTES');
  return createHash('sha256').update(buffer).digest('hex');
}

function quote(text) {
  need(text.isWellFormed(), 'UTF8');
  return JSON.stringify(text);
}

// Match core.decode.canonical even for integer-looking keys and non-BMP names.
// JSON.stringify on a rebuilt object would reorder indexed properties numerically.
function encode(value, depth) {
  need(depth<=512, 'DEPTH');
  if (typeof value==='string') return quote(value);
  if (value===null || typeof value==='boolean' || Number.isSafeInteger(value)) return JSON.stringify(value);
  need(typeof value==='object', 'JSON');
  const keys=Object.keys(value);
  if (Array.isArray(value)) {
    need(keys.length===value.length && keys.every((key,i)=>key===String(i)), 'JSON');
    return '['+value.map(item=>encode(item,depth+1)).join(',')+']';
  }
  need(Object.getPrototypeOf(value)===Object.prototype && Reflect.ownKeys(value).length===keys.length,'JSON');
  keys.sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));
  return '{'+keys.map(key=>quote(key)+':'+encode(value[key],depth+1)).join(',')+'}';
}

export const canonical = value => Buffer.from(encode(value,0)+'\n','utf8');
export const digest = value => sha(canonical(value));

// Node 24 exposes the original numeric spelling. Validate it before projection.
// Counting key tokens also catches an escaped alias overwritten by JSON.parse.
export function parseJSON(buffer,maxBytes=4<<20) {
  need(buffer instanceof Uint8Array && Number.isSafeInteger(maxBytes) && buffer.length<=maxBytes,'SIZE');
  try {
    const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buffer);
    let count=0;
    const result=JSON.parse(text,(_,v,context)=>{
      if (typeof v==='number') need(Number.isSafeInteger(v) && /^-?\d+$/.test(context.source),'NUMBER');
      if (v!==null && typeof v==='object' && !Array.isArray(v)) count+=Object.keys(v).length;
      return v;
    });
    for (const match of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) if (match[1]) --count;
    need(count===0,'DUPLICATE');
    encode(result,0);
    return result;
  } catch (e) {
    if (e instanceof SyntaxError || e instanceof RangeError || e instanceof TypeError) need(false,'JSON');
    throw e;
  }
}
