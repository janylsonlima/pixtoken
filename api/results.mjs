import { createHash, timingSafeEqual } from 'node:crypto';

const stages = new Set(['home','token','limit','options','review','generated','manage','history',
  'terminal','identification','entry','confirm','processing','paid','survey','done']);
const statuses = new Set(['em andamento','concluido','encerrado']);
const idFormat = /^[0-9a-f]{32}$/;
const keyFormat = /^[0-9a-f]{64}$/;
const codeFormat = /^[0-9]{6}$/;
const timestamps = ['bankAt','terminalAt','paidAt','surveyAt','endedAt'];
const counts = ['wrong','retries','checks','review','idErrors','canceledPayments'];
const authorizationStages = new Set(['generated','terminal','identification','entry','confirm','processing','paid','survey','done']);
const maxRequestBytes = 192_000;
const susInstrument = 'sus-br-2022';
const count = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const hash = value => createHash('sha256').update(value).digest('hex');
const reply = (status, data) => Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const invalid = () => reply(400,{error:'Dados inválidos.'});
const forbidden = () => reply(403,{error:'Acesso negado.'});
const unavailable = () => reply(503,{error:'Serviço temporariamente indisponível.'});

function readConfig(value, allowEmpty = false) {
  if (!value || !count(value.limit,99_999_999)) return null;
  const {limit,minutes,uses} = value;
  if (!(allowEmpty && minutes === 0) && ![30,120,1440].includes(minutes)) return null;
  if (!(allowEmpty && uses === 0) && ![1,3,5].includes(uses)) return null;
  return {limit,minutes,uses};
}

function readRecord(value) {
  if (!value || typeof value.id !== 'string' || !idFormat.test(value.id) ||
      typeof value.name !== 'string' || !value.name.trim() || value.name.length > 60 ||
      !statuses.has(value.status) || !stages.has(value.stage) ||
      typeof value.token !== 'string' || !codeFormat.test(value.token)) return null;
  const {id,name,status,stage,token,startedAt,updatedAt,page,answers,archived,trail,instrument} = value;
  if (instrument !== undefined && instrument !== susInstrument) return null;
  const isSus = instrument === susInstrument;
  const itemCount = isSus ? 10 : 4;
  if (!Number.isSafeInteger(startedAt) || startedAt < 1 || !Number.isSafeInteger(updatedAt) ||
      updatedAt < startedAt || updatedAt > Date.now() + 86_400_000) return null;
  const goodTime = t => Number.isSafeInteger(t) && t >= startedAt && t <= updatedAt;
  const record = {id,name,status,stage,token,startedAt,updatedAt,page};
  for (const key of timestamps) {
    if (value[key] !== null && !goodTime(value[key])) return null;
    record[key] = value[key];
  }
  for (const key of counts) {
    if (!count(value[key],100_000)) return null;
    record[key] = value[key];
  }
  if (!count(page,isSus ? itemCount-1 : itemCount) || !Array.isArray(answers) ||
      answers.length !== (isSus ? itemCount : itemCount+1)) return null;
  const ratings = answers.slice(0,itemCount);
  if (!ratings.every(a => a === null || count(a,5) && a > 0) ||
      !isSus && (typeof answers[4] !== 'string' || answers[4].length > 1200)) return null;
  if ((status === 'em andamento') !== (record.endedAt === null) ||
      status === 'concluido' && (stage !== 'done' || timestamps.some(key => record[key] === null) || ratings.includes(null) || isSus && page !== itemCount-1)) return null;
  const config = readConfig(value.config,true);
  if (!config || typeof value.config.amount !== 'string' || value.config.amount.length > 22) return null;
  function readAuthorization(auth) {
    const config = readConfig(auth);
    if (!config || config.limit === 0 || typeof auth.code !== 'string' || !codeFormat.test(auth.code) ||
        !count(auth.spent,config.limit) || !count(auth.used,config.uses) ||
        !goodTime(auth.createdAt) || typeof auth.canceled !== 'boolean') return null;
    return {...config,code:auth.code,spent:auth.spent,used:auth.used,createdAt:auth.createdAt,canceled:auth.canceled};
  }
  const authorization = value.authorization === null ? null : readAuthorization(value.authorization);
  if (!authorization && (value.authorization !== null || authorizationStages.has(stage))) return null;
  if (!Array.isArray(archived) || archived.length > 100 ||
      !Array.isArray(trail) || trail.length === 0 || trail.length > 1500) return null;
  const past = archived.map(readAuthorization);
  if (past.includes(null) || trail.some(step => !step || !stages.has(step.stage) || !goodTime(step.at))) return null;
  return {...record,...(isSus ? {instrument} : {}),answers,config:{...config,amount:value.config.amount},authorization,
    archived:past,trail:trail.map(({stage,at})=>({stage,at}))};
}

function supabase(path, key, options = {}) {
  const base = process.env.SUPABASE_URL;
  if (!base || !key) throw new Error('Missing Supabase configuration');
  return fetch(new URL(path,base),{
    ...options,
    signal:AbortSignal.timeout(7000),
    headers:{apikey:key,...options.headers}
  });
}

const auth = (path,options) => supabase('/auth/v1/'+path,process.env.SUPABASE_PUBLISHABLE_KEY,options);
const database = (params,options = {}) => {
  const query = new URLSearchParams(params);
  const key = process.env.SUPABASE_SECRET_KEY;
  const headers = {'Content-Type':'application/json',...options.headers};
  if (key?.startsWith('eyJ')) headers.Authorization = 'Bearer '+key;
  return supabase('/rest/v1/pix_token_results?'+query,key,{...options,headers});
};

async function login(body) {
  const {email,password} = body;
  if (typeof email !== 'string' || email.length > 254 || !email.includes('@') ||
      typeof password !== 'string' || !password || password.length > 256) return invalid();
  const replyFromAuth = await auth('token?grant_type=password',{
    method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})
  });
  if (replyFromAuth.status === 429) return reply(429,{error:'Aguarde alguns instantes antes de tentar novamente.'});
  if (replyFromAuth.status >= 500) return unavailable();
  if (!replyFromAuth.ok) return forbidden();
  const session = await replyFromAuth.json();
  if (!process.env.PIX_TOKEN_ADMIN_USER_ID || session.user?.id !== process.env.PIX_TOKEN_ADMIN_USER_ID) return forbidden();
  return reply(200,{accessToken:session.access_token});
}

async function list(request, url) {
  const header = request.headers.get('Authorization') || '';
  if (!/^Bearer [A-Za-z0-9_.-]{20,8192}$/.test(header)) return reply(401,{error:'Entre novamente para ver os resultados.'});
  const response = await auth('user',{headers:{Authorization:header}});
  if (response.status === 429 || response.status >= 500) return unavailable();
  if (!response.ok) return reply(401,{error:'Sua sessão expirou. Entre novamente.'});
  const {id} = await response.json();
  if (!process.env.PIX_TOKEN_ADMIN_USER_ID || id !== process.env.PIX_TOKEN_ADMIN_USER_ID) return forbidden();
  const after = url.searchParams.get('after');
  if (after !== null && !idFormat.test(after)) return invalid();
  const instrument = url.searchParams.get('instrument');
  if (instrument !== null && instrument !== susInstrument) return invalid();
  const params = {select:'id,record',order:'id.asc',limit:'200',
    'record->>instrument':instrument === susInstrument ? 'eq.'+susInstrument : 'is.null'};
  if (after) params.id = 'gt.'+after;
  const rows = await database(params);
  if (!rows.ok) return unavailable();
  const data = await rows.json();
  return reply(200,{records:data.map(row=>row.record), next:data.length === 200 ? data.at(-1).id : null});
}

async function save(body) {
  const record = readRecord(body.record);
  if (!record || typeof body.writeKey !== 'string' || !keyFormat.test(body.writeKey)) return invalid();
  const writeHash = hash(body.writeKey);
  const filter = {id:'eq.'+record.id,select:'record,write_token_hash,updated_at'};
  // Compare the stored timestamp in the write filter so a concurrent save cannot overwrite a newer result.
  for (let attempt = 0; attempt < 3; attempt++) {
    const response = await database(filter);
    if (!response.ok) return unavailable();
    const [existing] = await response.json();
    if (!existing) {
      const inserted = await database({on_conflict:'id',select:'id'},{
        method:'POST',headers:{Prefer:'resolution=ignore-duplicates,return=representation'},
        body:JSON.stringify({id:record.id,record,write_token_hash:writeHash})
      });
      if (!inserted.ok) return unavailable();
      if ((await inserted.json()).length) return reply(200,{saved:true});
      continue;
    }
    const storedHash = existing.write_token_hash;
    if (typeof storedHash !== 'string' || !keyFormat.test(storedHash) ||
        !timingSafeEqual(Buffer.from(storedHash,'hex'),Buffer.from(writeHash,'hex'))) return forbidden();
    if (existing.record.instrument !== record.instrument) return invalid();
    if (existing.record.updatedAt >= record.updatedAt || existing.record.status !== 'em andamento') {
      return reply(200,{saved:true});
    }
    const updated = await database({
      id:filter.id,write_token_hash:'eq.'+writeHash,
      'record->>updatedAt':'eq.'+existing.record.updatedAt,select:'id'
    },{
      method:'PATCH',headers:{Prefer:'return=representation'},
      body:JSON.stringify({record,updated_at:new Date().toISOString()})
    });
    if (!updated.ok) return unavailable();
    if ((await updated.json()).length) return reply(200,{saved:true});
  }
  return reply(409,{error:'O registro está sendo atualizado. Tente novamente.'});
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    try {
      if (request.method === 'GET') return await list(request,url);
      if (request.method !== 'POST') return reply(405,{error:'Método indisponível.'});
      if (!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json') ||
          Number(request.headers.get('Content-Length')) > maxRequestBytes) return invalid();
      const text = await request.text();
      if (Buffer.byteLength(text) > maxRequestBytes) return invalid();
      let body;
      try { body = JSON.parse(text); } catch { return invalid(); }
      if (!body || typeof body !== 'object') return invalid();
      if (body.action === 'login') return await login(body);
      if (body.action === 'save') return await save(body);
      return invalid();
    } catch {
      return unavailable();
    }
  }
};
