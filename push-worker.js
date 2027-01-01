// study note 알림 서버 (Cloudflare Workers). 전체를 복사해 Worker 코드에 붙여넣으세요.
// KV 네임스페이스를 STORE라는 이름으로 연결해야 합니다. 비밀 키는 처음 실행할 때 스스로 만들어 KV에 저장합니다.
const PROJECT = 'study-doc-18689';
const SITES = ['https://study-note.kro.kr', 'https://www.study-note.kro.kr', 'https://hgyul-hub.github.io'];   // 이 주소의 앱만 사용 가능
const WAIT = 4000;   // 상대가 바로 읽는지 기다리는 시간(ms)
const JWKS = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

const enc = s => new TextEncoder().encode(s);
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const json = s => JSON.parse(new TextDecoder().decode(unb64(s)));

async function keys(env){
  let k = await env.STORE.get('vapid', 'json');
  if (!k) {
    const p = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, true, ['sign', 'verify']);
    k = {pub:b64(await crypto.subtle.exportKey('raw', p.publicKey)), priv:await crypto.subtle.exportKey('jwk', p.privateKey)};
    await env.STORE.put('vapid', JSON.stringify(k));
  }
  return k;
}

// Firebase 로그인 토큰을 확인하고 사용자 id를 돌려줌
async function whoami(token){
  try {
    const [h, p, s] = token.split('.'), head = json(h), c = json(p), now = Date.now() / 1000;
    if (head.alg !== 'RS256' || c.aud !== PROJECT || c.iss !== 'https://securetoken.google.com/' + PROJECT || !(c.exp > now) || !c.sub) return null;
    const set = await (await fetch(JWKS, {cf:{cacheTtl:3600, cacheEverything:true}})).json();
    const jwk = set.keys.find(k => k.kid === head.kid); if (!jwk) return null;
    const alg = {name:'RSASSA-PKCS1-v1_5', hash:'SHA-256'};
    const key = await crypto.subtle.importKey('jwk', jwk, alg, false, ['verify']);
    return await crypto.subtle.verify(alg, key, unb64(s), enc(h + '.' + p)) ? c.sub : null;
  } catch (e) { return null; }
}

const fire = (path, token) => fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/rooms/${path}`, {headers:{Authorization:'Bearer ' + token}});

// 애플 푸시 서버 주소만 허용
function okEndpoint(u){
  try { const x = new URL(u); return x.protocol === 'https:' && x.hostname.endsWith('.push.apple.com') && u.length < 1000; } catch (e) { return false; }
}

// 내용 없는 알림 신호만 보냄. 표시 문구는 sw.js에 있음
async function push(endpoint, k){
  const alg = {name:'ECDSA', namedCurve:'P-256', hash:'SHA-256'};
  const body = b64(enc(JSON.stringify({typ:'JWT', alg:'ES256'}))) + '.' + b64(enc(JSON.stringify({aud:new URL(endpoint).origin, exp:Math.floor(Date.now() / 1000) + 43200, sub:SITES[0]})));
  const key = await crypto.subtle.importKey('jwk', k.priv, alg, false, ['sign']);
  const jwt = body + '.' + b64(await crypto.subtle.sign(alg, key, enc(body)));
  return fetch(endpoint, {method:'POST', headers:{Authorization:`vapid t=${jwt}, k=${k.pub}`, TTL:'86400', Urgency:'high'}});
}

async function handle(req, env, ctx){
  const path = new URL(req.url).pathname;
  if (req.method === 'GET') {
    if (!env.STORE) return [500, 'KV 연결이 없어요. Bindings에서 STORE라는 이름으로 KV를 연결해 주세요.'];
    const k = await keys(env);
    return path === '/key' ? [200, k.pub] : [200, '알림 서버 준비 완료'];
  }
  if (req.method !== 'POST') return [405, 'no'];
  const token = (req.headers.get('Authorization') || '').replace(/^Bearer /, '');
  const uid = await whoami(token); if (!uid) return [401, 'login'];
  const q = await req.json().catch(() => ({}));

  if (path === '/sub') {
    if (!okEndpoint(q.endpoint)) return [400, 'endpoint'];
    const old = await env.STORE.get('sub:' + uid, 'json') || [];
    await env.STORE.put('sub:' + uid, JSON.stringify([q.endpoint, ...old.filter(x => x !== q.endpoint)].slice(0, 5)));
    return [200, 'ok'];
  }
  if (path === '/notify') {
    if (!/^[A-Za-z0-9]{8,20}$/.test(q.room || '')) return [400, 'room'];
    // 보낸 사람의 권한으로 방을 조회: 방 멤버가 아니면 Firebase 규칙이 거부함
    const load = async () => { const r = await fire(q.room, token); return r.ok ? (await r.json()).fields : null; };
    const room = await load();
    const members = (room?.members?.arrayValue?.values || []).map(v => v.stringValue);
    if (!members.includes(uid)) return [403, 'room'];
    if (!q.msg) return [200, String(await send(env, members.filter(x => x !== uid)))];   // 예전 버전 앱
    if (!/^[A-Za-z0-9]{20}$/.test(q.msg)) return [400, 'msg'];
    // 잠깐 기다렸다가, 그 사이 채팅방에서 읽은 사람에게는 알림을 보내지 않음
    ctx.waitUntil((async () => {
      const r = await fire(q.room + '/messages/' + q.msg, token); if (!r.ok) return;
      const f = (await r.json()).fields; if (f?.uid?.stringValue !== uid) return;
      const at = Date.parse(f.createdAt.timestampValue);
      await new Promise(ok => setTimeout(ok, WAIT));
      const seen = (await load())?.seenAt?.mapValue?.fields || {};
      await send(env, members.filter(x => x !== uid && !(Date.parse(seen[x]?.timestampValue) >= at)));
    })().catch(e => console.log(e.stack)));
    return [200, 'ok'];
  }
  return [404, 'no'];
}

async function send(env, to){
    const k = await keys(env); let sent = 0;
    for (const m of to) {
      const list = await env.STORE.get('sub:' + m, 'json') || [];
      const res = await Promise.all(list.map(e => push(e, k).then(x => x.status, () => 0)));
      sent += res.filter(s => s >= 200 && s < 300).length;
      res.forEach(s => { if (s >= 300) console.log('push status', s); });
      const live = list.filter((e, i) => res[i] !== 404 && res[i] !== 410);   // 꺼진 알림은 정리
      if (live.length !== list.length) await env.STORE.put('sub:' + m, JSON.stringify(live));
    }
    return sent;
}

export default {
  async fetch(req, env, ctx){
    const headers = {'Access-Control-Allow-Origin':SITES.includes(req.headers.get('Origin')) ? req.headers.get('Origin') : SITES[0], Vary:'Origin', 'Access-Control-Allow-Headers':'Authorization, Content-Type', 'Access-Control-Allow-Methods':'GET, POST', 'Access-Control-Max-Age':'86400', 'Content-Type':'text/plain; charset=utf-8'};
    if (req.method === 'OPTIONS') return new Response(null, {status:204, headers});
    try { const [status, text] = await handle(req, env, ctx); return new Response(text, {status, headers}); }
    catch (e) { console.log(e.stack); return new Response('error', {status:500, headers}); }
  }
};
