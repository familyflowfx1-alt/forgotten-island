// Forgotten Island account server: guests, Sign in with Google, sessions, names, saved progress, deletion, bans.
// Runs inside one Cloudflare Durable Object, so requests that change data never run through each other.
// sql(query, ...values) returns an array of rows. Everything secret comes from env and never leaves this file.
const MIN = 60e3, HOUR = 60 * MIN, DAY = 24 * HOUR;
export const LIFE = { access: HOUR, refresh: 60 * DAY, flow: 10 * MIN };
const ENC = new TextEncoder(), DEC = new TextDecoder();
const hex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => crypto.subtle.digest('SHA-256', ENC.encode(s));
const hash = async s => hex(await sha(s));
const same = (a, b) => { a = String(a); b = String(b); let d = a.length ^ b.length; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1)); return d === 0; };
const esc = s => String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
class No extends Error { constructor(code, status = 400, more) { super(code); this.code = code; this.status = status; this.more = more; } }

const NAME = /^[A-Za-z0-9_]{3,16}$/, SAVE = /^(acc|w3\.[abc]|on\.[^\u0000-\u001f]{1,24})$/;
const TAKEN = ['admin', 'administrator', 'moderator', 'support', 'system', 'server', 'google', 'official', 'forgottenisland'];
const MAXSAVE = 1500000, MAXSAVES = 12;

export class Accounts {
  constructor(sql, env, tools = {}) {
    this.sql = sql; this.env = env; this.fetch = tools.fetch || ((...a) => fetch(...a)); this.now = tools.now || (() => Date.now());
    this.hits = new Map(); this.keys = null; this.keysTill = 0; this.cleaned = 0;
    for (const q of [
      `CREATE TABLE IF NOT EXISTS acct(id TEXT PRIMARY KEY, pkey TEXT NOT NULL, name TEXT NOT NULL, lname TEXT NOT NULL UNIQUE, named INTEGER NOT NULL DEFAULT 0,
        gsub TEXT UNIQUE, pgs TEXT UNIQUE, made INTEGER NOT NULL, last INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'ok', ban TEXT, clan TEXT, look TEXT, stats TEXT, ach TEXT)`,
      `CREATE TABLE IF NOT EXISTS sess(h TEXT PRIMARY KEY, prev TEXT, prevtill INTEGER, acct TEXT NOT NULL UNIQUE, ah TEXT NOT NULL, atill INTEGER NOT NULL, till INTEGER NOT NULL, dev TEXT, made INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS gone(h TEXT PRIMARY KEY, why TEXT NOT NULL, t INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS flow(state TEXT PRIMARY KEY, vh TEXT NOT NULL, mode TEXT NOT NULL, acct TEXT, nonce TEXT NOT NULL, pkce TEXT NOT NULL, till INTEGER NOT NULL, sub TEXT, code TEXT, tries INTEGER NOT NULL DEFAULT 0)`,
      `CREATE TABLE IF NOT EXISTS save(acct TEXT NOT NULL, k TEXT NOT NULL, rev INTEGER NOT NULL, age INTEGER NOT NULL DEFAULT 0, t INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(acct,k))`,
      `CREATE TABLE IF NOT EXISTS log(t INTEGER NOT NULL, acct TEXT, what TEXT NOT NULL)`]) sql(q);
  }
  get google() { return [this.env.GOOGLE_CLIENT_ID, this.env.GOOGLE_CLIENT_SECRET].every(v => /[a-z0-9]/i.test(v || '')); } // a dash typed while setting up is no key
  one(q, ...v) { return this.sql(q, ...v)[0]; }
  log(acct, what) { this.sql('INSERT INTO log VALUES(?,?,?)', this.now(), acct, what); }
  limit(key, n, ms) { // at most n in ms
    const t = this.now(); if (this.hits.size > 20000) this.hits.clear();
    const l = (this.hits.get(key) || []).filter(x => t - x < ms); if (l.length >= n) throw new No('slow', 429); l.push(t); this.hits.set(key, l);
  }
  clean() {
    const t = this.now(); if (t - this.cleaned < HOUR) return; this.cleaned = t;
    this.sql('DELETE FROM flow WHERE till<?', t); this.sql('DELETE FROM sess WHERE till<?', t); this.sql('DELETE FROM gone WHERE t<?', t - 60 * DAY); this.sql('DELETE FROM log WHERE t<?', t - 90 * DAY);
  }

  // ---- web entry
  async handle(req, ip = '') {
    const u = new URL(req.url), p = u.pathname;
    try {
      this.clean();
      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
      if (u.protocol !== 'https:' && u.hostname !== 'localhost') throw new No('https', 403);
      this.limit('ip ' + ip, 240, MIN);
      if (req.method === 'GET') return await this.page(p, u, ip);
      if (req.method !== 'POST') throw new No('method', 405);
      if (p === '/delete/go') return await this.webDelete(req);
      const text = await req.text(); if (text.length > MAXSAVE + 20000) throw new No('big', 413);
      let o; try { o = JSON.parse(text || '{}'); } catch (e) { throw new No('json'); } if (!o || typeof o !== 'object' || Array.isArray(o)) throw new No('json');
      const f = Object.hasOwn(API, p) && API[p]; if (!f) throw new No('nothing', 404);
      return json(await f.call(this, o, { req, ip, origin: u.origin }));
    } catch (e) {
      if (e instanceof No) return json({ e: e.code, ...e.more }, e.status);
      console.error('server error', e?.message); return json({ e: 'server' }, 500);
    }
  }

  // ---- sessions: a short key for requests and a long one to renew it; only fingerprints of both are stored
  async open(a, dev) {
    if (a.status === 'banned') throw new No('banned', 403, { why: a.ban || '' });
    const access = rnd(32), refresh = rnd(32), hr = await hash(refresh), ha = await hash(access); // no waiting from here on, so two sign-ins at once cannot cross
    const old = this.one('SELECT * FROM sess WHERE acct=?', a.id), t = this.now(); if (!this.one('SELECT id FROM acct WHERE id=?', a.id)) throw new No('session', 401);
    if (old) { this.close(old, 'other'); }
    this.sql('INSERT INTO sess(h,acct,ah,atill,till,dev,made) VALUES(?,?,?,?,?,?,?)', hr, a.id, ha, t + LIFE.access, t + LIFE.refresh, String(dev || '').slice(0, 40), t);
    this.sql('UPDATE acct SET last=? WHERE id=?', t, a.id); this.log(a.id, old ? 'signed in, older session ended' : 'signed in');
    return { access, refresh, life: LIFE.access, me: this.me(this.one('SELECT * FROM acct WHERE id=?', a.id)), key: a.pkey, saves: this.list(a.id) };
  }
  close(s, why) { const t = this.now(); for (const h of [s.h, s.ah, s.prev]) if (h) this.sql('INSERT OR REPLACE INTO gone VALUES(?,?,?)', h, why, t); this.sql('DELETE FROM sess WHERE h=?', s.h); }
  async who(req) { // the account behind a request, or a refusal
    const m = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.get('authorization') || ''); if (!m) throw new No('session', 401);
    const h = await hash(m[1]), s = this.one('SELECT * FROM sess WHERE ah=?', h);
    if (!s) { const g = this.one('SELECT why FROM gone WHERE h=?', h); throw new No(g ? g.why : 'session', 401); }
    if (s.atill <= this.now()) throw new No('expired', 401);
    const a = this.one('SELECT * FROM acct WHERE id=?', s.acct); if (!a) throw new No('session', 401);
    if (a.status === 'banned') { this.close(s, 'banned'); throw new No('banned', 403, { why: a.ban || '' }); }
    a.sess = s; return a;
  }
  me(a) { return { id: a.id, name: a.name, named: a.named, google: !!a.gsub, play: !!a.pgs, made: a.made, last: a.last, clan: a.clan || '', look: JSON.parse(a.look || 'null'), stats: JSON.parse(a.stats || 'null'), ach: JSON.parse(a.ach || '[]') }; }
  list(id) { return this.sql('SELECT k,rev,age,t FROM save WHERE acct=?', id); }

  // ---- accounts
  freeName(want) { const w = String(want || '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 11); for (let i = 0; i < 50; i++) { const n = (w.length > 2 ? w : 'Survivor') + (1000 + crypto.getRandomValues(new Uint32Array(1))[0] % 9000); if (!this.one('SELECT id FROM acct WHERE lname=?', n.toLowerCase())) return n; } return 'S' + rnd(6); }
  create(want, claim, sub) {
    // The number and secret this phone already used on game servers are kept when nobody else has them, so characters carry over.
    let id = claim?.id, key = claim?.key; if (!/^FI-[0-9A-F]{8}$/.test(id || '') || !/^[0-9a-f]{24}$/.test(key || '') || this.one('SELECT id FROM acct WHERE id=?', id)) { do id = 'FI-' + rnd(4).toUpperCase(); while (this.one('SELECT id FROM acct WHERE id=?', id)); key = rnd(12); }
    const n = this.freeName(want), t = this.now(); this.sql('INSERT INTO acct(id,pkey,name,lname,gsub,made,last) VALUES(?,?,?,?,?,?,?)', id, key, n, n.toLowerCase(), sub || null, t, t); this.log(id, sub ? 'created with Google' : 'created as guest');
    return this.one('SELECT * FROM acct WHERE id=?', id);
  }
  wipe(id, why) { const s = this.one('SELECT * FROM sess WHERE acct=?', id); if (s) this.close(s, 'deleted'); for (const q of ['DELETE FROM save WHERE acct=?', 'DELETE FROM flow WHERE acct=?', 'DELETE FROM log WHERE acct=?', 'DELETE FROM acct WHERE id=?']) this.sql(q, id); this.log(null, why); }

  // ---- Google: the answer comes to this server, straight from Google, and is checked before anything is believed
  async certs(kid) {
    if (!this.keys || this.keysTill < this.now() || !this.keys.some(k => k.kid === kid)) {
      this.limit('certs', 20, MIN); const r = await this.fetch('https://www.googleapis.com/oauth2/v3/certs'); if (!r.ok) throw new No('google', 502);
      this.keys = (await r.json()).keys || []; this.keysTill = this.now() + HOUR;
    }
    return this.keys.find(k => k.kid === kid && k.kty === 'RSA');
  }
  async idToken(tok, nonce) {
    const p = String(tok || '').split('.'); if (p.length !== 3) throw new No('token', 401);
    let h, c, sig; try { h = JSON.parse(DEC.decode(unb64u(p[0]))); c = JSON.parse(DEC.decode(unb64u(p[1]))); sig = unb64u(p[2]); } catch (e) { throw new No('token', 401); }
    if (h.alg !== 'RS256') throw new No('token', 401);
    const jwk = await this.certs(h.kid); if (!jwk) throw new No('token', 401);
    const k = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, sig, ENC.encode(p[0] + '.' + p[1]))) throw new No('token', 401);
    const t = this.now() / 1000;
    if (c.iss !== 'https://accounts.google.com' && c.iss !== 'accounts.google.com') throw new No('token', 401);
    if (c.aud !== this.env.GOOGLE_CLIENT_ID || c.azp && c.azp !== this.env.GOOGLE_CLIENT_ID) throw new No('token', 401);
    if (!(c.exp > t) || c.iat > t + 300) throw new No('token', 401);
    if (!nonce || !same(c.nonce || '', nonce)) throw new No('token', 401);
    if (typeof c.sub !== 'string' || !c.sub || c.sub.length > 255) throw new No('token', 401);
    return c.sub; // only this number is kept: no email, no real name, no picture
  }
  async begin(mode, vh, acct) { const state = rnd(24); this.sql('INSERT INTO flow(state,vh,mode,acct,nonce,pkce,till) VALUES(?,?,?,?,?,?,?)', state, vh, mode, acct || null, rnd(16), rnd(32), this.now() + LIFE.flow); return state; }
  async toGoogle(state, origin) {
    const f = this.one('SELECT * FROM flow WHERE state=?', String(state || '')); if (!f || f.till < this.now() || f.sub) throw new No('flow', 410);
    const q = new URLSearchParams({ client_id: this.env.GOOGLE_CLIENT_ID, redirect_uri: origin + '/google/back', response_type: 'code', scope: 'openid', state: f.state, nonce: f.nonce, code_challenge: b64u(await sha(f.pkce)), code_challenge_method: 'S256', prompt: 'select_account' });
    return new Response(null, { status: 302, headers: { ...SAFE, location: 'https://accounts.google.com/o/oauth2/v2/auth?' + q } });
  }
  async back(u, ip) {
    this.limit('back ' + ip, 20, MIN);
    const f = this.one('SELECT * FROM flow WHERE state=?', u.searchParams.get('state') || ''); if (!f || f.till < this.now() || f.sub) return html('This sign-in is over', '<p>It took too long or was used already. Go back to the game and try again.</p>', 410);
    if (!u.searchParams.get('code')) { this.sql('DELETE FROM flow WHERE state=?', f.state); return html('Not signed in', '<p>You stopped the sign-in. Nothing changed. You can go back to the game.</p>', 200); }
    let sub; try {
      const r = await this.fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ code: u.searchParams.get('code'), client_id: this.env.GOOGLE_CLIENT_ID, client_secret: this.env.GOOGLE_CLIENT_SECRET, redirect_uri: u.origin + '/google/back', grant_type: 'authorization_code', code_verifier: f.pkce }).toString() });
      if (!r.ok) throw new No('google', 502); sub = await this.idToken((await r.json()).id_token, f.nonce);
    } catch (e) { this.sql('DELETE FROM flow WHERE state=?', f.state); this.log(null, 'Google sign-in refused: ' + (e.code || 'error')); return html('Google sign-in did not work', '<p>Google did not confirm this sign-in. Go back to the game and try again.</p>', 401); }
    // two answers at once: only the first counts
    const now = this.one('SELECT sub FROM flow WHERE state=?', f.state); if (!now || now.sub) return html('This sign-in is over', '<p>Go back to the game and try again.</p>', 410);
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0'); this.sql('UPDATE flow SET sub=?,code=? WHERE state=?', sub, code, f.state);
    if (f.mode === 'delete') {
      const a = this.one('SELECT * FROM acct WHERE gsub=?', sub); if (!a) { this.sql('DELETE FROM flow WHERE state=?', f.state); return html('No game account', '<p>This Google account has no Forgotten Island account, so there is nothing to delete.</p>'); }
      return html('Delete your account?', `<p>Player <b>${esc(a.name)}</b> (${esc(a.id)}) and all saved progress will be gone for good.</p><form method="post" action="/delete/go"><input type="hidden" name="state" value="${f.state}"><input type="hidden" name="code" value="${code}"><button class="bad">Delete for ever</button></form>`);
    }
    return html('Your code', `<p class="code">${code.slice(0, 3)} ${code.slice(3)}</p><p>Go back to Forgotten Island and type this code there.</p><p>Only type it in the game on your own phone. If somebody sent you a link to this page, close it and give the code to nobody: with it they would get into your account.</p>`);
  }
  async webDelete(req) {
    const o = new URLSearchParams((await req.text()).slice(0, 400)), f = this.one("SELECT * FROM flow WHERE state=? AND mode='delete'", o.get('state') || '');
    if (!f || f.till < this.now() || !f.sub || !same(f.code, o.get('code') || '')) return html('This page is over', '<p>Start again from the delete page.</p>', 410);
    this.sql('DELETE FROM flow WHERE state=?', f.state); const a = this.one('SELECT id FROM acct WHERE gsub=?', f.sub); if (a) this.wipe(a.id, 'account deleted on the web'); return html('Deleted', '<p>Your account and all saved progress are gone.</p>');
  }
  async page(p, u, ip) {
    if (p === '/') return json({ ok: 1, game: 'Forgotten Island', google: this.google, play: false, contact: !!this.env.CONTACT_EMAIL });
    if (p === '/google/go') { if (!this.google) throw new No('nogoogle', 503); return this.toGoogle(u.searchParams.get('f'), u.origin); }
    if (p === '/google/back') return this.back(u, ip);
    if (p === '/privacy') return html('Privacy policy', PRIVACY(this.env));
    if (p === '/terms') return html('Terms of service', TERMS(this.env));
    if (p === '/delete') return html('Delete your account', `<p>In the game: Account, then Delete account.</p>` + (this.google ? `<p>Without the game, for accounts linked to Google:</p><p><a class="b" href="/delete/start">Sign in with Google to delete</a></p>` : '') + `<p>Guest accounts exist only with the phone they were made on. Delete them in the game${this.env.CONTACT_EMAIL ? `, or write to ${esc(this.env.CONTACT_EMAIL)} with your player ID` : ''}.</p><p>All saved progress, your name and the link to Google are removed at once.</p>`);
    if (p === '/delete/start') { if (!this.google) throw new No('nogoogle', 503); this.limit('flow ' + ip, 12, 10 * MIN); return this.toGoogle(await this.begin('delete', '-'), u.origin); }
    throw new No('nothing', 404);
  }
}

const API = {
  async '/guest'(o, c) { // a guest account; the same phone gets its own guest back with its number and secret
    this.limit('new ' + c.ip, 10, HOUR); const have = this.one('SELECT * FROM acct WHERE id=?', String(o.id || ''));
    if (have && same(have.pkey, o.key || '')) { if (have.gsub) throw new No('needgoogle', 403); return this.open(have, o.dev); }
    return this.open(this.create(o.name, { id: o.id, key: o.key }), o.dev);
  },
  async '/google/start'(o, c) {
    if (!this.google) throw new No('nogoogle', 503); this.limit('flow ' + c.ip, 12, 10 * MIN); if (!/^[0-9a-f]{64}$/.test(o.vh || '')) throw new No('json');
    const a = o.link ? await this.who(c.req) : null; if (a?.gsub) throw new No('linked', 409);
    const f = await this.begin(a ? 'link' : 'login', o.vh, a?.id); return { flow: f, url: c.origin + '/google/go?f=' + f, till: LIFE.flow };
  },
  async '/google/finish'(o, c) { // only the phone that started the sign-in, with the code its owner saw
    this.limit('fin ' + c.ip, 30, 10 * MIN); const vh = await hash(String(o.v || '')), signed = o.link ? await this.who(c.req) : null, f = this.one("SELECT * FROM flow WHERE state=? AND mode<>'delete'", String(o.flow || ''));
    if (!f || f.till < this.now() || !same(f.vh, vh)) throw new No('flow', 410); if (!f.sub) throw new No('wait', 425);
    if (!same(f.code, String(o.code || '').replace(/\D/g, ''))) { this.sql('UPDATE flow SET tries=tries+1 WHERE state=?', f.state); if (f.tries >= 4) { this.sql('DELETE FROM flow WHERE state=?', f.state); throw new No('flow', 410); } throw new No('code', 403); }
    const mine = this.one('SELECT * FROM acct WHERE gsub=?', f.sub), end = () => this.sql('DELETE FROM flow WHERE state=?', f.state);
    if (f.mode === 'link') {
      const a = signed; if (!a || a.id !== f.acct) throw new No('flow', 410);
      if (mine) { // never merged: the player picks one of the two
        if (!o.swap) throw new No('taken', 409, { other: { name: mine.name, id: mine.id, last: mine.last, saves: this.list(mine.id).length } }); end(); return this.open(mine, o.dev);
      }
      if (this.one('SELECT gsub FROM acct WHERE id=?', a.id).gsub) throw new No('linked', 409);
      this.sql('UPDATE acct SET gsub=? WHERE id=?', f.sub, a.id); this.log(a.id, 'linked to Google'); end(); return this.open(this.one('SELECT * FROM acct WHERE id=?', a.id), o.dev);
    }
    if (mine) { if (o.local && !o.swap && o.id !== mine.id) throw new No('taken', 409, { other: { name: mine.name, id: mine.id, last: mine.last, saves: this.list(mine.id).length } }); end(); return this.open(mine, o.dev); }
    end();
    const h = this.one('SELECT * FROM acct WHERE id=?', String(o.id || '')); // a guest of this very phone becomes the Google account
    if (h && !h.gsub && same(h.pkey, o.key || '')) { this.sql('UPDATE acct SET gsub=? WHERE id=?', f.sub, h.id); this.log(h.id, 'linked to Google'); return this.open(h, o.dev); }
    return this.open(this.create(o.name, { id: o.id, key: o.key }, f.sub), o.dev);
  },
  async '/refresh'(o, c) {
    this.limit('ref ' + c.ip, 60, 10 * MIN); if (!/^[0-9a-f]{64}$/.test(o.refresh || '')) throw new No('session', 401); const access = rnd(32), refresh = rnd(32), hr = await hash(refresh), ha = await hash(access), h = await hash(o.refresh), t = this.now(); let s = this.one('SELECT * FROM sess WHERE h=?', h);
    if (!s) {
      s = this.one('SELECT * FROM sess WHERE prev=?', h);
      if (s && s.prevtill < t) { this.close(s, 'stolen'); this.log(s.acct, 'an old session key was used again: session ended'); throw new No('stolen', 401); } // a copy is going round
      if (!s) { const g = this.one('SELECT why FROM gone WHERE h=?', h); throw new No(g ? g.why : 'session', 401); }
    }
    if (s.till <= t) { this.close(s, 'session'); throw new No('session', 401); }
    const a = this.one('SELECT * FROM acct WHERE id=?', s.acct); if (!a || a.status === 'banned') { this.close(s, 'banned'); throw new No('banned', 403, { why: a?.ban || '' }); }
    this.sql('UPDATE sess SET h=?,prev=?,prevtill=?,ah=?,atill=?,till=? WHERE h=?', hr, h, t + 2 * MIN, ha, t + LIFE.access, t + LIFE.refresh, s.h); this.sql('UPDATE acct SET last=? WHERE id=?', t, a.id);
    return { access, refresh, life: LIFE.access, me: this.me(a), key: a.pkey, saves: this.list(a.id) };
  },
  async '/signout'(o, c) { const a = await this.who(c.req); if (!a.gsub && !o.guest) throw new No('guest', 409); this.close(a.sess, 'session'); this.log(a.id, 'signed out'); return { ok: 1 }; },
  async '/name'(o, c) {
    const a = await this.who(c.req), n = String(o.name || ''); if (!NAME.test(n) || TAKEN.includes(n.toLowerCase())) throw new No('badname'); if (n === a.name) return this.me(a);
    if (a.named && this.now() - a.named < 7 * DAY && n.toLowerCase() !== a.name.toLowerCase()) throw new No('nameweek', 409, { till: a.named + 7 * DAY });
    const x = this.one('SELECT id FROM acct WHERE lname=?', n.toLowerCase()); if (x && x.id !== a.id) throw new No('nametaken', 409);
    this.sql('UPDATE acct SET name=?,lname=?,named=? WHERE id=?', n, n.toLowerCase(), this.now(), a.id); return this.me(this.one('SELECT * FROM acct WHERE id=?', a.id));
  },
  async '/get'(o, c) { const a = await this.who(c.req), s = this.one('SELECT k,rev,age,t,data FROM save WHERE acct=? AND k=?', a.id, String(o.k || '')); if (!s) throw new No('nothing', 404); return s; },
  async '/put'(o, c) { // the phone says which version it started from; when another one is newer nothing is overwritten
    const a = await this.who(c.req); this.limit('put ' + a.id, 40, 10 * MIN); if (!SAVE.test(o.k || '') || typeof o.data !== 'string' || !/^[A-Za-z0-9+/=]*$/.test(o.data)) throw new No('json'); if (o.data.length > MAXSAVE) throw new No('big', 413);
    const s = this.one('SELECT rev,age,t FROM save WHERE acct=? AND k=?', a.id, o.k), age = Math.max(0, Math.floor(+o.age) || 0);
    if (s && s.rev !== o.rev) throw new No('newer', 409, { rev: s.rev, age: s.age, t: s.t }); if (!s && this.one('SELECT count(*) n FROM save WHERE acct=?', a.id).n >= MAXSAVES) throw new No('full', 409);
    if (s && o.k.startsWith('on.') && age < s.age) throw new No('newer', 409, { rev: s.rev, age: s.age, t: s.t }); // a shared world never goes back in time
    const rev = (s?.rev || 0) + 1; this.sql('INSERT OR REPLACE INTO save VALUES(?,?,?,?,?,?)', a.id, o.k, rev, age, this.now(), o.data);
    if (o.look) this.sql('UPDATE acct SET look=? WHERE id=?', JSON.stringify(o.look).slice(0, 2000), a.id); if (o.stats) this.sql('UPDATE acct SET stats=? WHERE id=?', JSON.stringify(o.stats).slice(0, 2000), a.id); return { rev };
  },
  async '/remove'(o, c) { const a = await this.who(c.req); if (o.sure !== a.id) throw new No('sure'); this.wipe(a.id, 'account deleted in the game'); return { ok: 1 }; },
  async '/admin'(o, c) { // for the owner only, with the key kept on the server
    this.limit('adm ' + c.ip, 30, 10 * MIN); if (!this.env.ADMIN_KEY || this.env.ADMIN_KEY.length < 16 || !same(this.env.ADMIN_KEY, o.key || '')) throw new No('admin', 403);
    if (o.do === 'count') return { accounts: this.one('SELECT count(*) n FROM acct').n, google: this.one('SELECT count(*) n FROM acct WHERE gsub IS NOT NULL').n, today: this.one('SELECT count(*) n FROM acct WHERE last>?', this.now() - DAY).n };
    const a = this.one('SELECT * FROM acct WHERE id=? OR lname=?', String(o.who || ''), String(o.who || '').toLowerCase()); if (!a) throw new No('nothing', 404);
    if (o.do === 'ban') { this.sql("UPDATE acct SET status='banned',ban=? WHERE id=?", String(o.why || '').slice(0, 200), a.id); const s = this.one('SELECT * FROM sess WHERE acct=?', a.id); if (s) this.close(s, 'banned'); this.log(a.id, 'banned'); return { ok: 1 }; }
    if (o.do === 'unban') { this.sql("UPDATE acct SET status='ok',ban=NULL WHERE id=?", a.id); this.log(a.id, 'unbanned'); return { ok: 1 }; }
    if (o.do === 'look') return { ...this.me(a), status: a.status, ban: a.ban, log: this.sql('SELECT t,what FROM log WHERE acct=? ORDER BY t DESC LIMIT 50', a.id) }; throw new No('json');
  },
};

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'authorization,content-type', 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-max-age': '86400' };
const SAFE = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'strict-transport-security': 'max-age=31536000' };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json', ...CORS, ...SAFE } });
const html = (t, b, status = 200) => new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${t} - Forgotten Island</title><style>body{margin:0;background:#0c1613;color:#f4ecd8;font:17px/1.5 system-ui,sans-serif}main{max-width:620px;margin:auto;padding:28px 20px 60px}h1{font-size:30px;line-height:1.1}h2{font-size:19px;margin:26px 0 4px}.code{font-size:58px;font-weight:800;letter-spacing:.06em;margin:10px 0;color:#ff9a5c}a{color:#ff9a5c}.b,button{display:inline-block;background:#ff7a3c;color:#1a120c;font:inherit;font-weight:800;padding:12px 20px;border:0;border-radius:6px;text-decoration:none}.bad{background:#e5553f}</style><main><small>Forgotten Island</small><h1>${t}</h1>${b}</main></html>`, { status, headers: { 'content-type': 'text/html;charset=utf-8', 'content-security-policy': "default-src 'none';style-src 'unsafe-inline';form-action 'self';frame-ancestors 'none';base-uri 'none'", ...SAFE } });
const who = env => env.OWNER_NAME ? esc(env.OWNER_NAME) : 'the maker of Forgotten Island', mail = env => env.CONTACT_EMAIL ? `<a href="mailto:${esc(env.CONTACT_EMAIL)}">${esc(env.CONTACT_EMAIL)}</a>` : 'the address on the store page';
const PRIVACY = env => `<p>Forgotten Island is made by ${who(env)}. Questions: ${mail(env)}.</p>
<h2>What we keep</h2><p>A player number, your player name, when you made the account and last played, your outfit, play statistics and saved progress. If you sign in with Google: the account number Google gives us for you. We do not ask Google for your email, real name or picture.</p><p>To keep accounts safe we also keep a short list of sign-ins for 90 days. Your internet address is used for a moment to stop floods of requests and is not stored by us.</p>
<h2>Playing with others</h2><p>Phones in the same game connect directly to each other, so their owners could technically see each other's internet address. Other players see your player name, your character and your chat messages.</p>
<h2>Who gets it</h2><p>We sell nothing and show no ads. Google handles the sign-in, Cloudflare runs this server, GitHub delivers game updates, and public connection services help phones find each other.</p>
<h2>Your choices</h2><p>You can play as a guest. You can delete your account and all progress at any time in the game or on the <a href="/delete">delete page</a>. Copies in the server's safety backups disappear within 30 days.</p>`;
const TERMS = env => `<p>These rules are between you and ${who(env)}. By making an account you accept them.</p>
<h2>Play fair</h2><p>No cheating, no changed game versions, no taking over other people's accounts, no threats or hate in names or chat. Accounts that do this can be blocked.</p>
<h2>Your account</h2><p>It is for you alone. Keep your phone and your Google account safe. A guest account that is not linked to Google is lost when the phone or the app data is lost.</p>
<h2>The game</h2><p>It is still being made. Things change, servers can be away for a while and progress can get lost. In-game things have no money value.</p>
<h2>Contact</h2><p>${mail(env)}</p>`;
