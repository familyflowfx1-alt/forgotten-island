import {Accounts,LIFE} from '../src/accounts.js';import {sqlOn} from './db.js';import {fakeGoogle} from './google.js';import fs from 'node:fs';
let T=1.8e12,ok=0,bad=0;const now=()=>T,C='test-client',S='test-secret',O='https://acc.test',DB='/tmp/acctest.db';try{fs.unlinkSync(DB);}catch(e){}
const env={GOOGLE_CLIENT_ID:C,GOOGLE_CLIENT_SECRET:S,ADMIN_KEY:'0123456789abcdefXYZ'},G=await fakeGoogle(C,S,now);let A=new Accounts(sqlOn(DB),env,{fetch:G.fetch,now});
const t=(n,c,x)=>{if(c)ok++;else bad++;console.log((c?'PASS  ':'FAIL  ')+n+(c?'':'  '+JSON.stringify(x)));};
let ip=1;const raw=(m,p,o,h={})=>A.handle(new Request(p.startsWith('http')?p:O+p,{method:m,body:o===undefined?undefined:typeof o==='string'?o:JSON.stringify(o),headers:h}),'10.0.0.'+(ip++%250)+'.'+ip);
const post=async(p,o,tok)=>{const r=await raw('POST',p,o,tok?{authorization:'Bearer '+tok}:{});return{s:r.status,...await r.json()};};
const h=async s=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))).toString('hex');
const codeOf=x=>(/class="code">(\d{3}) (\d{3})/.exec(x)||[]).slice(1).join('');
async function google(sub,o={},tok){const v=crypto.randomUUID(),st=await post('/google/start',{vh:await h(v),link:o.link},tok);if(st.e)return st;const go=await raw('GET',st.url),url=go.headers.get('location'),b=await raw('GET',G.consent(url,sub)),x=await b.text();const f={flow:st.flow,v,code:codeOf(x),...o};return{f,url,page:x,ps:b.status,fin:(m={})=>post('/google/finish',{...f,...m},tok)};}
const gin=async(sub,o,tok)=>(await google(sub,o,tok)).fin();
// first Google sign-in, coming back, another phone
let g=await google('111',{name:'Piet'}),q=new URL(g.url).searchParams;t('goes to Google itself, asks for nothing but the account number',g.url.startsWith('https://accounts.google.com/o/oauth2/v2/auth?')&&q.get('scope')==='openid'&&q.get('code_challenge_method')==='S256'&&!g.url.includes(S));
let a=await g.fin();t('first Google sign-in makes an account',a.s===200&&a.me.google&&/^FI-[0-9A-F]{8}$/.test(a.me.id)&&/^Piet\d{4}$/.test(a.me.name),a);t('no email or Google number goes to the phone',!JSON.stringify(a).includes('111"')&&!JSON.stringify(a).includes('@'));
t('a finished sign-in cannot be used twice',(await g.fin()).e==='flow');
let r=await post('/refresh',{refresh:a.refresh});t('automatic sign-in with the kept key',r.s===200&&r.me.id===a.me.id);a=r;
const d=btoa('world one');let p=await post('/put',{k:'w3.a',data:d,look:{skin:2},stats:{time:9}},a.access);t('progress saved',p.rev===1,p);
let b=await gin('111');t('another phone gets the same account, secret and list of saves',b.me.id===a.me.id&&b.key===a.key&&b.saves[0]?.k==='w3.a'&&b.me.look.skin===2,b);
let got=await post('/get',{k:'w3.a'},b.access);t('and the saved progress',got.data===d);
t('the first phone is told why it is out',(await post('/get',{k:'w3.a'},a.access)).e==='other'&&(await post('/refresh',{refresh:a.refresh})).e==='other');
t('one session per account',A.sql('SELECT * FROM sess WHERE acct=?',a.me.id).length===1);
let two=await Promise.all([gin('111'),gin('111')]);t('two sign-ins at the same moment leave one session',two.every(x=>x.s===200)&&A.sql('SELECT * FROM sess WHERE acct=?',a.me.id).length===1,two.map(x=>x.e||x.s));b=await gin('111');
// saves
t('an old copy cannot overwrite a newer one',(await post('/put',{k:'w3.a',rev:0,data:btoa('old')},b.access)).e==='newer'&&(await post('/put',{k:'w3.a',data:btoa('old')},b.access)).e==='newer');
t('the right version can go on',(await post('/put',{k:'w3.a',rev:1,data:btoa('two')},b.access)).rev===2);
await post('/put',{k:'on.Northcrag',age:500,data:d},b.access);t('a shared world never goes back in time',(await post('/put',{k:'on.Northcrag',rev:1,age:400,data:d},b.access)).e==='newer');
t('strange save names and data refused',(await post('/put',{k:'../x',data:d},b.access)).e==='json'&&(await post('/put',{k:'w3.b',data:'<script>'},b.access)).e==='json'&&(await post('/put',{k:'w3.b',data:'A'.repeat(1500004)},b.access)).e==='big');
// guests
const id='FI-ABCD1234',key='a'.repeat(24);let u=await post('/guest',{name:'Survivor',id,key});t('guest keeps the number and secret of the phone',u.me.id===id&&u.key===key&&!u.me.google,u);
t('same phone gets its guest back',(u=await post('/guest',{id,key})).me.id===id);
let th=await post('/guest',{id,key:'b'.repeat(24)});t('somebody else with that number gets a different account',th.s===200&&th.me.id!==id&&th.key!=='b'.repeat(24));
await post('/put',{k:'w3.a',data:btoa('guest world')},u.access);u=await post('/refresh',{refresh:u.refresh});
let l=await gin('222',{link:true},u.access);t('guest linked to Google, nothing lost',l.me?.id===id&&l.me.google&&l.saves.length===1&&l.key===key,l);
t('a linked guest can no longer be opened with the phone key alone',(await post('/guest',{id,key})).e==='needgoogle');
t('the same Google account after a new install',(await gin('222')).me.id===id);l=await gin('222');t('linking twice refused',(await google('333',{link:true},l.access)).e==='linked');
// linking to a Google account that has an account already
let v=await post('/guest',{name:'Jan'});let tk=await google('111',{link:true},v.access),w=await tk.fin();t('other progress there: asks first and names it',w.e==='taken'&&w.other.id===b.me.id&&w.other.saves===2,w);
t('nothing was merged or moved',A.one('SELECT gsub FROM acct WHERE id=?',v.me.id).gsub===null);let sw=await tk.fin({swap:true});t('switching opens the other one, the guest stays as it was',sw.me.id===b.me.id&&sw.saves.length===2&&!!A.one('SELECT * FROM acct WHERE id=?',v.me.id));
let nl=await google('111',{local:true,id,key});t('a phone with own progress is warned at sign-in too',(await nl.fin()).e==='taken');
t('one Google account, one player',A.sql("SELECT * FROM acct WHERE gsub='111'").length===1);
// attacks on the sign-in
const forged=async(n,bend)=>{G.bend=bend;const x=await google('111');G.bend=null;t('refused: '+n,x.ps===401&&!codeOf(x.page)&&(await x.fin({code:'000000'})).e==='flow',x.page);};
await forged('signed by somebody else',cl=>({cl,key:G.other}));await forged('no signature',cl=>({cl,head:{alg:'none'}}));await forged('unknown key',cl=>({cl,head:{alg:'RS256',kid:'zz'}}));await forged('other sender',cl=>({cl:{...cl,iss:'https://evil.test'}}));await forged('meant for another app',cl=>({cl:{...cl,aud:'other'}}));await forged('expired',cl=>({cl:{...cl,exp:Math.floor(T/1000)-1}}));await forged('answer to another question',cl=>({cl:{...cl,nonce:'x'}}));await forged('no account number',cl=>({cl:{...cl,sub:undefined}}));
t('sending a Google number directly does nothing',(await post('/google/finish',{sub:'111',flow:'x',v:'y'})).e==='flow'&&(await post('/guest',{gsub:'111'})).me.google===false);
let k=await google('111');t('the code alone is not enough: other phone refused',(await k.fin({v:'other'})).e==='flow');let e;for(let i=0;i<5;i++)e=await k.fin({code:'x'});t('five wrong codes end it',e.e==='flow'&&(await k.fin()).e==='flow',e);
k=await google('111');T+=LIFE.flow+1;t('a sign-in left lying is over',(await k.fin()).e==='flow');
const x0=await post('/google/start',{vh:await h('1')});t('not yet signed in at Google: wait',(await post('/google/finish',{flow:x0.flow,v:'1',code:''})).e==='wait');
const cb=await raw('GET','/google/back?state='+x0.flow+'&error=access_denied');t('stopped at Google: nothing happens',(await cb.text()).includes('Nothing changed'));t('made-up answer from Google refused',(await raw('GET','/google/back?state=abc&code=1')).status===410);
// session keys
t('no key, no entry',(await post('/get',{k:'w3.a'})).s===401&&(await post('/get',{k:'w3.a'},'f'.repeat(64))).s===401&&(await post('/put',{k:'w3.a',data:d})).s===401);
let s=await gin('111');T+=LIFE.access+1;t('short key runs out',(await post('/get',{k:'w3.a'},s.access)).e==='expired');let s2=await post('/refresh',{refresh:s.refresh});t('and is renewed without signing in',(await post('/get',{k:'w3.a'},s2.access)).s===200);
let s3=await post('/refresh',{refresh:s.refresh});t('answer lost on the way: asking again works',s3.s===200);T+=3*60e3;t('an old key used later ends the session (stolen copy)',(await post('/refresh',{refresh:s.refresh})).e==='stolen'&&(await post('/refresh',{refresh:s3.refresh})).s===401);
s=await gin('111');t('one player cannot read another',(await post('/get',{k:'w3.a'},s.access)).data!==(await post('/get',{k:'w3.a'},(l=await gin('222')).access)).data);
t('only fingerprints of keys are stored',!JSON.stringify(A.sql('SELECT * FROM sess')).includes(s.access)&&!JSON.stringify(A.sql('SELECT * FROM sess')).includes(s.refresh));
A=new Accounts(sqlOn(DB),env,{fetch:G.fetch,now});t('server restart: still signed in, progress there',(await post('/get',{k:'w3.a'},s.access)).data===btoa('two'));
T+=61*864e5;t('after 60 days away: sign in again',(await post('/refresh',{refresh:s.refresh})).s===401);
// names
s=await gin('111');l=await gin('222');t('name chosen',(await post('/name',{name:'Wolf_7'},s.access)).name==='Wolf_7');t('same name in other letters refused',(await post('/name',{name:'wOLF_7'},l.access)).e==='nametaken');t('bad names refused',(await post('/name',{name:'<b>x'},l.access)).e==='badname'&&(await post('/name',{name:'Admin'},l.access)).e==='badname');t('one change a week',(await post('/name',{name:'Wolf_8'},s.access)).e==='nameweek');
// sign out, ban, delete
t('signing out',(await post('/signout',{},s.access)).ok&&(await post('/refresh',{refresh:s.refresh})).s===401);v=await post('/guest',{name:'Kim'});t('a guest is warned before signing out',(await post('/signout',{},v.access)).e==='guest');
const ad=env.ADMIN_KEY;t('owner page needs the key',(await post('/admin',{do:'ban',who:l.me.id})).s===403&&(await post('/admin',{do:'count',key:'wrong'})).s===403);await post('/admin',{key:ad,do:'ban',who:l.me.id,why:'cheating'});let bn=await post('/get',{k:'w3.a'},l.access);t('blocked at once and at the next sign-in',bn.s>=400&&(await gin('222')).e==='banned',bn);await post('/admin',{key:ad,do:'unban',who:l.me.id});t('unblocked',(l=await gin('222')).s===200);t('owner can count',(await post('/admin',{key:ad,do:'count'})).accounts>3);
t('deleting needs a clear yes',(await post('/remove',{},l.access)).e==='sure');t('account deleted in the game',(await post('/remove',{sure:l.me.id},l.access)).ok&&!A.one('SELECT * FROM acct WHERE id=?',id)&&!A.sql('SELECT * FROM save WHERE acct=?',id).length&&(await post('/get',{k:'w3.a'},l.access)).e==='deleted');t('after that a fresh start',(await gin('222')).saves.length===0);
let ds=await raw('GET','/delete/start'),pg=await(await raw('GET',G.consent(ds.headers.get('location'),'111'))).text(),bd='state='+/state" value="(\w+)/.exec(pg)[1]+'&code='+/code" value="(\d+)/.exec(pg)[1];t('delete page names the player first',pg.includes('Wolf_7')&&A.sql("SELECT * FROM acct WHERE gsub='111'").length===1);await raw('POST','/delete/go',bd);t('deleted on the web',!A.sql("SELECT * FROM acct WHERE gsub='111'").length);
// bad requests
t('plain http refused',(await raw('GET','http://acc.test/')).status===403);t('broken requests refused',(await post('/guest','{')).e==='json'&&(await post('/nothing',{})).s===404&&(await post('/constructor',{})).s===404&&(await post('/__proto__',{})).s===404&&(await post('/get',[])).e==='json');
t('SQL in fields is only text',(await post('/admin',{key:ad,do:'look',who:"' OR 1=1--"})).e==='nothing');let fl;for(let i=0;i<14;i++)fl=await A.handle(new Request(O+'/guest',{method:'POST',body:'{}'}),'9.9.9.9');t('a flood of new guests is stopped',fl.status===429);
for(const x of['/privacy','/terms','/delete']){const z=await raw('GET',x);t('page '+x,z.status===200&&z.headers.get('content-security-policy').includes("default-src 'none'"));}
A=new Accounts(sqlOn(':memory:'),{GOOGLE_CLIENT_ID:'-',GOOGLE_CLIENT_SECRET:'-'},{fetch:G.fetch,now});t('a dash is not a Google key',(await(await raw('GET','/')).json()).google===false);A=new Accounts(sqlOn(':memory:'),{},{fetch:G.fetch,now});t('without Google set up: says so, guests still work',(await(await raw('GET','/')).json()).google===false&&(await post('/google/start',{vh:'a'.repeat(64)})).e==='nogoogle'&&(await post('/guest',{})).s===200);
console.log(ok+' passed, '+bad+' failed');process.exit(bad?1:0);
