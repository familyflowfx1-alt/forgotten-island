// A stand-in for Google, for tests only: it signs with its own key and is handed to the server by the test program, never by a setting.
const enc=new TextEncoder(),b=x=>Buffer.from(x).toString('base64url');
export async function fakeGoogle(client,secret,now){
 const mk=()=>crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']),k=await mk(),other=await mk(),pub=await crypto.subtle.exportKey('jwk',k.publicKey);
 const G={codes:new Map(),bend:null,calls:0,async sign(c,key=k,head={alg:'RS256',kid:'k1',typ:'JWT'}){const p=b(JSON.stringify(head))+'.'+b(JSON.stringify(c));return p+'.'+b(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key.privateKey,enc.encode(p))));},other,
  // what a person does on Google's page: pick an account
  consent(url,sub){const u=new URL(url);const code=crypto.randomUUID();G.codes.set(code,{sub,q:u.searchParams});return u.searchParams.get('redirect_uri')+'?state='+u.searchParams.get('state')+'&code='+code;},
  async fetch(url,o){G.calls++;if(url==='https://www.googleapis.com/oauth2/v3/certs')return Response.json({keys:[{...pub,kid:'k1',use:'sig'}]});
   if(url!=='https://oauth2.googleapis.com/token')throw Error('unexpected '+url);const q=new URLSearchParams(o.body),c=G.codes.get(q.get('code'));G.codes.delete(q.get('code'));
   const ch=b(await crypto.subtle.digest('SHA-256',enc.encode(q.get('code_verifier')||'')));if(!c||q.get('client_id')!==client||q.get('client_secret')!==secret||q.get('redirect_uri')!==c.q.get('redirect_uri')||ch!==c.q.get('code_challenge'))return new Response('{}',{status:400});
   const t=Math.floor(now()/1000);let cl={iss:'https://accounts.google.com',aud:client,azp:client,sub:c.sub,nonce:c.q.get('nonce'),iat:t,exp:t+3600},key,head;if(G.bend)({cl=cl,key,head}=G.bend(cl)||{});
   return Response.json({id_token:head?.alg==='none'?b(JSON.stringify(head))+'.'+b(JSON.stringify(cl))+'.':await G.sign(cl,key,head)});}};return G;}
