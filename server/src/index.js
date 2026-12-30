// Cloudflare entry: every request goes to the one Durable Object that holds the account database.
import { DurableObject } from 'cloudflare:workers';
import { Accounts } from './accounts.js';
export class AccountStore extends DurableObject {
  constructor(ctx, env) { super(ctx, env); this.a = new Accounts((q, ...v) => ctx.storage.sql.exec(q, ...v).toArray(), env); }
  fetch(req) { return this.a.handle(req, req.headers.get('cf-connecting-ip') || ''); }
}
export default { fetch: (req, env) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName('main')).fetch(req) };
