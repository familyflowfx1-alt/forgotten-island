import {DatabaseSync} from 'node:sqlite';
export const sqlOn=file=>{const d=new DatabaseSync(file);return (q,...v)=>d.prepare(q).all(...v);};
