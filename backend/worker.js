// Dedicated backend for Casa da Isa Christmas draw. Cloudflare D1 binding: DB.
const allowed=new Set(["https://amigosecretodaisa.online","https://www.amigosecretodaisa.online","https://uniteke2026.github.io"]);
const enc=new TextEncoder();
function hex(a){return Array.from(new Uint8Array(a),x=>x.toString(16).padStart(2,"0")).join("")}
function newToken(){return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}
async function sha(s){return hex(await crypto.subtle.digest("SHA-256",enc.encode(s)))}
async function pinHash(secret,token,pin){const k=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return hex(await crypto.subtle.sign("HMAC",k,enc.encode(token+":"+pin)))}
function equal(a,b){if(a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0}
function rand(n){const a=new Uint32Array(1),limit=Math.floor(4294967296/n)*n;do{crypto.getRandomValues(a)}while(a[0]>=limit);return a[0]%n}
function shuffle(list){let a;do{a=list.slice();for(let i=a.length-1;i>0;i--){const j=rand(i+1);[a[i],a[j]]=[a[j],a[i]]}}while(a.some((x,i)=>x===list[i]));return a}
const schema=[
"CREATE TABLE IF NOT EXISTS draw (id INTEGER PRIMARY KEY CHECK(id=1), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
"CREATE TABLE IF NOT EXISTS participant (token TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE, recipient TEXT NOT NULL, pin_hash TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, claimed_at TEXT)"
];
async function adminData(db){const exists=await db.prepare("SELECT id FROM draw WHERE id=1").first();const rows=await db.prepare("SELECT name,phone,token,attempts,claimed_at FROM participant ORDER BY rowid").all();return{ok:true,drawn:!!exists,people:rows.results.map(({claimed_at,...p})=>({...p,used:!!claimed_at}))}}
export default{async fetch(req,env){
const origin=req.headers.get("Origin");const cors=origin&&allowed.has(origin)?{"Access-Control-Allow-Origin":origin,"Vary":"Origin"}:{};
const headers={"Content-Type":"application/json;charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",...cors};
const out=(data,status=200)=>new Response(JSON.stringify(data),{status,headers});
if(req.method==="OPTIONS")return new Response(null,{status:allowed.has(origin)?204:403,headers:{...cors,"Access-Control-Allow-Methods":"POST,OPTIONS","Access-Control-Allow-Headers":"Content-Type","Access-Control-Max-Age":"600"}});
if(req.method==="GET")return out({ok:true,service:"natal-casa-da-isa",configured:!!(env.DB&&env.ADMIN_KEY&&env.PIN_SECRET)});
if(req.method!=="POST"||origin&&!allowed.has(origin))return out({ok:false,message:"Método ou origem não permitido."},403);
if(!env.DB||!env.ADMIN_KEY||!env.PIN_SECRET)return out({ok:false,message:"Servidor aguardando configuração."},503);
try{
if(Number(req.headers.get("content-length")||0)>40000)return out({ok:false,message:"Solicitação muito grande."},413);
const raw=await req.text();if(raw.length>40000)return out({ok:false,message:"Solicitação muito grande."},413);
let data;try{data=JSON.parse(raw)}catch{return out({ok:false,message:"Solicitação inválida."},400)}
if(!data||typeof data!=="object")return out({ok:false,message:"Solicitação inválida."},400);
const {action}=data;const db=env.DB;
if(action==="admin"||action==="draw"){
if(typeof data.key!=="string"||data.key.length>500||!equal(await sha(data.key),await sha(env.ADMIN_KEY)))return out({ok:false,message:"Senha do organizador incorreta."},403);
await db.batch(schema.map(x=>db.prepare(x)));
if(action==="admin")return out(await adminData(db));
if(await db.prepare("SELECT id FROM draw WHERE id=1").first())return out({ok:false,message:"O sorteio oficial já existe."},409);
if(!Array.isArray(data.people)||data.people.length<2||data.people.length>100)return out({ok:false,message:"Cadastre de 2 a 100 pessoas."},400);
const people=data.people.map(p=>({name:typeof p?.name==="string"?p.name.trim().normalize("NFC"):"",phone:typeof p?.phone==="string"?p.phone:""}));
if(people.some(p=>!p.name||p.name.length>80||!/^55\d{10,11}$/.test(p.phone))||new Set(people.map(p=>p.name.toLocaleLowerCase("pt-BR"))).size!==people.length||new Set(people.map(p=>p.phone)).size!==people.length)return out({ok:false,message:"Use nomes distintos e telefones brasileiros válidos, sem duplicatas."},400);
const receivers=shuffle(people.map(p=>p.name));const inserts=await Promise.all(people.map(async(p,i)=>{const t=newToken();return db.prepare("INSERT INTO participant(token,token_hash,name,phone,recipient,pin_hash) VALUES (?,?,?,?,?,?)").bind(t,await sha(t),p.name,p.phone,receivers[i],await pinHash(env.PIN_SECRET,t,p.phone.slice(-4)))}));
try{await db.batch([db.prepare("INSERT INTO draw(id) VALUES(1)"),...inserts])}catch(e){if(await db.prepare("SELECT id FROM draw WHERE id=1").first())return out({ok:false,message:"O sorteio oficial já existe. Atualize o painel."},409);throw e}
return out(await adminData(db));
}
if(action==="claim"){
const t=data.token,pin=data.pin;if(typeof t!=="string"||! /^(?:[A-Za-z0-9_-]{22}|[a-f0-9]{64})$/.test(t)||typeof pin!=="string"||!/^\d{4}$/.test(pin))return out({ok:false,message:"Link ou código inválido."},400);
const hash=await sha(t),ph=await pinHash(env.PIN_SECRET,t,pin);
// Atomic operation: only the first successful request can claim a ticket.
const result=await db.prepare("UPDATE participant SET claimed_at=CURRENT_TIMESTAMP WHERE token_hash=? AND pin_hash=? AND claimed_at IS NULL AND attempts<5 RETURNING name,recipient").bind(hash,ph).first();
if(result)return out({ok:true,from:result.name,recipient:result.recipient});
await db.prepare("UPDATE participant SET attempts=attempts+1 WHERE token_hash=? AND pin_hash<>? AND claimed_at IS NULL AND attempts<5").bind(hash,ph).run();
const row=await db.prepare("SELECT claimed_at,attempts FROM participant WHERE token_hash=?").bind(hash).first();
if(!row)return out({ok:false,message:"Link inválido."},404);
if(row.claimed_at)return out({ok:false,code:"used",message:"Este ticket já foi revelado."},409);
if(row.attempts>=5)return out({ok:false,code:"locked",message:"Limite de tentativas atingido. Procure o organizador."},429);
return out({ok:false,message:"Código incorreto. Tentativas restantes: "+(5-row.attempts)},400);
}
return out({ok:false,message:"Operação inválida."},400);
}catch{return out({ok:false,message:"Não foi possível concluir a solicitação. Verifique a conexão e tente novamente."},500)}
}};
