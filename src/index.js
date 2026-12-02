const LEVELS = [
 {name:'حديقة الحيوانات',a:'/levels/01-a.svg',b:'/levels/01-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'الشاطئ',a:'/levels/02-a.svg',b:'/levels/02-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'الفضاء',a:'/levels/03-a.svg',b:'/levels/03-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'الغابة',a:'/levels/04-a.svg',b:'/levels/04-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'مدينة الملاهي',a:'/levels/05-a.svg',b:'/levels/05-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'المطبخ',a:'/levels/06-a.svg',b:'/levels/06-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'جزيرة القراصنة',a:'/levels/07-a.svg',b:'/levels/07-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'محطة القطار',a:'/levels/08-a.svg',b:'/levels/08-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'عالم البحار',a:'/levels/09-a.svg',b:'/levels/09-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]},
 {name:'القلعة',a:'/levels/10-a.svg',b:'/levels/10-b.svg',spots:[[.20,.25],[.50,.25],[.80,.25],[.30,.72],[.70,.72]]}
];
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store'}});
const id=()=>crypto.randomUUID();
const hex=buf=>[...new Uint8Array(buf)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function digest(s){return hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));}
async function passwordHash(password,salt){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode(salt),iterations:120000,hash:'SHA-256'},key,256);return hex(bits);}
async function verifyPassword(password,user){
  const modern=await passwordHash(password,user.salt);
  if(modern===user.password_hash)return {ok:true,rehash:false};
  // Keep accounts created by earlier versions working; upgrade their hash after successful login.
  const legacy=[await digest(password+user.salt),await digest(user.salt+password),await digest(password)];
  return {ok:legacy.includes(String(user.password_hash).toLowerCase()),rehash:legacy.includes(String(user.password_hash).toLowerCase())};
}
function cookie(req){return (req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('ms_token='))?.slice(9)||'';}
async function ensureSchema(env){
  if(!env.DB)throw new Error('D1 binding DB is missing');
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, salt TEXT NOT NULL, gems INTEGER NOT NULL DEFAULT 20, total_score INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS game_progress (user_id TEXT PRIMARY KEY, current_level INTEGER NOT NULL DEFAULT 1, total_wins INTEGER NOT NULL DEFAULT 0, FOREIGN KEY(user_id) REFERENCES users(id))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS daily_scores (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0, completion_time INTEGER NOT NULL, played_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS daily_winners (day TEXT PRIMARY KEY, user_id TEXT NOT NULL, prize_gems INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS auth_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS play_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, level INTEGER NOT NULL, started_at INTEGER NOT NULL, found_json TEXT NOT NULL DEFAULT '[]', hints_used INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0, FOREIGN KEY(user_id) REFERENCES users(id))`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_daily_scores_day ON daily_scores(played_at, score DESC, completion_time ASC)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_play_sessions_user ON play_sessions(user_id, finished)`)
  ]);
  await env.DB.prepare('SELECT 1 AS ok').first();
}
async function auth(req,env){const token=cookie(req)||req.headers.get('Authorization')?.replace(/^Bearer\s+/i,'');if(!token)return null;const th=await digest(token);const row=await env.DB.prepare('SELECT u.id,u.username,u.gems,u.total_score,p.current_level,p.total_wins FROM auth_sessions s JOIN users u ON u.id=s.user_id LEFT JOIN game_progress p ON p.user_id=u.id WHERE s.token_hash=? AND s.expires_at>?').bind(th,Date.now()).first();return row?{...row,current_level:row.current_level||1,total_wins:row.total_wins||0}:null;}
const dayNow=()=>new Date().toISOString().slice(0,10);
async function finalizeYesterday(env){for(let back=1;back<=30;back++){const day=new Date(Date.now()-back*86400000).toISOString().slice(0,10);const exists=await env.DB.prepare('SELECT day FROM daily_winners WHERE day=?').bind(day).first();if(exists)continue;const top=await env.DB.prepare('SELECT user_id FROM daily_scores WHERE played_at=? ORDER BY score DESC, completion_time ASC LIMIT 1').bind(day).first();if(top){const award=await env.DB.prepare('INSERT OR IGNORE INTO daily_winners(day,user_id,prize_gems) VALUES(?,?,100)').bind(day,top.user_id).run();if(award.meta?.changes===1)await env.DB.prepare('UPDATE users SET gems=gems+100 WHERE id=?').bind(top.user_id).run();}}}
async function handle(req,env){
  const url=new URL(req.url),path=url.pathname;
  await ensureSchema(env);
  if(path==='/api/health'){
    const tables=await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','game_progress','daily_scores','daily_winners','auth_sessions','play_sessions') ORDER BY name").all();
    return json({success:true,worker:'running',database:'connected',tables:(tables.results||[]).map(x=>x.name)});
  }
  if(path==='/api/register'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));const username=String(b.username||'').trim(),password=String(b.password||'');
    if(!/^[\p{L}\p{N}_]{3,18}$/u.test(username)||password.length<6||password.length>100)return json({error:'اسم المستخدم 3 إلى 18 حرفًا، وكلمة المرور 6 أحرف على الأقل'},400);
    const salt=id(),uid=id(),hash=await passwordHash(password,salt);
    try{await env.DB.batch([env.DB.prepare('INSERT INTO users(id,username,password_hash,salt,gems,total_score,created_at) VALUES(?,?,?,?,20,0,?)').bind(uid,username,hash,salt,Date.now()),env.DB.prepare('INSERT INTO game_progress(user_id,current_level,total_wins) VALUES(?,1,0)').bind(uid)]);}catch(e){if(String(e.message||e).toLowerCase().includes('unique'))return json({error:'اسم المستخدم مستخدم بالفعل'},409);throw e;}
    return await loginToken(uid,username,env);
  }
  if(path==='/api/login'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));const username=String(b.username||'').trim(),password=String(b.password||'');
    if(!username||!password)return json({error:'اكتب اسم المستخدم وكلمة المرور'},400);
    const u=await env.DB.prepare('SELECT id,username,password_hash,salt FROM users WHERE username=? COLLATE NOCASE').bind(username).first();
    if(!u)return json({error:'اسم المستخدم أو كلمة المرور غير صحيحة'},401);
    const verified=await verifyPassword(password,u);
    if(!verified.ok)return json({error:'اسم المستخدم أو كلمة المرور غير صحيحة'},401);
    if(verified.rehash){const salt=id(),hash=await passwordHash(password,salt);await env.DB.prepare('UPDATE users SET password_hash=?,salt=? WHERE id=?').bind(hash,salt,u.id).run();}
    return await loginToken(u.id,u.username,env);
  }
  if(path==='/api/logout'&&req.method==='POST'){const token=cookie(req)||req.headers.get('Authorization')?.replace(/^Bearer\s+/i,'');if(token)await env.DB.prepare('DELETE FROM auth_sessions WHERE token_hash=?').bind(await digest(token)).run();return new Response(JSON.stringify({success:true}),{headers:{'content-type':'application/json','set-cookie':'ms_token=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'}});}
  const user=await auth(req,env);
  if(path==='/api/me'){if(!user)return json({user:null});return json({user});}
  if(path==='/api/leaderboard'){await finalizeYesterday(env);const day=dayNow();const rows=await env.DB.prepare('SELECT u.username,d.score,d.completion_time FROM daily_scores d JOIN users u ON u.id=d.user_id WHERE d.played_at=? ORDER BY d.score DESC,d.completion_time ASC LIMIT 20').bind(day).all();const winners=await env.DB.prepare('SELECT u.username,w.day,w.prize_gems FROM daily_winners w JOIN users u ON u.id=w.user_id ORDER BY w.day DESC LIMIT 7').all();return json({day,leaders:rows.results||[],recentWinners:winners.results||[],prize:100});}
  if(!user)return json({error:'سجل الدخول أولًا'},401);
  if(path==='/api/start'&&req.method==='POST'){const level=Math.max(1,Math.min(10,Number(user.current_level)||1));const sid=id();await env.DB.prepare('INSERT INTO play_sessions(id,user_id,level,started_at,found_json) VALUES(?,?,?,?,?)').bind(sid,user.id,level,Date.now(),'[]').run();const L=LEVELS[level-1];return json({sessionId:sid,level,name:L.name,imageA:L.a,imageB:L.b,found:[],seconds:90+level*5});}
  if(path==='/api/find'&&req.method==='POST'){const b=await req.json().catch(()=>({}));const s=await env.DB.prepare('SELECT * FROM play_sessions WHERE id=? AND user_id=? AND finished=0').bind(String(b.sessionId||''),user.id).first();if(!s)return json({error:'الجولة غير صالحة'},404);const found=JSON.parse(s.found_json||'[]'),L=LEVELS[s.level-1],x=Number(b.x),y=Number(b.y);if(!Number.isFinite(x)||!Number.isFinite(y)||x<0||x>1||y<0||y>1)return json({error:'مكان غير صالح'},400);let hit=-1;for(let i=0;i<L.spots.length;i++){const [sx,sy]=L.spots[i];if(!found.includes(i)&&Math.hypot(x-sx,y-sy)<.075){hit=i;break;}}if(hit<0)return json({hit:false,found:found.length});found.push(hit);await env.DB.prepare('UPDATE play_sessions SET found_json=? WHERE id=?').bind(JSON.stringify(found),s.id).run();return json({hit:true,found:found.length,index:hit,complete:found.length===5});}
  if(path==='/api/hint'&&req.method==='POST'){const b=await req.json().catch(()=>({}));const s=await env.DB.prepare('SELECT * FROM play_sessions WHERE id=? AND user_id=? AND finished=0').bind(String(b.sessionId||''),user.id).first();if(!s)return json({error:'الجولة غير صالحة'},404);const found=JSON.parse(s.found_json||'[]'),type=b.type==='time'?'time':'reveal',cost=type==='time'?15:10;if(user.gems<cost)return json({error:'الجواهر غير كافية'},400);const debit=await env.DB.prepare('UPDATE users SET gems=gems-? WHERE id=? AND gems>=?').bind(cost,user.id,cost).run();if(debit.meta?.changes!==1)return json({error:'الجواهر غير كافية'},400);await env.DB.prepare('UPDATE play_sessions SET hints_used=hints_used+1 WHERE id=?').bind(s.id).run();if(type==='time')return json({success:true,type,extraSeconds:30,gems:user.gems-cost});const i=LEVELS[s.level-1].spots.findIndex((_,n)=>!found.includes(n));return json({success:true,type,index:i,location:LEVELS[s.level-1].spots[i],gems:user.gems-cost});}
  if(path==='/api/complete'&&req.method==='POST'){const b=await req.json().catch(()=>({}));const s=await env.DB.prepare('SELECT * FROM play_sessions WHERE id=? AND user_id=? AND finished=0').bind(String(b.sessionId||''),user.id).first();if(!s)return json({error:'الجولة غير صالحة أو منتهية'},404);const found=JSON.parse(s.found_json||'[]');if(found.length!==5)return json({error:'اعثر على الاختلافات الخمسة أولًا'},400);const elapsed=Math.max(1,Math.floor((Date.now()-s.started_at)/1000));const score=Math.max(50,Math.round(500+(s.level*50)-(elapsed*2)-(s.hints_used*35)));const now=dayNow();await env.DB.batch([env.DB.prepare('UPDATE play_sessions SET finished=1 WHERE id=? AND finished=0').bind(s.id),env.DB.prepare('INSERT INTO daily_scores(id,user_id,score,completion_time,played_at) VALUES(?,?,?,?,?)').bind(id(),user.id,score,elapsed,now),env.DB.prepare('UPDATE users SET total_score=total_score+? WHERE id=?').bind(score,user.id),env.DB.prepare('UPDATE game_progress SET current_level=MIN(10,MAX(current_level,?)),total_wins=total_wins+1 WHERE user_id=?').bind(Math.min(10,s.level+1),user.id)]);const updated=await env.DB.prepare('SELECT gems,total_score FROM users WHERE id=?').bind(user.id).first();return json({success:true,score,elapsed,gems:updated.gems,totalScore:updated.total_score,nextLevel:Math.min(10,s.level+1)});}
  return json({error:'Not found'},404);
}
async function loginToken(uid,username,env){const token=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join(''),th=await digest(token);await env.DB.prepare('INSERT INTO auth_sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)').bind(id(),uid,th,Date.now()+30*86400000,Date.now()).run();return new Response(JSON.stringify({success:true,username}),{headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store','set-cookie':`ms_token=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`}});}
export default {async fetch(req,env){try{return await handle(req,env);}catch(e){console.error('meen-elshater worker error:',e?.stack||e);return json({error:'تعذر تنفيذ الطلب بسبب مشكلة في قاعدة البيانات أو الخادم',code:'SERVER_ERROR'},500);}}};
