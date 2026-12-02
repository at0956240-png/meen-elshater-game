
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

const json = (data,status=200,extra={}) => new Response(
  JSON.stringify(data),
  {
    status,
    headers:{
      'content-type':'application/json; charset=utf-8',
      'cache-control':'no-store',
      ...extra
    }
  }
);

const id = () => crypto.randomUUID();

const hex = buffer =>
  [...new Uint8Array(buffer)]
    .map(x=>x.toString(16).padStart(2,'0'))
    .join('');

async function digest(value) {
  return hex(
    await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(value)
    )
  );
}

async function passwordHash(password,salt) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name:'PBKDF2',
      salt:new TextEncoder().encode(salt),
      iterations:100000,
      hash:'SHA-256'
    },
    key,
    256
  );

  return hex(bits);
}

async function verifyPassword(password,user) {
  const modern = await passwordHash(password,user.salt);

  if(modern === user.password_hash) {
    return {ok:true,rehash:false};
  }

  const legacy = [
    await digest(password+user.salt),
    await digest(user.salt+password),
    await digest(password)
  ];

  const matched = legacy.includes(
    String(user.password_hash).toLowerCase()
  );

  return {ok:matched,rehash:matched};
}

function getToken(req) {
  const cookie = (req.headers.get('Cookie') || '')
    .split(';')
    .map(x=>x.trim())
    .find(x=>x.startsWith('ms_token='));

  return cookie
    ? cookie.slice('ms_token='.length)
    : (req.headers.get('Authorization') || '')
        .replace(/^Bearer\s+/i,'');
}

function sessionCookie(token) {
  return `ms_token=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
}

async function createSession(env,uid) {
  const token = Array.from(
    crypto.getRandomValues(new Uint8Array(32)),
    b=>b.toString(16).padStart(2,'0')
  ).join('');

  const tokenHash = await digest(token);
  const now = Date.now();

  await env.DB.prepare(
    `INSERT INTO auth_sessions
    (id,user_id,token_hash,expires_at,created_at)
    VALUES(?,?,?,?,?)`
  ).bind(
    id(),
    uid,
    tokenHash,
    now+30*86400000,
    now
  ).run();

  return token;
}

async function auth(req,env) {
  const token = getToken(req);
  if(!token) return null;

  const tokenHash = await digest(token);

  const row = await env.DB.prepare(`
    SELECT
      u.id,
      u.username,
      u.gems,
      u.total_score,
      p.current_level,
      p.total_wins
    FROM auth_sessions s
    JOIN users u ON u.id=s.user_id
    LEFT JOIN game_progress p ON p.user_id=u.id
    WHERE s.token_hash=? AND s.expires_at>?
  `).bind(tokenHash,Date.now()).first();

  if(!row) return null;

  return {
    ...row,
    current_level:row.current_level || 1,
    total_wins:row.total_wins || 0
  };
}

const dayNow = () => new Date().toISOString().slice(0,10);

async function finalizeYesterday(env) {
  for(let back=1;back<=30;back++) {
    const day = new Date(
      Date.now()-back*86400000
    ).toISOString().slice(0,10);

    const exists = await env.DB.prepare(
      'SELECT day FROM daily_winners WHERE day=?'
    ).bind(day).first();

    if(exists) continue;

    const top = await env.DB.prepare(`
      SELECT user_id
      FROM daily_scores
      WHERE played_at=?
      ORDER BY score DESC, completion_time ASC
      LIMIT 1
    `).bind(day).first();

    if(!top) continue;

    const award = await env.DB.prepare(`
      INSERT OR IGNORE INTO daily_winners
      (day,user_id,prize_gems)
      VALUES(?,?,100)
    `).bind(day,top.user_id).run();

    if(award.meta?.changes===1) {
      await env.DB.prepare(
        'UPDATE users SET gems=gems+100 WHERE id=?'
      ).bind(top.user_id).run();
    }
  }
}

async function handle(req,env) {
  const url = new URL(req.url);
  const path = url.pathname;

  if(!env.DB) {
    throw new Error('D1 binding DB is missing');
  }

  if(path==='/api/health') {
    const tables = await env.DB.prepare(`
      SELECT name
      FROM sqlite_master
      WHERE type='table'
      AND name IN (
        'users',
        'game_progress',
        'daily_scores',
        'daily_winners',
        'auth_sessions',
        'play_sessions'
      )
      ORDER BY name
    `).all();

    return json({
      success:true,
      worker:'running',
      database:'connected',
      tables:(tables.results||[]).map(x=>x.name)
    });
  }

  if(path==='/api/register' && req.method==='POST') {
    const body = await req.json().catch(()=>({}));

    const username = String(body.username||'').trim();
    const password = String(body.password||'');

    if(
      !/^[\p{L}\p{N}_]{3,18}$/u.test(username) ||
      password.length<6 ||
      password.length>100
    ) {
      return json({
        error:'اسم المستخدم 3 إلى 18 حرفًا، وكلمة المرور 6 أحرف على الأقل'
      },400);
    }

    const existing = await env.DB.prepare(
      'SELECT id FROM users WHERE username=? COLLATE NOCASE'
    ).bind(username).first();

    if(existing) {
      return json({error:'اسم المستخدم مستخدم بالفعل'},409);
    }

    const uid = id();
    const salt = id();
    const hash = await passwordHash(password,salt);
    const now = Date.now();

    const token = Array.from(
      crypto.getRandomValues(new Uint8Array(32)),
      b=>b.toString(16).padStart(2,'0')
    ).join('');

    const tokenHash = await digest(token);

    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO users
          (id,username,password_hash,salt,gems,total_score,created_at)
          VALUES(?,?,?,?,20,0,?)
        `).bind(uid,username,hash,salt,now),

        env.DB.prepare(`
          INSERT INTO game_progress
          (user_id,current_level,total_wins)
          VALUES(?,1,0)
        `).bind(uid),

        env.DB.prepare(`
          INSERT INTO auth_sessions
          (id,user_id,token_hash,expires_at,created_at)
          VALUES(?,?,?,?,?)
        `).bind(
          id(),
          uid,
          tokenHash,
          now+30*86400000,
          now
        )
      ]);
    } catch(error) {
      const message = String(error?.message||error);

      if(
        message.toLowerCase().includes('unique') ||
        message.toLowerCase().includes('constraint')
      ) {
        const check = await env.DB.prepare(
          'SELECT id FROM users WHERE username=? COLLATE NOCASE'
        ).bind(username).first();

        if(check) {
          return json({error:'اسم المستخدم مستخدم بالفعل'},409);
        }
      }

      console.error('REGISTER ERROR:',message);
      throw error;
    }

    return json(
      {success:true,username},
      200,
      {'set-cookie':sessionCookie(token)}
    );
  }

  if(path==='/api/login' && req.method==='POST') {
    const body = await req.json().catch(()=>({}));

    const username = String(body.username||'').trim();
    const password = String(body.password||'');

    if(!username || !password) {
      return json({
        error:'اكتب اسم المستخدم وكلمة المرور'
      },400);
    }

    const user = await env.DB.prepare(`
      SELECT id,username,password_hash,salt
      FROM users
      WHERE username=? COLLATE NOCASE
    `).bind(username).first();

    if(!user) {
      return json({
        error:'اسم المستخدم أو كلمة المرور غير صحيحة'
      },401);
    }

    const verified = await verifyPassword(password,user);

    if(!verified.ok) {
      return json({
        error:'اسم المستخدم أو كلمة المرور غير صحيحة'
      },401);
    }

    if(verified.rehash) {
      const salt = id();
      const hash = await passwordHash(password,salt);

      await env.DB.prepare(`
        UPDATE users
        SET password_hash=?,salt=?
        WHERE id=?
      `).bind(hash,salt,user.id).run();
    }

    const token = await createSession(env,user.id);

    return json(
      {success:true,username:user.username},
      200,
      {'set-cookie':sessionCookie(token)}
    );
  }

  if(path==='/api/logout' && req.method==='POST') {
    const token = getToken(req);

    if(token) {
      await env.DB.prepare(
        'DELETE FROM auth_sessions WHERE token_hash=?'
      ).bind(await digest(token)).run();
    }

    return json(
      {success:true},
      200,
      {'set-cookie':'ms_token=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'}
    );
  }

  if(path==='/api/me') {
    const user = await auth(req,env);
    return json({user});
  }

  if(path==='/api/leaderboard') {
    await finalizeYesterday(env);

    const day = dayNow();

    const rows = await env.DB.prepare(`
      SELECT u.username,d.score,d.completion_time
      FROM daily_scores d
      JOIN users u ON u.id=d.user_id
      WHERE d.played_at=?
      ORDER BY d.score DESC,d.completion_time ASC
      LIMIT 20
    `).bind(day).all();

    const winners = await env.DB.prepare(`
      SELECT u.username,w.day,w.prize_gems
      FROM daily_winners w
      JOIN users u ON u.id=w.user_id
      ORDER BY w.day DESC
      LIMIT 7
    `).all();

    return json({
      day,
      leaders:rows.results||[],
      recentWinners:winners.results||[],
      prize:100
    });
  }

  const user = await auth(req,env);

  if(!user) {
    return json({error:'سجل الدخول أولًا'},401);
  }

  if(path==='/api/start' && req.method==='POST') {
    const level = Math.max(
      1,
      Math.min(10,Number(user.current_level)||1)
    );

    const sessionId = id();

    await env.DB.prepare(`
      INSERT INTO play_sessions
      (id,user_id,level,started_at,found_json)
      VALUES(?,?,?,?,?)
    `).bind(
      sessionId,
      user.id,
      level,
      Date.now(),
      '[]'
    ).run();

    const stage = LEVELS[level-1];

    return json({
      sessionId,
      level,
      name:stage.name,
      imageA:stage.a,
      imageB:stage.b,
      found:[],
      seconds:90+level*5
    });
  }

  if(path==='/api/find' && req.method==='POST') {
    const body = await req.json().catch(()=>({}));

    const game = await env.DB.prepare(`
      SELECT *
      FROM play_sessions
      WHERE id=? AND user_id=? AND finished=0
    `).bind(String(body.sessionId||''),user.id).first();

    if(!game) {
      return json({error:'الجولة غير صالحة'},404);
    }

    const found = JSON.parse(game.found_json||'[]');
    const stage = LEVELS[game.level-1];

    const x = Number(body.x);
    const y = Number(body.y);

    if(
      !Number.isFinite(x) ||
      !Number.isFinite(y) ||
      x<0 || x>1 ||
      y<0 || y>1
    ) {
      return json({error:'مكان غير صالح'},400);
    }

    let hit = -1;

    for(let i=0;i<stage.spots.length;i++) {
      const [sx,sy] = stage.spots[i];

      if(
        !found.includes(i) &&
        Math.hypot(x-sx,y-sy)<.075
      ) {
        hit = i;
        break;
      }
    }

    if(hit<0) {
      return json({
        hit:false,
        found:found.length
      });
    }

    found.push(hit);

    await env.DB.prepare(`
      UPDATE play_sessions
      SET found_json=?
      WHERE id=? AND user_id=? AND finished=0
    `).bind(
      JSON.stringify(found),
      game.id,
      user.id
    ).run();

    return json({
      hit:true,
      found:found.length,
      index:hit,
      complete:found.length===5
    });
  }

  if(path==='/api/hint' && req.method==='POST') {
    const body = await req.json().catch(()=>({}));

    const game = await env.DB.prepare(`
      SELECT *
      FROM play_sessions
      WHERE id=? AND user_id=? AND finished=0
    `).bind(String(body.sessionId||''),user.id).first();

    if(!game) {
      return json({error:'الجولة غير صالحة'},404);
    }

    const found = JSON.parse(game.found_json||'[]');

    if(found.length>=5) {
      return json({error:'اكتشفت كل الاختلافات بالفعل'},400);
    }

    const type = body.type==='time' ? 'time' : 'reveal';
    const cost = type==='time' ? 15 : 10;

    const debit = await env.DB.prepare(`
      UPDATE users
      SET gems=gems-?
      WHERE id=? AND gems>=?
    `).bind(cost,user.id,cost).run();

    if(debit.meta?.changes!==1) {
      return json({error:'الجواهر غير كافية'},400);
    }

    await env.DB.prepare(`
      UPDATE play_sessions
      SET hints_used=hints_used+1
      WHERE id=? AND user_id=? AND finished=0
    `).bind(game.id,user.id).run();

    if(type==='time') {
      return json({
        success:true,
        type,
        extraSeconds:30,
        gems:user.gems-cost
      });
    }

    const index = LEVELS[game.level-1].spots.findIndex(
      (_,i)=>!found.includes(i)
    );

    return json({
      success:true,
      type,
      index,
      location:LEVELS[game.level-1].spots[index],
      gems:user.gems-cost
    });
  }

  if(path==='/api/complete' && req.method==='POST') {
    const body = await req.json().catch(()=>({}));

    const game = await env.DB.prepare(`
      SELECT *
      FROM play_sessions
      WHERE id=? AND user_id=? AND finished=0
    `).bind(String(body.sessionId||''),user.id).first();

    if(!game) {
      return json({
        error:'الجولة غير صالحة أو منتهية'
      },404);
    }

    const found = JSON.parse(game.found_json||'[]');

    if(found.length!==5) {
      return json({
        error:'اعثر على الاختلافات الخمسة أولًا'
      },400);
    }

    const elapsed = Math.max(
      1,
      Math.floor((Date.now()-game.started_at)/1000)
    );

    const score = Math.max(
      50,
      Math.round(
        500+
        (game.level*50)-
        (elapsed*2)-
        (game.hints_used*35)
      )
    );

    const today = dayNow();

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE play_sessions
        SET finished=1
        WHERE id=? AND user_id=? AND finished=0
      `).bind(game.id,user.id),

      env.DB.prepare(`
        INSERT INTO daily_scores
        (id,user_id,score,completion_time,played_at)
        VALUES(?,?,?,?,?)
      `).bind(
        id(),
        user.id,
        score,
        elapsed,
        today
      ),

      env.DB.prepare(`
        UPDATE users
        SET total_score=total_score+?
        WHERE id=?
      `).bind(score,user.id),

      env.DB.prepare(`
        UPDATE game_progress
        SET
          current_level=MIN(10,MAX(current_level,?)),
          total_wins=total_wins+1
        WHERE user_id=?
      `).bind(
        Math.min(10,game.level+1),
        user.id
      )
    ]);

    const updated = await env.DB.prepare(`
      SELECT gems,total_score
      FROM users
      WHERE id=?
    `).bind(user.id).first();

    return json({
      success:true,
      score,
      elapsed,
      gems:updated.gems,
      totalScore:updated.total_score,
      nextLevel:Math.min(10,game.level+1)
    });
  }

  return json({error:'Not found'},404);
}

export default {
  async fetch(req,env) {
    try {
      return await handle(req,env);
    } catch(error) {
      console.error(
        'MEEN EL SHATER ERROR:',
        error?.stack || error
      );

      return json({
        error:String(error?.message||'خطأ غير معروف'),
        code:'SERVER_ERROR'
      },500);
    }
  }
};
