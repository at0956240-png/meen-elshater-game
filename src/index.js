const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    }
  });

const randomId = () => crypto.randomUUID();

const hex = (buffer) =>
  [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(salt),
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return hex(bits);
}

async function hashToken(token) {
  const data = new TextEncoder().encode(token);
  return hex(await crypto.subtle.digest("SHA-256", data));
}

async function createSession(env, userId) {
  const token = randomId() + randomId();
  const now = Math.floor(Date.now() / 1000);
  const tokenHash = await hashToken(token);

  await env.DB.prepare(`
    INSERT INTO auth_sessions
    (id, user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).bind(
    randomId(),
    userId,
    tokenHash,
    now + 60 * 60 * 24 * 30,
    now
  ).run();

  return token;
}

async function getUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";

  if (!token) return null;

  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(`
    SELECT users.id, users.username, users.gems,
           users.total_score, users.created_at
    FROM auth_sessions
    JOIN users ON users.id = auth_sessions.user_id
    WHERE auth_sessions.token_hash = ?
      AND auth_sessions.expires_at > ?
  `).bind(tokenHash, now).first();

  return session || null;
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
      }
    });
  }

  if (path === "/api/health") {
    try {
      await env.DB.prepare("SELECT 1").first();
      return json({
        success: true,
        worker: "running",
        database: "connected"
      });
    } catch {
      return json({
        success: false,
        worker: "running",
        database: "error"
      }, 500);
    }
  }

  if (path === "/api/register" && request.method === "POST") {
    try {
      const body = await request.json();
      const username = String(body.username || "").trim();
      const password = String(body.password || "");

      if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
        return json({
          success: false,
          message: "اسم المستخدم يجب أن يكون من 3 إلى 20 حرفًا أو رقمًا أو _"
        }, 400);
      }

      if (password.length < 6 || password.length > 128) {
        return json({
          success: false,
          message: "كلمة المرور يجب أن تكون 6 أحرف على الأقل"
        }, 400);
      }

      const existing = await env.DB.prepare(
        "SELECT id FROM users WHERE username = ? COLLATE NOCASE"
      ).bind(username).first();

      if (existing) {
        return json({
          success: false,
          message: "اسم المستخدم مستخدم بالفعل"
        }, 409);
      }

      const id = randomId();
      const salt = randomId();
      const passwordHash = await hashPassword(password, salt);
      const now = Math.floor(Date.now() / 1000);

      await env.DB.prepare(`
        INSERT INTO users
        (id, username, password_hash, salt, gems, total_score, created_at)
        VALUES (?, ?, ?, ?, 0, 0, ?)
      `).bind(id, username, passwordHash, salt, now).run();

      await env.DB.prepare(`
        INSERT INTO game_progress
        (user_id, current_level, total_wins)
        VALUES (?, 1, 0)
      `).bind(id).run();

      const token = await createSession(env, id);

      return json({
        success: true,
        message: "تم إنشاء الحساب بنجاح",
        token,
        user: {
          id,
          username,
          gems: 0,
          total_score: 0
        }
      }, 201);
    } catch (error) {
      return json({
        success: false,
        message: "حدث خطأ أثناء إنشاء الحساب"
      }, 500);
    }
  }

  if (path === "/api/login" && request.method === "POST") {
    try {
      const body = await request.json();
      const username = String(body.username || "").trim();
      const password = String(body.password || "");

      const user = await env.DB.prepare(`
        SELECT id, username, password_hash, salt,
               gems, total_score, created_at
        FROM users
        WHERE username = ? COLLATE NOCASE
      `).bind(username).first();

      if (!user) {
        return json({
          success: false,
          message: "اسم المستخدم أو كلمة المرور غير صحيحة"
        }, 401);
      }

      const passwordHash = await hashPassword(password, user.salt);

      if (passwordHash !== user.password_hash) {
        return json({
          success: false,
          message: "اسم المستخدم أو كلمة المرور غير صحيحة"
        }, 401);
      }

      const token = await createSession(env, user.id);

      return json({
        success: true,
        message: "تم تسجيل الدخول بنجاح",
        token,
        user: {
          id: user.id,
          username: user.username,
          gems: user.gems,
          total_score: user.total_score
        }
      });
    } catch {
      return json({
        success: false,
        message: "حدث خطأ أثناء تسجيل الدخول"
      }, 500);
    }
  }

  if (path === "/api/me" && request.method === "GET") {
    const user = await getUser(request, env);

    if (!user) {
      return json({
        success: false,
        message: "يجب تسجيل الدخول"
      }, 401);
    }

    return json({
      success: true,
      user
    });
  }

  if (path === "/api/logout" && request.method === "POST") {
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";

    if (token) {
      const tokenHash = await hashToken(token);
      await env.DB.prepare(
        "DELETE FROM auth_sessions WHERE token_hash = ?"
      ).bind(tokenHash).run();
    }

    return json({
      success: true,
      message: "تم تسجيل الخروج"
    });
  }

  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      const response = await handleApi(request, env);
      if (response) return response;

      return json({
        success: false,
        message: "المسار غير موجود"
      }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
