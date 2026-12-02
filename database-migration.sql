PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, salt TEXT NOT NULL,
 gems INTEGER NOT NULL DEFAULT 20, total_score INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS game_progress (
 user_id TEXT PRIMARY KEY, current_level INTEGER NOT NULL DEFAULT 1,
 total_wins INTEGER NOT NULL DEFAULT 0,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS daily_scores (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0,
 completion_time INTEGER NOT NULL, played_at TEXT NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS daily_winners (
 day TEXT PRIMARY KEY, user_id TEXT NOT NULL, prize_gems INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS game_levels (
 level INTEGER PRIMARY KEY, image_one TEXT NOT NULL, image_two TEXT NOT NULL,
 differences TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS auth_sessions (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
 expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS play_sessions (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, level INTEGER NOT NULL,
 started_at INTEGER NOT NULL, found_json TEXT NOT NULL DEFAULT '[]',
 hints_used INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_token ON auth_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_daily_scores_day ON daily_scores(played_at, score DESC, completion_time ASC);
CREATE INDEX IF NOT EXISTS idx_play_sessions_user ON play_sessions(user_id, finished);
