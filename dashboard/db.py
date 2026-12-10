import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL DEFAULT 'general',
    name TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    params TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    technique TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS points (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    param TEXT NOT NULL DEFAULT '',
    place TEXT NOT NULL DEFAULT 'path',
    sample TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    module_id TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (target_id, method, url, param, place)
);
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY,
    run_id INTEGER REFERENCES runs(id) ON DELETE CASCADE,
    target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    req_headers TEXT NOT NULL DEFAULT '[]',
    req_body TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0,
    resp_headers TEXT NOT NULL DEFAULT '[]',
    resp_body TEXT NOT NULL DEFAULT '',
    size INTEGER NOT NULL DEFAULT 0,
    ms INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS exchanges_run ON exchanges(run_id);
CREATE TABLE IF NOT EXISTS tool_cache (
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (target_id, module_id, key)
);
CREATE TABLE IF NOT EXISTS point_checks (
    point_id INTEGER NOT NULL REFERENCES points(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (point_id, module_id)
);
-- 수사보드 캠페인: 팀이 고른 노드를 전술 열에 놓고 선으로 잇는다(dashboard/campaign.py)
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    goal TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaign_nodes (
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL DEFAULT '',
    tactic TEXT NOT NULL,
    title TEXT NOT NULL,
    sub TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    -- 보드에 놓인 자리(자유 배치). -1 은 아직 안 정함 — '정렬' 이 놓아 준다
    x REAL NOT NULL DEFAULT -1,
    y REAL NOT NULL DEFAULT -1,
    color TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaign_edges (
    id INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    src INTEGER NOT NULL REFERENCES campaign_nodes(id) ON DELETE CASCADE,
    dst INTEGER NOT NULL REFERENCES campaign_nodes(id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '',
    how TEXT NOT NULL DEFAULT '',
    UNIQUE (src, dst)
);
-- NVD 조회 결과. 버튼을 누를 때만 채운다(dashboard/cve.py)
CREATE TABLE IF NOT EXISTS nvd_cache (
    cpe TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
-- 대시보드 자체의 설정 한 줄짜리들(MCP 토큰, 쓰기 스위치). 사람이 화면에서 켜고 끈다
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
-- MCP 로 누가 무엇을 불렀는지. 연결 탭에 그대로 보인다 — 바깥에서 들어온 손이라 기록을 남긴다
CREATE TABLE IF NOT EXISTS mcp_calls (
    id INTEGER PRIMARY KEY,
    tool TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL DEFAULT 1,
    summary TEXT NOT NULL DEFAULT '',
    called_at TEXT NOT NULL
);
"""

STATUSES = {"open": "미확인", "confirmed": "확인됨", "fixed": "조치됨", "false_positive": "오탐"}


def get_db():
    if "db" not in g:
        # 백그라운드 작업자가 저마다 app_context 를 열어 쓰므로 연결이 여럿이 된다.
        # WAL 은 읽기와 쓰기가 서로를 막지 않게 하고, busy_timeout 은 쓰기가 겹칠 때
        # 바로 'database is locked' 로 죽지 않고 기다리게 한다.
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 10000")
        try:
            g.db.execute("PRAGMA journal_mode = WAL")
        except sqlite3.Error:        # :memory: 등 WAL 이 안 되는 곳은 그냥 둔다
            pass
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# 먼저 만든 DB 에 없던 열 — (테이블, 열, 정의)
MIGRATIONS = [
    ("findings", "last_seen", "TEXT"),
    ("findings", "exchange_id", "INTEGER"),
    ("point_checks", "exchange_id", "INTEGER"),
    ("targets", "headers", "TEXT NOT NULL DEFAULT ''"),
    ("targets", "role", "TEXT NOT NULL DEFAULT ''"),
    # CVSS 벡터만 저장한다. 점수·등급은 벡터에서 계산한다 — 따로 적으면 둘이 어긋난다
    ("findings", "cvss_vector", "TEXT NOT NULL DEFAULT ''"),
    # 백그라운드 실행 — 끝난 뒤에도 무슨 일이 있었는지 남는다
    ("runs", "sent", "INTEGER NOT NULL DEFAULT 0"),
    ("runs", "message", "TEXT NOT NULL DEFAULT ''"),
    # 도구도 뒤에서 돈다 — 화면에 그릴 결과(표·내용)를 끝난 뒤 다시 열 수 있게 남긴다
    ("runs", "result", "TEXT"),
    # 표면 자동 수집 — 있는지 확인한 결과와 위험 점수(11-20)
    ("points", "state", "TEXT NOT NULL DEFAULT ''"),
    ("points", "status", "INTEGER NOT NULL DEFAULT 0"),
    ("points", "evidence", "TEXT NOT NULL DEFAULT ''"),
    ("points", "risk", "INTEGER NOT NULL DEFAULT 0"),
    # 수사보드를 칸에서 **자유 배치**로 바꿨다(11-22 사용자 지시: 칸에 고정돼 자유도가 없다).
    # 카드마다 놓인 자리를 들고 있는다. -1 은 아직 자리를 안 정했다는 뜻 — 그때는 '정렬' 이 놓는다
    ("campaign_nodes", "x", "REAL NOT NULL DEFAULT -1"),
    ("campaign_nodes", "y", "REAL NOT NULL DEFAULT -1"),
    # 수사 지도(12-10): 선이 어디서 왔나(사람·자동·가설·끊김)와 목표마다 고른 색
    ("campaign_edges", "how", "TEXT NOT NULL DEFAULT ''"),
    ("campaign_nodes", "color", "TEXT NOT NULL DEFAULT ''"),
]


# 한 번만 하는 데이터 손질. 칸을 더하는 것(MIGRATIONS)과 달리 값 자체를 옮긴다.
# 한 번 했는지는 app_settings 에 적어 두고 다시 하지 않는다 — 두 번 돌면 자리가 또 밀린다.
ONCE = [
    # 전술 띠를 260 에서 360 으로 넓혔다(11-22: 틈이 좁아 선이 카드에 가렸다). 이미 놓인
    # 카드는 자리가 픽셀로 저장돼 있어, 같은 비율로 밀어 줘야 전과 같은 띠에 남는다.
    ("lane_w_260_to_360",
     "UPDATE campaign_nodes SET x = x * 360.0 / 260.0 WHERE x >= 0"),
    # 선 출처 칸이 생기기 전에 그어진 선 — make_campaign 이 붙이는 근거 셋이면 자동, 아니면 사람
    ("edge_how_backfill",
     "UPDATE campaign_edges SET how = CASE WHEN label IN ('버전이 맞음', '같은 제품', '이걸로 가능') "
     "THEN 'auto' ELSE 'human' END WHERE how = ''"),
]


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    for table, col, ddl in MIGRATIONS:
        if col not in {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
    done = {r["key"] for r in db.execute("SELECT key FROM app_settings")}
    for key, sql in ONCE:
        if key not in done:
            db.execute(sql)
            db.execute("INSERT INTO app_settings (key, value) VALUES (?, 'done')", [key])
    db.commit()
