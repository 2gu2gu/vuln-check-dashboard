"""캠페인 — 팀이 후보 중에서 골라 전술 열에 놓고 선으로 잇는 공격 흐름.

수사보드의 '확인됨·제안' 은 대시보드가 늘어놓는 재료다. 캠페인은 그 재료로 **팀이 정한** 흐름이다.
그래서 노드는 무엇이든 팀이 놓은 것만, 선도 팀이 그은 것만 있다. 대시보드가 기법 사이를
자동으로 잇지 않는다(그 데이터를 갖고 있지 않다 — board.py 머리 주석).

노드 종류
    finding   딸깍이 결과 한 줄       ref = findings.id
    observed  관찰한 제품/버전        ref = "Apache Tomcat 10.1.1"
    cve       CVE 후보(NVD·팀)       ref = "CVE-2025-24813"
    module    아직 안 돌린 모듈        ref = 모듈 id
    manual    딸깍이 밖에서 한 단계     ref = "" (셸·C2·DB 백업 등. note 에 근거 문서)

노드는 놓을 때의 제목·상태를 **복사해 둔다**. 결과를 지우거나 다시 돌려도 발표용 흐름이 깨지지 않게.
선의 label 은 '앞 단계에서 얻어 다음 단계에 넘긴 것'(JWT_SECRET, ADMIN 토큰 …)을 적는 자리다.
"""
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .attack import TACTIC_NAME, TACTIC_ORDER

KINDS = {"finding": "결과", "observed": "관찰한 버전", "cve": "CVE", "module": "모듈", "manual": "수동",
         # 공격이 **무엇을 얻는 일인가** — 정보 탈취·세션 탈취·서버 장악 같은 것(11-22 사용자 지시:
         # 캠페인스럽게). 결과에서 '이걸로 가능' 선이 들어온다. 사람이 손으로도 놓는다
         "goal": "목표"}
STATUSES = ("확인", "코드 확인", "추정", "미확인")

# 선이 어디서 왔나 — 수사 지도에서 선 모양을 가른다(12-10 사용자: 참고 화면처럼).
#   human   사람이 그었거나, 자동으로 그어진 것을 사람이 채택했다      진한 실선
#   auto    make_campaign(MCP)이 근거를 들어 그었다                    옅은 실선
#   hypo    아직 가설 — 이어질 것 같지만 확인 전                        점선
#   broken  끊긴 길 — 버전은 맞는데 조건이 안 맞아 여기서 막힌다        회색, 가운데 ×
EDGE_HOW = {"human": "사람 채택", "auto": "자동 근거", "hypo": "가설", "broken": "끊긴 길"}
# make_campaign 이 붙이는 근거 셋. 칸이 생기기 전에 그어진 선은 이 라벨로 자동인지 가린다(db.ONCE)
AUTO_LABELS = ("버전이 맞음", "같은 제품", "이걸로 가능")


def _now():
    return datetime.now(timezone.utc).isoformat()


def for_target(db, tid):
    return db.execute("SELECT * FROM campaigns WHERE target_id = ? ORDER BY id", [tid]).fetchall()


def create(db, tid, name, goal=""):
    cur = db.execute("INSERT INTO campaigns (target_id, name, goal, created_at) VALUES (?, ?, ?, ?)",
                     [tid, name.strip()[:80], goal.strip()[:200], _now()])
    db.commit()
    return cur.lastrowid


def rename(db, cid, name, goal=""):
    """캠페인 이름과 목표 한 줄을 고친다. 길이는 create 와 같은 자를 쓴다 — 어긋나면
    만들 때는 들어가고 고칠 때는 잘리는 일이 생긴다."""
    name = name.strip()[:80]
    if not name:
        raise ValueError("캠페인 이름을 적으세요")
    db.execute("UPDATE campaigns SET name = ?, goal = ? WHERE id = ?", [name, goal.strip()[:200], cid])
    db.commit()
    return name


def state(db, cid):
    """화면이 그리는 전부: 캠페인, 노드, 선, 쓰인 전술 열."""
    c = db.execute("SELECT * FROM campaigns WHERE id = ?", [cid]).fetchone()
    if not c:
        return None
    nodes = [dict(r) for r in db.execute("SELECT * FROM campaign_nodes WHERE campaign_id = ? ORDER BY id", [cid])]
    edges = [dict(r) for r in db.execute("SELECT * FROM campaign_edges WHERE campaign_id = ? ORDER BY id", [cid])]
    # 결과 노드는 그 결과가 매핑된 ATT&CK 기법을 함께 넘긴다 — 카드에서 attack.mitre.org 로 잇는다
    fids = [n["ref"] for n in nodes if n["kind"] == "finding" and str(n["ref"]).isdigit()]
    tech = {}
    if fids:
        q = "SELECT id, technique FROM findings WHERE id IN (%s)" % ",".join("?" * len(fids))
        tech = {str(r["id"]): r["technique"] or "" for r in db.execute(q, fids)}
    for n in nodes:
        n["kind_label"] = KINDS.get(n["kind"], n["kind"])
        n["technique"] = tech.get(str(n["ref"]), "") if n["kind"] == "finding" else ""
    for e in edges:
        e["how"] = e.get("how") or "human"
    # 자리를 아직 안 정한 카드(-1)는 여기서 띠 안에 놓아 준다 — 화면이 빈 자리를 몰라도 되게
    blank = [n for n in nodes if n["x"] < 0 or n["y"] < 0]
    if blank:
        spots = {nid: (x, y) for nid, x, y in arrange(nodes)}
        for n in blank:
            n["x"], n["y"] = spots.get(n["id"], (0.0, float(TOP)))
        place(db, cid, [(n["id"], n["x"], n["y"]) for n in blank])
    rows = lay_rows(nodes, edges)
    return {"id": c["id"], "name": c["name"], "goal": c["goal"], "target_id": c["target_id"],
            "nodes": nodes, "edges": edges, "rows": rows,
            "path": attack_path(nodes, edges), "reach": reach(nodes, edges),
            "tactics": sorted({n["tactic"] for n in nodes}, key=lambda t: TACTIC_ORDER.get(t, 99))}


# ── 수사 지도 ────────────────────────────────────────────────
# 가로는 전술 순서(정찰 → … → 영향), 세로는 **개체별 줄**이다 — 자산(호스트) 묶음 안에
# 제품 줄(Tomcat 10.1.1, log4j-core 2.14.1 …), 그 밖의 결과 줄, 맨 아래 목표 줄.
# 참고 화면(포렌식 도구의 수사 지도)이 '시간 × 개체' 로 그리던 것을 딸깍이 데이터에 옮겼다.
# 줄은 서버가 정한다 — 화면은 받은 대로 그리기만 해서, 같은 데이터면 늘 같은 그림이 나온다.
_URL = re.compile(r"https?://[^\s/?#<>]+")
_KIND_ORDER = {"observed": 0, "cve": 1, "module": 2, "finding": 3, "manual": 4, "goal": 5}
GOAL_GROUP = "목표"
OTHER_ROW = "진단 결과"


def _host(text) -> str:
    m = _URL.search(text or "")
    return (urlsplit(m.group(0)).hostname or "") if m else ""


def _product(n) -> str:
    """이 노드가 어느 제품 이야기인가. 관찰한 버전은 제목, CVE 는 부제(제품·버전)가 제품이다."""
    if n["kind"] == "observed":
        return n["title"]
    if n["kind"] == "cve":
        return n["sub"] or ""
    return ""


def lay_rows(nodes, edges) -> list:
    """노드마다 줄을 정해 n["row"] 에 번호를 넣고, 줄 목록 [{group, label}] 을 돌려준다.

    - 호스트는 노드 글(주소)에서 뽑는다. CVE 처럼 주소가 없으면 이어진 노드의 호스트를 빌린다
      (관찰한 버전을 먼저 본다). 그래도 없으면 가장 많이 나온 호스트에 둔다.
    - 결과는 CVE 에서 선이 들어오면 그 CVE 의 제품 줄에, 아니면 '진단 결과' 줄에 놓인다.
    - 제품 이름은 대소문자·띄어쓰기를 무시하고 같은 줄로 본다(관찰한 'Apache Tomcat 10.1.1' 과
      CVE 부제 'apache tomcat 10.1.1' 이 한 줄).
    """
    by = {n["id"]: n for n in nodes}
    near = {n["id"]: [] for n in nodes}
    into = {n["id"]: [] for n in nodes}
    for e in edges:
        if e["src"] in by and e["dst"] in by:
            near[e["src"]].append(e["dst"])
            near[e["dst"]].append(e["src"])
            into[e["dst"]].append(e["src"])

    host = {n["id"]: _host(n["sub"]) or _host(n["title"]) for n in nodes}
    for n in nodes:
        if not host[n["id"]] and n["kind"] != "goal":
            got = sorted((m for m in near[n["id"]] if host.get(m)),
                         key=lambda m: _KIND_ORDER.get(by[m]["kind"], 9))
            if got:
                host[n["id"]] = host[got[0]]
    seen = [h for h in host.values() if h]
    common = max(set(seen), key=seen.count) if seen else "대상"
    prod = {n["id"]: _product(n) for n in nodes}
    for n in nodes:
        if n["kind"] == "finding" and not prod[n["id"]]:
            src = [m for m in into[n["id"]] if by[m]["kind"] == "cve" and prod[m]]
            if src:
                prod[n["id"]] = prod[src[0]]

    def key(s):
        return re.sub(r"\s+", " ", (s or "").strip().lower())

    order = sorted(nodes, key=lambda n: (TACTIC_ORDER.get(n["tactic"], 99), _KIND_ORDER.get(n["kind"], 9), n["id"]))
    groups, rows, index = [], [], {}
    for n in order:
        if n["kind"] == "goal":
            g, label, k = GOAL_GROUP, GOAL_GROUP, (GOAL_GROUP, "")
        else:
            g = host[n["id"]] or common
            label = prod[n["id"]] or OTHER_ROW
            k = (g, key(label))
        if g not in groups:
            groups.append(g)
        if k not in index:
            index[k] = len(rows)
            rows.append({"group": g, "label": label, "key": k})
        n["row"] = index[k]
    # 묶음 순서 → 묶음 안에서 제품 줄 먼저, '진단 결과' 줄 다음. 목표 묶음은 늘 맨 아래
    first = list(groups)                 # 정렬하는 동안에는 목록이 비어 보여 index 를 못 쓴다
    groups.sort(key=lambda g: (g == GOAL_GROUP, first.index(g)))
    ranked = sorted(range(len(rows)), key=lambda i: (groups.index(rows[i]["group"]),
                                                      rows[i]["label"] == OTHER_ROW, i))
    renum = {old: new for new, old in enumerate(ranked)}
    for n in nodes:
        n["row"] = renum[n["row"]]
    return [{"group": rows[i]["group"], "label": rows[i]["label"]} for i in ranked]


def attack_path(nodes, edges) -> list:
    """'확인' 만으로 목표까지 이어지는 선의 id 목록 — 수사 지도에서 굵게 그린다.

    선 하나가 들어가려면 보내는 쪽이 '확인' 이고, 받는 쪽이 '확인' 이거나 목표여야 하며,
    그 받는 쪽에서 다시 같은 조건의 선을 따라 목표에 닿아야 한다. 끊긴 길은 넣지 않는다.
    """
    by = {n["id"]: n for n in nodes}
    ok = [e for e in edges if e["src"] in by and e["dst"] in by and e.get("how") != "broken"
          and by[e["src"]]["status"] == "확인"
          and (by[e["dst"]]["status"] == "확인" or by[e["dst"]]["kind"] == "goal")]
    live = {n["id"] for n in nodes if n["kind"] == "goal"}
    path, grew = set(), True
    while grew:
        grew = False
        for e in ok:
            if e["id"] not in path and e["dst"] in live:
                path.add(e["id"])
                live.add(e["src"])
                grew = True
    return sorted(path)


def reach(nodes, edges) -> dict:
    """목표마다 거기까지 이어지는 노드 전부 {목표 id: [id …]} — 목표 칩과 곁가지 접기가 쓴다."""
    back = {}
    for e in edges:
        back.setdefault(e["dst"], []).append(e["src"])
    out = {}
    for g in (n for n in nodes if n["kind"] == "goal"):
        got, todo = {g["id"]}, [g["id"]]
        while todo:
            for s in back.get(todo.pop(), []):
                if s not in got:
                    got.add(s)
                    todo.append(s)
        out[g["id"]] = sorted(got)
    return out


def adopt(db, cid, gid):
    """그 목표로 가는 길의 **자동 근거** 선을 사람 채택으로 올린다(가설·끊긴 길은 그대로)."""
    got = state(db, cid)
    ids = set(got["reach"].get(gid, []))
    if not ids:
        raise LookupError
    n = 0
    for e in got["edges"]:
        if e["how"] == "auto" and e["src"] in ids and e["dst"] in ids:
            db.execute("UPDATE campaign_edges SET how = 'human' WHERE id = ?", [e["id"]])
            n += 1
    db.commit()
    return n


def _clean(kind, tactic, title, status):
    if kind not in KINDS:
        raise ValueError("노드 종류가 맞지 않습니다")
    if tactic not in TACTIC_NAME:
        raise ValueError("전술이 맞지 않습니다")
    if not (title or "").strip():
        raise ValueError("제목이 비었습니다")
    if status and status not in STATUSES:
        raise ValueError("상태는 확인·코드 확인·추정·미확인 중 하나입니다")


def add_node(db, cid, kind, tactic, title, ref="", sub="", status="", note="", x=None, y=None):
    _clean(kind, tactic, title, status)
    if kind != "manual" and ref:
        # 같은 것을 두 번 올리면 선이 어디로 가는지 헷갈린다 — 같은 열이면 그대로 둔다
        dup = db.execute("SELECT id FROM campaign_nodes WHERE campaign_id = ? AND kind = ? AND ref = ? AND tactic = ?",
                         [cid, kind, ref, tactic]).fetchone()
        if dup:
            return dup["id"]
    cur = db.execute(
        "INSERT INTO campaign_nodes (campaign_id, kind, ref, tactic, title, sub, status, note, x, y, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [cid, kind, str(ref)[:200], tactic, title.strip()[:200], (sub or "")[:300], status or "",
         (note or "")[:500], float(x) if x is not None else -1.0, float(y) if y is not None else -1.0, _now()])
    db.commit()
    return cur.lastrowid


def update_node(db, cid, nid, **kw):
    row = db.execute("SELECT * FROM campaign_nodes WHERE id = ? AND campaign_id = ?", [nid, cid]).fetchone()
    if not row:
        raise LookupError
    vals = {k: kw[k] for k in ("tactic", "status", "note", "title", "color") if kw.get(k) is not None}
    if vals.get("color") and not re.fullmatch(r"#[0-9a-fA-F]{6}", vals["color"]):
        raise ValueError("색은 #RRGGBB 로 적습니다")
    _clean(row["kind"], vals.get("tactic", row["tactic"]), vals.get("title", row["title"]),
           vals.get("status", row["status"]))
    for k, v in vals.items():
        db.execute(f"UPDATE campaign_nodes SET {k} = ? WHERE id = ?", [v[:500], nid])
    # 자리는 글자가 아니다 — 자르지 않고 수로 넣는다(자유 배치, 11-22)
    for k in ("x", "y"):
        if kw.get(k) is not None:
            db.execute(f"UPDATE campaign_nodes SET {k} = ? WHERE id = ?", [float(kw[k]), nid])
    db.commit()


# ── 자리 ────────────────────────────────────────────────────
# 칸에 고정하지 않는다. 대신 전술마다 **띠**(세로 구역)를 두고, 카드가 놓인 x 로 어느 전술인지
# 정한다(11-22 사용자: 자유 배치여도 전술 구분은 보여야 한다). 정렬은 그 띠 안에 가지런히 쌓는다.
LANE_W = 360          # 전술 띠 하나의 너비. 카드(220)보다 넉넉해야 띠 사이로 선이 지난다
                      # — 260 일 때는 틈이 40px 뿐이라 선이 카드에 가려 안 보였다(11-22 사용자)
LANE_PAD = 20         # 띠 안쪽 여백
CARD_W = 220
ROW_H = 132           # 카드 한 장이 차지하는 세로
TOP = 54              # 띠 머리(전술 이름) 아래부터


def lane_x(tactic) -> float:
    """그 전술 띠의 왼쪽 x."""
    return TACTIC_ORDER.get(tactic, len(TACTIC_ORDER)) * LANE_W


def tactic_at(x) -> str:
    """x 가 어느 띠에 떨어지는가 → 전술. 보드 밖이면 양 끝 띠로 본다."""
    order = sorted(TACTIC_ORDER, key=lambda t: TACTIC_ORDER[t])
    i = int(max(0, min(len(order) - 1, (float(x) + CARD_W / 2) // LANE_W)))
    return order[i]


def arrange(nodes) -> list:
    """카드를 전술 띠 안에 가지런히 놓는다 → [(id, x, y)].

    같은 띠에 여럿이면 위에서부터 쌓고, 한 줄에 너무 길어지면 띠 안에서 두 줄로 나눈다.
    사람이 끌어 둔 자리는 '정렬' 을 누를 때만 바뀐다.
    """
    by_lane = {}
    for n in sorted(nodes, key=lambda n: (TACTIC_ORDER.get(n["tactic"], 99), n["id"])):
        by_lane.setdefault(n["tactic"], []).append(n)
    out = []
    for tactic, got in by_lane.items():
        left = lane_x(tactic) + LANE_PAD
        for i, n in enumerate(got):
            out.append((n["id"], float(left), float(TOP + i * ROW_H)))
    return out


def place(db, cid, spots):
    """[(id, x, y)] 를 한 번에 저장한다 — 정렬 단추가 쓴다."""
    for nid, x, y in spots:
        db.execute("UPDATE campaign_nodes SET x = ?, y = ? WHERE id = ? AND campaign_id = ?",
                   [float(x), float(y), nid, cid])
    db.commit()


def delete_node(db, cid, nid):
    db.execute("DELETE FROM campaign_nodes WHERE id = ? AND campaign_id = ?", [nid, cid])
    db.commit()


def add_edge(db, cid, src, dst, label="", how="human"):
    if src == dst:
        raise ValueError("같은 노드끼리는 잇지 않습니다")
    if how not in EDGE_HOW:
        raise ValueError("선 종류는 사람 채택·자동 근거·가설·끊긴 길 중 하나입니다")
    ids = {r["id"] for r in db.execute("SELECT id FROM campaign_nodes WHERE campaign_id = ? AND id IN (?, ?)",
                                         [cid, src, dst])}
    if ids != {src, dst}:
        raise LookupError
    db.execute("INSERT INTO campaign_edges (campaign_id, src, dst, label, how) VALUES (?, ?, ?, ?, ?) "
               "ON CONFLICT (src, dst) DO UPDATE SET label = excluded.label, how = excluded.how",
               [cid, src, dst, (label or "").strip()[:120], how])
    db.commit()


def update_edge(db, cid, eid, label=None, how=None):
    if how is not None and how not in EDGE_HOW:
        raise ValueError("선 종류는 사람 채택·자동 근거·가설·끊긴 길 중 하나입니다")
    if label is not None:
        db.execute("UPDATE campaign_edges SET label = ? WHERE id = ? AND campaign_id = ?",
                   [label.strip()[:120], eid, cid])
    if how is not None:
        db.execute("UPDATE campaign_edges SET how = ? WHERE id = ? AND campaign_id = ?", [how, eid, cid])
    db.commit()


def delete_edge(db, cid, eid):
    db.execute("DELETE FROM campaign_edges WHERE id = ? AND campaign_id = ?", [eid, cid])
    db.commit()


def delete(db, cid):
    db.execute("DELETE FROM campaigns WHERE id = ?", [cid])
    db.commit()
