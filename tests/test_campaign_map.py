"""수사 지도(12-10) — 줄 배치, 공격 경로, 목표 도달, 채택, 선 출처.

화면은 서버가 정한 줄(n["row"])대로 그리기만 하므로, 그림이 맞는지는 여기서 본다.
"""
from dashboard import campaign, db as db_mod
from dashboard.db import get_db


def _n(i, kind, title, sub="", status="확인", tactic="TA0001"):
    return {"id": i, "kind": kind, "title": title, "sub": sub, "status": status, "tactic": tactic}


def _e(i, src, dst, how="auto"):
    return {"id": i, "src": src, "dst": dst, "how": how, "label": ""}


def _sample():
    nodes = [
        _n(1, "observed", "Apache Tomcat 10.1.1", "https://sesacedu.store/x", tactic="TA0043"),
        _n(2, "cve", "CVE-2025-24813", "apache tomcat 10.1.1", status="코드 확인"),
        _n(3, "cve", "CVE-2021-44228", "log4j-core 2.14.1"),
        _n(4, "finding", "jndi 조회로 응답이 끊김", "https://sesacedu.store/login"),
        _n(5, "finding", "민감 파일 노출: /etc/sesacedu/api.env", "https://sesacedu.store/dl", tactic="TA0007"),
        _n(6, "goal", "서버 장악", status="추정", tactic="TA0002"),
        _n(7, "goal", "서버 비밀값 탈취", status="추정", tactic="TA0009"),
        _n(8, "finding", "관리자 화면 노출", "https://admin.sesacedu.store/", status="추정"),
    ]
    edges = [_e(1, 1, 2), _e(2, 3, 4), _e(3, 4, 6), _e(4, 5, 7), _e(5, 2, 6)]
    return nodes, edges


def test_rows_group_by_host_then_product_and_goals_last():
    nodes, edges = _sample()
    rows = campaign.lay_rows(nodes, edges)
    by = {n["id"]: rows[n["row"]] for n in nodes}
    # 관찰한 버전과 그 CVE 는 대소문자가 달라도 한 제품 줄
    assert by[1]["label"] == "Apache Tomcat 10.1.1"
    assert nodes[0]["row"] == nodes[1]["row"]
    # CVE 에 주소가 없으면 이어진 결과의 호스트를 빌리고, 그 CVE 에서 선이 들어온 결과는 그 제품 줄로
    assert by[3]["group"] == "sesacedu.store"
    assert nodes[3]["row"] == nodes[2]["row"]
    # 선이 없는 결과는 '진단 결과' 줄, 다른 호스트는 다른 묶음
    assert by[5]["label"] == campaign.OTHER_ROW
    assert by[8]["group"] == "admin.sesacedu.store"
    # 목표는 늘 맨 아래 묶음
    assert rows[-1]["group"] == campaign.GOAL_GROUP
    assert {by[6]["group"], by[7]["group"]} == {campaign.GOAL_GROUP}


def test_product_rows_come_before_the_leftover_row_in_a_group():
    nodes, edges = _sample()
    rows = campaign.lay_rows(nodes, edges)
    mine = [r["label"] for r in rows if r["group"] == "sesacedu.store"]
    assert mine[-1] == campaign.OTHER_ROW


def test_attack_path_is_only_confirmed_steps_that_reach_a_goal():
    nodes, edges = _sample()
    path = campaign.attack_path(nodes, edges)
    # 확인 CVE → 확인 결과 → 목표, 확인 결과 → 목표 는 들어간다
    assert {2, 3, 4} <= set(path)
    # 보내는 쪽이 '코드 확인' 이면 굵게 그리지 않는다
    assert 5 not in path
    # 관찰한 버전 → 코드 확인 CVE 도 아니다
    assert 1 not in path


def test_broken_edge_breaks_the_attack_path():
    nodes, edges = _sample()
    edges[2]["how"] = "broken"           # jndi → 서버 장악 이 끊김
    path = campaign.attack_path(nodes, edges)
    assert 3 not in path and 2 not in path   # 그 뒤가 끊기면 앞 선도 목표에 못 닿는다


def test_reach_collects_everything_upstream_of_a_goal():
    nodes, edges = _sample()
    got = campaign.reach(nodes, edges)
    assert set(got[6]) == {1, 2, 3, 4, 6}
    assert set(got[7]) == {5, 7}


def _campaign(app, client):
    with app.app_context():
        d = get_db()
        tid = d.execute("INSERT INTO targets (name, url, created_at) VALUES ('t', 'https://sesacedu.store', '')").lastrowid
        d.commit()
        cid = campaign.create(d, tid, "c")
        a = campaign.add_node(d, cid, "finding", "TA0001", "jndi", ref="1", status="확인")
        g = campaign.add_node(d, cid, "goal", "TA0002", "서버 장악", ref="g", status="추정")
        campaign.add_edge(d, cid, a, g, "이걸로 가능", how="auto")
        return cid, a, g


def test_adopt_turns_auto_edges_on_the_way_into_human(app, client):
    cid, a, g = _campaign(app, client)
    r = client.post(f"/campaigns/{cid}/goals/{g}/adopt")
    assert r.status_code == 200
    assert [e["how"] for e in r.get_json()["edges"]] == ["human"]


def test_edge_kind_must_be_one_of_four(app, client):
    cid, a, g = _campaign(app, client)
    eid = client.post(f"/campaigns/{cid}/goals/{g}/adopt").get_json()["edges"][0]["id"]
    assert client.post(f"/campaigns/{cid}/edges/{eid}", data={"how": "maybe"}).status_code == 400
    got = client.post(f"/campaigns/{cid}/edges/{eid}", data={"how": "hypo"}).get_json()
    assert got["edges"][0]["how"] == "hypo"
    assert got["edges"][0]["label"] == "이걸로 가능"       # 종류만 바꾸면 라벨은 그대로


def test_goal_colour_is_checked(app, client):
    cid, a, g = _campaign(app, client)
    assert client.post(f"/campaigns/{cid}/nodes/{g}", data={"color": "red"}).status_code == 400
    got = client.post(f"/campaigns/{cid}/nodes/{g}", data={"color": "#B5532E"}).get_json()
    assert [n["color"] for n in got["nodes"] if n["id"] == g] == ["#B5532E"]


def test_old_edges_get_their_kind_from_the_label_once(tmp_path):
    from dashboard import create_app
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "DATABASE": str(tmp_path / "m.sqlite3"),
                      "RUNS_DIR": str(tmp_path / "runs"), "CSRF": False})
    with app.app_context():
        d = get_db()
        d.execute("INSERT INTO targets (id, name, url, created_at) VALUES (1, 'T', 'http://127.0.0.1', '')")
        d.execute("INSERT INTO campaigns (id, target_id, name, created_at) VALUES (1, 1, 'c', '')")
        node = ("INSERT INTO campaign_nodes (id, campaign_id, kind, tactic, title, created_at) "
                "VALUES (?, 1, 'finding', 'TA0001', ?, '')")
        for i in (1, 2, 3):
            d.execute(node, [i, str(i)])
        d.execute("INSERT INTO campaign_edges (campaign_id, src, dst, label, how) VALUES (1, 1, 2, '같은 제품', '')")
        d.execute("INSERT INTO campaign_edges (campaign_id, src, dst, label, how) VALUES (1, 2, 3, 'ADMIN 토큰', '')")
        d.execute("DELETE FROM app_settings WHERE key = 'edge_how_backfill'")
        d.commit()
        db_mod.init_db()
        got = [r["how"] for r in d.execute("SELECT how FROM campaign_edges ORDER BY id")]
        assert got == ["auto", "human"]          # 근거 셋이면 자동, 사람이 적은 라벨이면 사람


def test_finding_nodes_carry_their_attack_technique(app, client):
    # 카드가 attack.mitre.org 기법 쪽으로 잇도록 결과 노드에 매핑된 기법을 함께 넘긴다
    with app.app_context():
        d = get_db()
        tid = d.execute("INSERT INTO targets (name, url, created_at) VALUES ('t', 'https://sesacedu.store', '')").lastrowid
        run = d.execute("INSERT INTO runs (target_id, module_id, status, started_at) VALUES (?, 'm', 'done', 'now')",
                        [tid]).lastrowid
        fid = d.execute("INSERT INTO findings (run_id, target_id, module_id, title, severity, location, evidence, "
                        "technique, created_at) VALUES (?, ?, 'm', 'x', 'low', 'https://sesacedu.store/x', '', "
                        "'T1059.001', 'now')", [run, tid]).lastrowid
        d.commit()
        cid = campaign.create(d, tid, "c")
        f = campaign.add_node(d, cid, "finding", "TA0002", "x", ref=str(fid))
        g = campaign.add_node(d, cid, "goal", "TA0040", "목표", ref="g")
        got = {n["id"]: n["technique"] for n in campaign.state(d, cid)["nodes"]}
        assert got == {f: "T1059.001", g: ""}
