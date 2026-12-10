// 후보 목록 — 용도별 탭(단서 · 침투 수단 · 다음 시도 · 직접 추가), 찾기, CVE 거르기.
// 캠페인이 아직 없어도 후보는 둘러볼 수 있어야 하므로 보드 코드와 따로 둔다.
(function () {
  var aside = document.querySelector(".cp-cands");
  if (!aside) return;
  var tabs = aside.querySelectorAll("[data-ctab]");
  var panels = aside.querySelectorAll("[data-cpanel]");
  var q = document.getElementById("cp-q");
  var emptyQ = aside.querySelector(".cp-empty-q");
  var KEY = "cpTab";

  function show(name) {
    tabs.forEach(function (t) { var on = t.dataset.ctab === name; t.classList.toggle("on", on); t.setAttribute("aria-selected", on); });
    panels.forEach(function (p) { p.hidden = p.dataset.cpanel !== name; });
    try { localStorage.setItem(KEY, name); } catch (e) {}
    filter();
  }
  tabs.forEach(function (t) { t.addEventListener("click", function () { show(t.dataset.ctab); }); });

  // CVE 는 많다(Tomcat 10.1.1 만 62개, 9.0 이상만도 19개). 기본은 팀이 다룬 것·실제 악용(KEV)만.
  // data-hot: 2 = 팀·KEV, 1 = CVSS 9.0 이상, 0 = 나머지
  var cveMin = 2;
  aside.querySelectorAll("[data-cvefilter]").forEach(function (b) {
    b.addEventListener("click", function () {
      cveMin = +b.dataset.cvefilter;
      aside.querySelectorAll("[data-cvefilter]").forEach(function (x) { x.classList.toggle("on", x === b); });
      filter();
    });
  });

  function filter() {
    var words = (q && q.value || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
    var panel = aside.querySelector("[data-cpanel]:not([hidden])");
    var shown = 0;
    aside.querySelectorAll(".cp-cand").forEach(function (c) {
      var text = c.textContent.toLowerCase();
      var hit = words.every(function (w) { return text.indexOf(w) >= 0; });
      // 찾는 말이 있으면 거르기보다 찾기가 우선 — 숨은 CVE 도 나온다
      var cveHidden = !words.length && c.dataset.hot != null && +c.dataset.hot < cveMin;
      c.hidden = !hit || cveHidden;
      if (!c.hidden && panel && panel.contains(c)) shown++;
    });
    aside.querySelectorAll(".cp-cves").forEach(function (d) {
      var all = d.querySelectorAll(".cp-cand").length;
      var vis = d.querySelectorAll(".cp-cand:not([hidden])").length;
      var note = d.querySelector(".cp-hidden-note");
      if (note) note.textContent = vis < all ? (all - vis) + "개는 접어 두었습니다 — 위 단추로 넓히거나 찾기에 적으세요" : "";
    });
    if (emptyQ) emptyQ.hidden = !(words.length && panel && panel.dataset.cpanel !== "manual" && !shown);
  }
  if (q) q.addEventListener("input", filter);

  // 자주 쓰는 수동 단계 — 누르면 칸을 채운다(바로 올리지는 않는다: 근거 문서를 적게)
  var manual = document.getElementById("cp-manual");
  aside.querySelectorAll(".cp-preset").forEach(function (b) {
    b.addEventListener("click", function () {
      if (!manual) return;
      manual.title.value = b.dataset.title;
      manual.tactic.value = b.dataset.tactic;
      manual.note.focus();
    });
  });

  var start = "clue";
  try { start = localStorage.getItem(KEY) || start; } catch (e) {}
  if (!aside.querySelector('[data-ctab="' + start + '"]')) start = "clue";
  show(start);
})();

// 수사보드 캠페인 — 수사 지도(12-10 사용자: 참고 화면처럼 깔끔하게).
// 가로는 전술 순서(정찰 → … → 영향), 세로는 개체별 줄(자산 안의 제품 줄, 결과 줄, 맨 아래 목표).
// 줄은 서버(campaign.lay_rows)가 정해 n.row 로 보낸다. 화면은 받은 대로 그리기만 한다 —
// 같은 데이터면 늘 같은 그림이다. 점에 올리면 카드가 미리 보이고, 누르면 카드가 고정돼 고친다.
// 바꿀 때마다 서버에 보내고 돌아온 상태(JSON)로 다시 그린다. 상태의 원본은 늘 서버다.
(function () {
  var pick = document.getElementById("cp-pick");
  if (pick) pick.addEventListener("change", function () { location.href = pick.value; });

  var stateEl = document.getElementById("cp-state");
  var svg = document.getElementById("mp-svg");
  if (!stateEl || !svg) return;

  var state = JSON.parse(stateEl.textContent);
  var base = JSON.parse(document.getElementById("cp-urls").textContent).base;
  var TACTICS = JSON.parse(document.getElementById("mp-tactics").textContent);   // [[id, 영문, 한글] …] 순서대로
  var CSRF = (document.querySelector("meta[name=csrf]") || {}).content || "";
  var NS = "http://www.w3.org/2000/svg";
  var board = document.getElementById("mp-board");
  var scroller = document.getElementById("mp-scroll");
  var zoomer = document.getElementById("mp-zoomer");
  var pop = document.getElementById("mp-pop");
  var chipsEl = document.getElementById("mp-chips");
  var goalsEl = document.getElementById("mp-goals");
  var goalList = document.getElementById("mp-goal-list");
  var foldBtn = document.getElementById("mp-fold");

  // 목표 색 — 고르지 않은 목표는 이 차례로 받는다. 첫 색은 화면의 포인트색과 같다
  var PALETTE = ["#3E6A8E", "#B5532E", "#8E2F3C", "#3E8E57", "#A77B1C", "#6E5A9E"];
  var HOW = { human: "사람 채택", auto: "자동 근거", hypo: "가설", broken: "끊긴 길" };
  var STATUSES = ["확인", "코드 확인", "추정", "미확인"];

  var focus = null;              // 거르고 있는 목표 id(null = 전체)
  var side = false;              // 곁가지 접기
  try { side = localStorage.getItem("mpSide") === "1"; } catch (e) {}
  var pinned = null;             // 카드를 고정한 점 id
  var linking = null;            // 잇기 중인 점 id
  var Z = 1;
  var G = null;                  // 마지막으로 그린 자리 {pos, cols, …}

  // ── 서버 ────────────────────────────────────────────────
  function post(path, data) {
    var body = new URLSearchParams(data || {});
    body.set("_csrf", CSRF);
    return fetch(base + path, { method: "POST", body: body, credentials: "same-origin",
                                headers: { "Accept": "application/json" } })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok) throw new Error(j.error || ("요청이 실패했습니다 (" + r.status + ")"));
          return j;
        });
      })
      .then(function (j) { state = j; render(); return j; })
      .catch(function (e) { alert(e.message); });
  }

  // ── 작은 도구 ───────────────────────────────────────────
  function s(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  // ATT&CK 링크 — 전술은 TA 번호, 기법은 T 번호(하위 기법은 T1059/001 꼴)
  function tacticUrl(ta) { return "https://attack.mitre.org/tactics/" + ta + "/"; }
  function techniqueUrl(t) { return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"; }
  // 카드의 ATT&CK 줄. 미리보기에서는 글자로만 보이고, 고정 카드에서 누를 수 있다
  function attackLinks(n, tac) {
    if (!tac && !n.technique) return;
    var row = h("div", "small mp-pop-attack");
    row.appendChild(h("span", "sub", "ATT&CK "));
    function link(text, href) {
      var a = h("a", "mono", text);
      a.href = href; a.target = "_blank"; a.rel = "noopener";
      row.appendChild(a);
    }
    if (tac) link(tac[0], tacticUrl(tac[0]));
    if (tac && n.technique) row.appendChild(h("span", "sub", " · "));
    if (n.technique) link(n.technique, techniqueUrl(n.technique));
    pop.appendChild(row);
  }
  function h(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function byId(id) { return state.nodes.filter(function (n) { return n.id === id; })[0]; }
  function goals() { return state.nodes.filter(function (n) { return n.kind === "goal"; }); }
  function goalColor(g) {
    if (g.color) return g.color;
    var i = goals().indexOf(g);
    return PALETTE[(i < 0 ? 0 : i) % PALETTE.length];
  }
  // 글자 폭 어림 — 한글은 넓고 영문·숫자는 좁다. 칸에 넘치면 말줄임
  function width(t) {
    var w = 0;
    for (var i = 0; i < t.length; i++) w += /[ᄀ-ᇿ㄰-㆏가-힣]/.test(t[i]) ? 11.4 : 6.6;
    return w;
  }
  // 지도에 쓰는 짧은 이름. 같은 머리말이 줄줄이 붙은 결과('민감 파일 노출: /etc/…')는 잘리면 다 똑같아
  // 보인다(12-10 처음 그려 보니 그랬다) — 머리말을 떼고 가르는 부분만 남긴다. 전체 이름은 카드에 있다.
  //   '민감 파일 노출: /etc/sesacedu/api.env'  → 'api.env'
  //   '경로 조작 퍼징으로 서버 구조 확인 (읽힌 파일 50 · …)' → 괄호 앞까지
  //   같은 끝 이름이 둘 이상이면(sites-available/sesacedu, sites-enabled/sesacedu) 위 폴더까지 붙인다
  function short(n, segs) {
    var t = String(n.title || "");
    var m = t.match(/^[^:]{2,30}:\s*(.+)$/);
    if (m && n.kind === "finding") {
      t = m[1];
      if (/^\/\S+/.test(t)) t = t.replace(/\/+$/, "").split("/").slice(-(segs || 1)).join("/") || t;
    }
    var bare = t.replace(/\s*\([^)]*\)\s*$/, "");
    return bare || t;
  }
  function names(nodes) {
    var out = {}, seen = {};
    nodes.forEach(function (n) { out[n.id] = short(n, 1); seen[out[n.id]] = (seen[out[n.id]] || 0) + 1; });
    nodes.forEach(function (n) { if (seen[out[n.id]] > 1) out[n.id] = short(n, 2); });
    return out;
  }
  function fitLeft(t, px) {
    if (width(t) <= px) return t;
    while (t.length > 1 && width("…" + t) > px) t = t.slice(1);
    return "…" + t;
  }
  function fit(t, px) {
    t = String(t || "");
    if (width(t) <= px) return t;
    while (t.length > 1 && width(t + "…") > px) t = t.slice(0, -1);
    return t + "…";
  }

  // ── 무엇을 보이나 ───────────────────────────────────────
  function visible() {
    var keep = null;
    if (side && goals().length) {
      keep = {};
      Object.keys(state.reach || {}).forEach(function (g) {
        state.reach[g].forEach(function (id) { keep[id] = true; });
      });
    }
    return state.nodes.filter(function (n) { return !keep || keep[n.id]; });
  }
  function inFocus(id) {
    if (focus == null) return true;
    return (state.reach[focus] || []).indexOf(id) >= 0;
  }

  // ── 자리 셈 ─────────────────────────────────────────────
  // 열은 보이는 점이 쓰는 전술만, 전술 순서대로. 칸(줄 × 열)에 점이 여럿이면 위아래로 쌓고,
  // 줄 높이는 가장 많이 쌓인 칸에 맞춘다. 열 폭은 창 폭에 맞춰 늘린다 — 글자를 줄이지 않고
  // 한 화면에 들어오게(확대·축소는 그다음 일이다).
  var LEFT = 160, HEAD = 34, LINE = 24, ROWPAD = 8, GAP = 14, R = 5;
  var first = true;              // 처음 그릴 때 넘치면 창 폭에 맞춰 줄여 둔다

  function layout(nodes) {
    var used = {};
    nodes.forEach(function (n) { used[n.tactic] = true; });
    var cols = TACTICS.filter(function (t) { return used[t[0]]; });
    var colOf = {};
    cols.forEach(function (t, i) { colOf[t[0]] = i; });
    var room = Math.max(600, scroller.clientWidth - 16);
    var COL = Math.max(140, Math.min(250, (room - LEFT) / Math.max(1, cols.length)));

    var rowsUsed = {}, cell = {};
    nodes.forEach(function (n) {
      rowsUsed[n.row] = true;
      var k = n.row + ":" + colOf[n.tactic];
      (cell[k] = cell[k] || []).push(n);
    });
    var rowIds = Object.keys(rowsUsed).map(Number).sort(function (a, b) { return a - b; });
    var depth = {};
    Object.keys(cell).forEach(function (k) {
      var r = +k.split(":")[0];
      depth[r] = Math.max(depth[r] || 0, cell[k].length);
      // 칸 안에서는 종류 차례(관찰 → CVE → 결과 → 목표), 같으면 먼저 놓인 것부터
      cell[k].sort(function (a, b) { return a.id - b.id; });
    });
    var top = {}, y = HEAD + 6, lastGroup = null, groupTop = [];
    rowIds.forEach(function (r) {
      var row = state.rows[r] || { group: "", label: "" };
      if (row.group !== lastGroup) {
        if (lastGroup !== null) y += GAP;
        groupTop.push({ group: row.group, y: y });
        lastGroup = row.group;
      }
      top[r] = y;
      y += depth[r] * LINE + ROWPAD;
    });
    var pos = {};
    Object.keys(cell).forEach(function (k) {
      var r = +k.split(":")[0], c = +k.split(":")[1];
      cell[k].forEach(function (n, i) {
        pos[n.id] = { x: LEFT + c * COL + 16, y: top[r] + ROWPAD / 2 + i * LINE + LINE / 2, col: c };
      });
    });
    return { pos: pos, cols: cols, COL: COL, rows: rowIds, top: top, depth: depth, groups: groupTop,
             w: LEFT + cols.length * COL + 8, h: y + 10 };
  }

  // ── 그리기 ──────────────────────────────────────────────
  function render() {
    var nodes = visible();
    G = layout(nodes);
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    svg.setAttribute("width", G.w);
    svg.setAttribute("height", G.h);
    svg.setAttribute("viewBox", "0 0 " + G.w + " " + G.h);

    // 열 머리와 옅은 세로 안내선
    var grid = s("g", { "class": "mp-grid" }, svg);
    G.cols.forEach(function (t, i) {
      var x = LEFT + i * G.COL;
      s("line", { x1: x, y1: HEAD - 4, x2: x, y2: G.h - 6, "class": "mp-col" }, grid);
      var tx = s("text", { x: x + 8, y: 15, "class": "mp-colname" }, grid);
      tx.textContent = t[2];
      // 전술 ID 는 ATT&CK 전술 쪽으로 가는 링크다(새 탭)
      var a = s("a", { href: tacticUrl(t[0]), target: "_blank", rel: "noopener", "class": "mp-colid-a" }, grid);
      var tl = s("title", {}, a);
      tl.textContent = "ATT&CK 에서 " + t[0] + " 보기";
      var id = s("text", { x: x + 8, y: 27, "class": "mp-colid" }, a);
      id.textContent = t[0];
    });
    // 묶음(자산) 이름과 줄 이름 — 왼쪽 칸
    G.groups.forEach(function (g, i) {
      if (i > 0) s("line", { x1: 8, y1: g.y - GAP / 2, x2: G.w - 4, y2: g.y - GAP / 2, "class": "mp-sep" }, grid);
      var t = s("text", { x: 10, y: g.y + 11, "class": "mp-group" }, grid);
      t.textContent = fit(g.group, LEFT - 20);
    });
    G.rows.forEach(function (r) {
      var row = state.rows[r];
      var firstOfGroup = G.groups.some(function (g) { return g.y === G.top[r]; });
      var t = s("text", { x: 18, y: G.top[r] + ROWPAD / 2 + LINE / 2 + 4 + (firstOfGroup ? 12 : 0),
                          "class": "mp-row" }, grid);
      if (row.label !== "목표") t.textContent = fit(row.label, LEFT - 30);
      s("line", { x1: LEFT, y1: G.top[r] + G.depth[r] * LINE + ROWPAD, x2: G.w - 4,
                  y2: G.top[r] + G.depth[r] * LINE + ROWPAD, "class": "mp-rowline" }, grid);
    });

    // 선 — 공격 경로는 맨 위에 다시 굵게 얹는다
    var onPath = {};
    (state.path || []).forEach(function (id) { onPath[id] = true; });
    var wires = s("g", { "class": "mp-wires" }, svg);
    var top = s("g", { "class": "mp-wires-top" }, svg);
    state.edges.forEach(function (e) {
      var a = G.pos[e.src], b = G.pos[e.dst];
      if (!a || !b) return;
      var back = b.col < a.col;
      var d = wire(a, b);
      var dim = focus != null && !(inFocus(e.src) && inFocus(e.dst));
      var cls = "mp-e " + (back ? "back" : e.how) + (dim ? " mp-dim" : "");
      var p = s("path", { d: d, "class": cls, "data-src": e.src, "data-dst": e.dst }, wires);
      var tip = s("title", {}, p);
      tip.textContent = HOW[e.how] + (e.label ? " — " + e.label : "");
      if (e.how === "broken" && !back) {
        var m = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
        s("path", { d: "M" + (m.x - 4) + " " + (m.y - 4) + "L" + (m.x + 4) + " " + (m.y + 4)
                     + "M" + (m.x + 4) + " " + (m.y - 4) + "L" + (m.x - 4) + " " + (m.y + 4),
                    "class": "mp-cut" + (dim ? " mp-dim" : "") }, wires);
      }
      if (onPath[e.id] && !back && !dim) {
        var g = focus != null ? byId(focus) : null;
        var pp = s("path", { d: d, "class": "mp-e path" }, top);
        if (g) pp.style.stroke = goalColor(g);
      }
    });

    // 점과 이름
    var dots = s("g", { "class": "mp-nodes" }, svg);
    var label_of = names(nodes);
    nodes.forEach(function (n) {
      var p = G.pos[n.id];
      if (!p) return;
      var g = s("g", { "class": "mp-n k-" + n.kind + " st-" + stCls(n.status)
                       + (inFocus(n.id) ? "" : " mp-dim") + (pinned === n.id ? " on" : ""),
                       transform: "translate(" + p.x + "," + p.y + ")", "data-id": n.id, tabindex: 0 }, dots);
      glyph(n, g);
      var label = s("text", { x: n.kind === "goal" ? 12 : 10, y: 4, "class": "mp-label" }, g);
      // 경로 모양 이름은 **앞을** 자른다 — 가르는 것은 끝(파일 이름)이다
      label.textContent = label_of[n.id].indexOf("/") >= 0 ? fitLeft(label_of[n.id], G.COL - 30)
                                                            : fit(label_of[n.id], G.COL - 30);
      if (n.kind === "goal") label.style.fill = goalColor(n);
      g.addEventListener("pointerenter", function () { hover(n.id, true); });
      g.addEventListener("pointerleave", function () { hover(n.id, false); });
      g.addEventListener("click", function (ev) { ev.stopPropagation(); clickNode(n.id); });
      g.addEventListener("keydown", function (ev) { if (ev.key === "Enter") clickNode(n.id); });
    });

    // 처음 열었을 때 가로로 넘치면 창 폭에 맞춘다 — 한눈에 보이는 것이 먼저다(12-10 사용자).
    // 너무 작아져 글자가 안 읽히면(60% 아래) 거기서 멈추고 옆으로 밀어 보게 둔다
    if (first) {
      first = false;
      var room = scroller.clientWidth - 8;
      if (G.w > room) Z = Math.max(0.6, room / G.w);
    }
    zoom(Z, true);
    chips();
    goalPanel();
    markCands();
    if (pinned != null) {
      if (byId(pinned) && G.pos[pinned]) showCard(pinned, true);
      else closeCard();
    }
  }

  function stCls(st) {
    return { "확인": "ok", "코드 확인": "code", "추정": "guess", "미확인": "none" }[st] || "none";
  }

  function glyph(n, g) {
    if (n.kind === "goal") {
      var d = s("path", { d: "M0 -7L7 0L0 7L-7 0Z", "class": "mp-goal" }, g);
      d.style.fill = goalColor(n);
      return;
    }
    if (n.kind === "observed") {
      s("circle", { r: 6, "class": "mp-obs" }, g);
      s("circle", { r: 2.2, "class": "mp-obs-dot" }, g);
      return;
    }
    if (n.kind === "cve") { s("circle", { r: R, "class": "mp-cve" }, g); return; }
    if (n.kind === "finding") { s("circle", { r: R, "class": "mp-fnd" }, g); return; }
    s("rect", { x: -4.5, y: -4.5, width: 9, height: 9, rx: 2, "class": "mp-man" }, g);
  }

  // 선 길 — 오른쪽으로 가면 완만한 곡선, 같은 열이면 오른쪽으로 부풀린 곡선,
  // 앞 전술로 되돌아가면 위로 띄운 곡선(점선, 범례의 '거슬러 간 길')
  function wire(a, b) {
    var x1 = a.x + R + 1, x2 = b.x - R - 1;
    if (b.col > a.col) {
      var dx = Math.max(30, (x2 - x1) / 2);
      return "M" + x1 + " " + a.y + "C" + (x1 + dx) + " " + a.y + " " + (x2 - dx) + " " + b.y + " " + x2 + " " + b.y;
    }
    if (b.col === a.col) {
      var bulge = 26 + Math.min(60, Math.abs(b.y - a.y) / 3);
      return "M" + (a.x - R - 1) + " " + a.y + "C" + (a.x - bulge) + " " + a.y + " " + (b.x - bulge) + " " + b.y
           + " " + (b.x - R - 1) + " " + b.y;
    }
    var lift = Math.min(a.y, b.y) - 30 - Math.min(80, Math.abs(a.x - b.x) / 6);
    return "M" + a.x + " " + (a.y - R) + "C" + a.x + " " + lift + " " + b.x + " " + lift + " " + b.x + " " + (b.y - R);
  }

  // ── 점에 올리기·누르기 ──────────────────────────────────
  function hover(id, on) {
    svg.querySelectorAll(".mp-e").forEach(function (p) {
      var hit = +p.dataset.src === id || +p.dataset.dst === id;
      p.classList.toggle("lit", on && hit);
    });
    if (pinned != null) return;            // 고정한 카드가 있으면 미리보기는 띄우지 않는다
    if (on) showCard(id, false); else closeCard(true);
  }

  function clickNode(id) {
    if (linking != null) {
      var from = linking;
      linking = null;
      board.classList.remove("mp-linking");
      if (from !== id) post("/edges", { src: from, dst: id, label: "", how: "human" });
      return;
    }
    if (pinned === id) { closeCard(); return; }
    pinned = id;
    showCard(id, true);
    svg.querySelectorAll(".mp-n").forEach(function (g) { g.classList.toggle("on", +g.dataset.id === id); });
  }

  // 카드 — 미리보기(올렸을 때)와 고정(눌렀을 때). 고정 카드에서 상태·메모·선을 고친다
  function showCard(id, pin) {
    var n = byId(id);
    if (!n) return;
    pop.innerHTML = "";
    pop.classList.toggle("pinned", pin);
    var head = h("div", "mp-pop-head");
    head.appendChild(h("span", "cp-k", n.kind_label));
    if (n.status) { var st = h("span", "cp-st", n.status); st.dataset.st = n.status; head.appendChild(st); }
    var tac = TACTICS.filter(function (t) { return t[0] === n.tactic; })[0];
    if (tac) head.appendChild(h("span", "sub small", tac[2]));
    if (pin) {
      var x = h("button", "cp-x", "×");
      x.type = "button"; x.title = "닫기";
      x.addEventListener("click", closeCard);
      head.appendChild(x);
    }
    pop.appendChild(head);
    var t = h("div", "mp-pop-title", n.title);
    if (n.kind === "goal") t.style.color = goalColor(n);
    pop.appendChild(t);
    if (n.sub) pop.appendChild(h("div", "sub small mono mp-pop-sub", n.sub));
    attackLinks(n, tac);
    if (!pin) {
      if (n.note) pop.appendChild(h("div", "small mp-pop-note", n.note));
      var ins = state.edges.filter(function (e) { return e.dst === id; }).length;
      var outs = state.edges.filter(function (e) { return e.src === id; }).length;
      pop.appendChild(h("div", "sub small", "들어오는 선 " + ins + " · 나가는 선 " + outs + " — 눌러서 고칩니다"));
    } else {
      editor(n);
    }
    pop.hidden = false;
    place(id);
  }

  function editor(n) {
    var f = h("div", "mp-pop-edit");
    var sel = h("select");
    sel.setAttribute("aria-label", "상태");
    STATUSES.forEach(function (v) {
      var o = h("option", "", v); o.value = v; if (v === n.status) o.selected = true; sel.appendChild(o);
    });
    sel.addEventListener("change", function () { post("/nodes/" + n.id, { status: sel.value }); });
    var row1 = h("label", "mp-field", "상태 ");
    row1.appendChild(sel);
    f.appendChild(row1);
    var note = h("textarea");
    note.rows = 3;
    note.value = n.note || "";
    note.placeholder = "메모·근거 문서 경로";
    var save = h("button", "btn small", "메모 저장");
    save.type = "button";
    save.addEventListener("click", function () { post("/nodes/" + n.id, { note: note.value }); });
    f.appendChild(note);
    f.appendChild(save);

    // 이 점에 닿는 선 — 출처(사람·자동·가설·끊김)와 넘긴 것(라벨)을 고친다
    var mine = state.edges.filter(function (e) { return e.src === n.id || e.dst === n.id; });
    if (mine.length) {
      var ul = h("ul", "mp-pop-edges");
      mine.forEach(function (e) {
        var other = byId(e.src === n.id ? e.dst : e.src);
        var li = h("li");
        li.appendChild(h("span", "mp-dir", e.src === n.id ? "→" : "←"));
        li.appendChild(h("span", "mp-other", fit(other ? other.title : "?", 150)));
        var how = h("select");
        how.setAttribute("aria-label", "선 종류");
        Object.keys(HOW).forEach(function (k) {
          var o = h("option", "", HOW[k]); o.value = k; if (k === e.how) o.selected = true; how.appendChild(o);
        });
        how.addEventListener("change", function () { post("/edges/" + e.id, { how: how.value }); });
        li.appendChild(how);
        var lab = h("input");
        lab.value = e.label || "";
        lab.placeholder = "넘긴 것";
        lab.title = "앞 단계에서 얻어 다음 단계에 넘긴 것(JWT_SECRET, ADMIN 토큰 …)";
        lab.addEventListener("change", function () { post("/edges/" + e.id, { label: lab.value }); });
        li.appendChild(lab);
        var del = h("button", "cp-x", "×");
        del.type = "button"; del.title = "선 지우기";
        del.addEventListener("click", function () { if (confirm("이 선을 지울까요?")) post("/edges/" + e.id + "/delete"); });
        li.appendChild(del);
        ul.appendChild(li);
      });
      f.appendChild(ul);
    }
    var btns = h("div", "mp-pop-btns");
    var link = h("button", "btn small", "다음 점으로 잇기");
    link.type = "button";
    link.title = "누른 뒤 이어 갈 점을 누르세요";
    link.addEventListener("click", function () {
      linking = n.id;
      board.classList.add("mp-linking");
      closeCard();
    });
    var drop = h("button", "btn ghost small danger", "지도에서 빼기");
    drop.type = "button";
    drop.addEventListener("click", function () {
      if (confirm("'" + n.title + "' 을 지도에서 뺄까요? 이어진 선도 지워집니다.")) {
        pinned = null;
        post("/nodes/" + n.id + "/delete");
      }
    });
    btns.appendChild(link);
    btns.appendChild(drop);
    f.appendChild(btns);
    pop.appendChild(f);
  }

  // 카드는 점 오른쪽에, 넘치면 왼쪽에. 위아래는 지도 상자 안으로 맞춘다
  function place(id) {
    var g = svg.querySelector('.mp-n[data-id="' + id + '"]');
    if (!g) return;
    var r = g.getBoundingClientRect(), b = board.getBoundingClientRect();
    var w = pop.offsetWidth, hh = pop.offsetHeight;
    var x = r.right - b.left + 12;
    if (x + w > b.width - 8) x = r.left - b.left - w - 12;
    var y = r.top - b.top - 12;
    y = Math.max(6, Math.min(y, b.height - hh - 6));
    pop.style.left = Math.max(6, x) + "px";
    pop.style.top = y + "px";
  }

  function closeCard(onlyPreview) {
    if (onlyPreview === true && pinned != null) return;
    pinned = null;
    pop.hidden = true;
    svg.querySelectorAll(".mp-n.on").forEach(function (g) { g.classList.remove("on"); });
  }

  board.addEventListener("click", function (e) {
    if (pop.contains(e.target)) return;
    if (linking != null) { linking = null; board.classList.remove("mp-linking"); }
    closeCard();
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { linking = null; board.classList.remove("mp-linking"); closeCard(); }
  });
  scroller.addEventListener("scroll", function () { if (pinned != null) place(pinned); else closeCard(true); });

  // ── 목표 칩 · 목표 목록 ─────────────────────────────────
  function chips() {
    if (!chipsEl) return;
    chipsEl.innerHTML = "";
    var gs = goals();
    if (!gs.length) return;
    var all = h("button", "mp-chip" + (focus == null ? " on" : ""), "목표 전체");
    all.type = "button";
    all.addEventListener("click", function () { focus = null; render(); });
    chipsEl.appendChild(all);
    gs.forEach(function (g) {
      var c = h("button", "mp-chip" + (focus === g.id ? " on" : ""));
      c.type = "button";
      var sw = h("i");
      sw.style.background = goalColor(g);
      c.appendChild(sw);
      c.appendChild(document.createTextNode(g.title));
      c.title = "이 목표로 가는 길만 보기";
      c.addEventListener("click", function () { focus = focus === g.id ? null : g.id; render(); });
      chipsEl.appendChild(c);
    });
  }

  function goalPanel() {
    if (!goalsEl) return;
    var gs = goals();
    goalsEl.hidden = !gs.length;
    goalList.innerHTML = "";
    gs.forEach(function (g) {
      var li = h("li");
      var sw = h("i", "mp-sw");
      sw.style.background = goalColor(g);
      li.appendChild(sw);
      li.appendChild(h("b", "", g.title));
      if (g.status) { var st = h("span", "cp-st", g.status); st.dataset.st = g.status; li.appendChild(st); }
      var auto = state.edges.filter(function (e) {
        var ids = state.reach[g.id] || [];
        return e.how === "auto" && ids.indexOf(e.src) >= 0 && ids.indexOf(e.dst) >= 0;
      }).length;
      li.appendChild(h("span", "sub small mp-why", (g.sub ? g.sub + " · " : "") + (g.note || "")));
      var adopt = h("button", "btn small", auto ? "채택 (" + auto + ")" : "채택됨");
      adopt.type = "button";
      adopt.disabled = !auto;
      adopt.title = "이 목표로 가는 길의 자동 근거 선 " + auto + "개를 사람 채택으로 올립니다";
      adopt.addEventListener("click", function () { post("/goals/" + g.id + "/adopt"); });
      var edit = h("button", "btn ghost small", "이름·색 바꾸기");
      edit.type = "button";
      edit.addEventListener("click", function () { renameGoal(li, g); });
      li.appendChild(adopt);
      li.appendChild(edit);
      goalList.appendChild(li);
    });
  }

  function renameGoal(li, g) {
    if (li.querySelector(".mp-rename")) return;
    var box = h("div", "mp-rename");
    var name = h("input");
    name.value = g.title;
    name.setAttribute("aria-label", "목표 이름");
    box.appendChild(name);
    var chosen = goalColor(g);
    PALETTE.forEach(function (c) {
      var b = h("button", "mp-swatch" + (c === chosen ? " on" : ""));
      b.type = "button";
      b.style.background = c;
      b.title = c;
      b.addEventListener("click", function () {
        chosen = c;
        box.querySelectorAll(".mp-swatch").forEach(function (x) { x.classList.toggle("on", x === b); });
      });
      box.appendChild(b);
    });
    var ok = h("button", "btn small", "저장");
    ok.type = "button";
    ok.addEventListener("click", function () { post("/nodes/" + g.id, { title: name.value, color: chosen }); });
    box.appendChild(ok);
    li.appendChild(box);
    name.focus();
  }

  // 이미 올린 후보는 흐리게 — 같은 것을 또 찾지 않게
  function markCands() {
    var on = {};
    state.nodes.forEach(function (n) { on[n.kind + "|" + n.ref] = true; });
    document.querySelectorAll(".cp-cand[data-kind]").forEach(function (c) {
      c.classList.toggle("on-board", !!on[c.dataset.kind + "|" + c.dataset.ref]);
    });
  }

  // ── 확대·축소 ───────────────────────────────────────────
  // 처음에는 100%(열 폭을 창에 맞춰 늘렸으니 글자가 또렷하다). '전체 맞춤' 은 가로·세로를
  // 둘 다 창에 넣는다. 아래 끝은 0.1 — 그때는 지도처럼 모양만 본다.
  function zoom(to, quiet) {
    Z = Math.max(0.1, Math.min(2, Math.round(to * 100) / 100));
    svg.style.transform = "scale(" + Z + ")";
    svg.style.transformOrigin = "0 0";
    zoomer.style.width = (G ? G.w * Z : 0) + "px";
    zoomer.style.height = (G ? G.h * Z : 0) + "px";
    var at = document.getElementById("cp-zoom-at");
    if (at) at.textContent = Math.round(Z * 100) + "%";
    if (!quiet && pinned != null) place(pinned);
  }
  document.querySelectorAll("[data-zoom]").forEach(function (b) {
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      var how = b.dataset.zoom, step = Z <= 0.4 ? 0.05 : 0.1;
      if (how === "in") zoom(Z + step);
      else if (how === "out") zoom(Z - step);
      else {
        zoom(Math.min(1, (scroller.clientWidth - 8) / G.w, (scroller.clientHeight - 8) / G.h));
        scroller.scrollTop = 0; scroller.scrollLeft = 0;
      }
    });
  });
  // 접힌 동안에는 버튼이 '펼치기' 가 된다 — 누르면 무엇이 되는지를 글자로 보여 준다
  function foldLabel() {
    foldBtn.setAttribute("aria-pressed", side ? "true" : "false");
    foldBtn.classList.toggle("on", side);
    foldBtn.textContent = side ? "곁가지 펼치기" : "곁가지 접기";
    foldBtn.title = side ? "숨긴 곁가지 점을 다시 보여 줍니다"
                         : "어느 목표로도 이어지지 않는 점을 숨깁니다";
  }
  if (foldBtn) {
    foldLabel();
    foldBtn.addEventListener("click", function () {
      side = !side;
      try { localStorage.setItem("mpSide", side ? "1" : "0"); } catch (e) {}
      foldLabel();
      render();
    });
  }

  // ── 후보를 지도에 떨어뜨리기 ────────────────────────────
  // 떨어진 자리의 열이 전술이 된다. 열이 없는 곳(왼쪽 이름 칸, 빈 지도)이면 후보의 전술 그대로
  document.querySelectorAll(".cp-cand[draggable=true]").forEach(function (c) {
    c.addEventListener("dragstart", function (e) {
      var d = c.dataset;
      e.dataTransfer.setData("text/plain", JSON.stringify({
        kind: d.kind, ref: d.ref, tactic: d.tactic, title: d.title, sub: d.sub || "",
        status: d.status || "", note: d.note || "" }));
      e.dataTransfer.effectAllowed = "copy";
      board.classList.add("over");
    });
    c.addEventListener("dragend", function () { board.classList.remove("over"); });
  });
  board.addEventListener("dragover", function (e) { e.preventDefault(); });
  board.addEventListener("drop", function (e) {
    e.preventDefault();
    board.classList.remove("over");
    var data;
    try { data = JSON.parse(e.dataTransfer.getData("text/plain")); } catch (err) { return; }
    var r = svg.getBoundingClientRect();
    var x = (e.clientX - r.left) / Z;
    var i = Math.floor((x - LEFT) / G.COL);
    if (x > LEFT && G.cols[i]) data.tactic = G.cols[i][0];
    post("/nodes", data);
  });

  // ── 수동 단계 ───────────────────────────────────────────
  var manual = document.getElementById("cp-manual");
  if (manual) manual.addEventListener("submit", function (e) {
    e.preventDefault();
    var f = new FormData(manual);
    post("/nodes", { kind: "manual", ref: "", tactic: f.get("tactic"), title: f.get("title"),
                     status: f.get("status"), note: f.get("note") || "" })
      .then(function () { manual.reset(); });
  });

  // 창 폭이 바뀌면 열 폭을 다시 셈한다. 탭을 바꿔 숨어 있던 지도가 보일 때도
  var t = null;
  window.addEventListener("resize", function () { clearTimeout(t); t = setTimeout(render, 120); });
  document.querySelectorAll(".tabs .tab").forEach(function (b) {
    b.addEventListener("click", function () { setTimeout(render, 0); });
  });
  render();
})();
