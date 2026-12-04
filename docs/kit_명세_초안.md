# `kit.yaml` 명세 — 초안 1

작성 2026-12-04. 상태 **초안**. 킷 셋(Log4Shell, Tomcat CVE-2025-24813, React2Shell)을 이 명세로
적어 보고 굳힌다. 킷 저장소가 생기면 정본은 그쪽이다. 예시는 [`kit.example.yaml`](kit.example.yaml).

킷 하나는 CVE 하나다. 딸깍이는 `kit.yaml` 만 읽는다 — README 와 랩은 사람과 킷 시험이 쓴다.

## 칸

| 칸 | 꼭 | 뜻 |
|---|---|---|
| `schema` | ✓ | 명세 판 번호. 지금은 `1` |
| `id` | ✓ | `CVE-2021-44228`. CVE 가 없으면 `GHSA-…` 나 `X-이름` |
| `aliases` | | 흔히 부르는 이름 — `Log4Shell` |
| `title` | ✓ | 한 줄 |
| `affects` | ✓ | 영향받는 제품과 버전 범위(아래) |
| `preconditions` | | 버전 말고도 맞아야 하는 조건(아래) |
| `needs` | ✓ | PoC 가 대상에서 무엇을 필요로 하나(아래) |
| `checks` | ✓ | 확인 방법. 등급마다 하나(아래) |
| `lab` | ✓ | 취약 서버와 고친 서버(아래) |
| `attack` | | ATT&CK `{tactic, technique}` 목록 — 캠페인 보드와 보고서가 쓴다 |
| `cwe`, `cvss` | | `CWE-917`, CVSS 3.1 벡터 |
| `refs` | | 참고 주소 |

### `affects` — 엔진이 후보와 킷을 맞추는 칸

```yaml
affects:
  - cpe: cpe:2.3:a:apache:log4j          # 밖에서 본 제품(NVD 이름)과 맞출 때
    purl: pkg:maven/org.apache.logging.log4j/log4j-core   # 안의 목록(SBOM)과 맞출 때
    ranges:
      - {introduced: "2.0-beta9", fixed: "2.15.0"}
```

- `cpe` 와 `purl` 은 **둘 중 하나는 있어야** 한다. 둘 다 있으면 밖에서 본 것과 안의 목록 어느
  쪽으로도 맞는다.
- `ranges` 는 OSV 와 같은 모양 — `introduced` 이상 `fixed` 미만. 고친 판이 없으면 `fixed` 를 뺀다.
- 버전 비교는 엔진이 생태계 규칙(Maven, semver, Debian)으로 한다. 킷은 버전 문자열만 적는다.

### `preconditions` — 버전이 맞아도 통하지 않는 까닭

```yaml
preconditions:
  - id: partial-put
    text: "DefaultServlet 의 readonly=false, partial PUT 허용"
    check: detect          # 이 조건을 확인하는 checks 의 등급. 없으면 사람이 본다
```

조건을 확인할 방법이 없으면 `check` 를 뺀다. 그때 엔진은 PoC 가 안 통해도 **안전이 아니라 잠재**로
남기고 조건을 근거에 적는다.

### `needs` — PoC 를 어디에 쏘나

```yaml
needs:
  place: target            # target: 대상 주소만 / point: 엔드포인트·파라미터를 골라야 함
  hint: "요청 헤더가 log4j 로 기록되는 자리"   # point 일 때 엔진이 지점을 고르는 단서(사람이 읽음)
  auth: optional           # none / optional / required — required 면 대상의 인증 헤더를 넘긴다
  oob: true                # 바깥 콜백 수신기가 필요한가
```

### `checks` — 확인 방법, 등급마다 하나

```yaml
checks:
  - level: confirm         # detect / confirm / exploit
    run: python poc/confirm.py
    timeout: 30            # 초
    leaves: none           # 남기는 것: none / file / row / process / config
    cleanup: python poc/cleanup.py   # leaves 가 none 이 아니면 꼭
```

| 등급 | 뜻 | 엔진 기본 |
|---|---|---|
| `detect` | 무해한 요청으로 반응만 본다 | 실행 |
| `confirm` | 흔적은 남지만 해가 없다(콜백, 표식 파일) | 실행 |
| `exploit` | 셸·명령 실행 | **대상마다 켜야 실행** |

엔진은 낮은 등급부터 돌리고, 판정이 나면 위 등급은 돌리지 않는다.

### `lab` — 공부할 서버이자 킷 시험 대상

```yaml
lab:
  compose: lab/docker-compose.yml
  services:
    vulnerable: {url: "http://127.0.0.1:18080", version: "2.14.1"}
    fixed:      {url: "http://127.0.0.1:18081", version: "2.17.1"}
  ready: "GET / 200"
```

`fixed` 가 있으면 킷 시험이 **두 번** 돈다 — 취약 판에서는 통해야 하고, 고친 판에서는 안 통해야
한다. 오탐을 막는 시험이다.

## PoC 와 엔진 사이의 약속

엔진은 `run` 의 명령을 아래 환경으로 실행한다.

| 환경 변수 | 뜻 |
|---|---|
| `KIT_TARGET` | 대상 주소(`place: point` 면 지점 주소) |
| `KIT_PARAM` | `place: point` 일 때 고른 파라미터와 자리(`query:keyword`) |
| `KIT_MARKER` | 이번 실행의 표식(`vcd` + 8자). 흔적·콜백에 넣어 이번 것인지 가린다 |
| `KIT_OOB` | 콜백 받을 도메인(`needs.oob` 일 때) |
| `KIT_AUTH` | 인증 헤더 한 줄(`needs.auth` 일 때) |
| `HTTP_PROXY`, `HTTPS_PROXY` | **엔진의 범위 검사·기록 프록시. PoC 는 반드시 따른다** |

PoC 는 표준 출력 **마지막 줄**에 JSON 하나를 낸다.

```json
{"result": "vulnerable", "evidence": "콜백 받음: vcd1a2b3c4d.oob.example", "detail": {}}
```

| `result` | 딸깍이 판정 |
|---|---|
| `vulnerable` | 취약(확인) |
| `precondition_unmet` | 잠재 — 어떤 조건이 안 맞는지 `evidence` 에 |
| `not_vulnerable` | 안전 |
| `unknown` | 확인 못 함 — 까닭을 `evidence` 에 |

종료 코드가 0 이 아니거나 마지막 줄이 JSON 이 아니면 엔진은 `unknown` 으로 본다.

## 킷 시험이 확인하는 것

1. `kit.yaml` 이 이 명세에 맞는다.
2. 랩 취약 판에서 `vulnerable`, 고친 판에서 `not_vulnerable`.
3. PoC 의 요청이 **모두** 프록시를 지났다(프록시를 안 따르는 PoC 는 떨어뜨린다).
4. `leaves` 가 있으면 `cleanup` 뒤에 흔적이 남지 않는다.
