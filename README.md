# 포렌져 — 기업 포렌식 · IT감사 실무 도구

감사 현장에서 "이거 매번 손으로 하나?" 싶었던 일을 조금씩 코드로 옮기고 있습니다.
수사 포렌식용 도구가 아니라 **기업 감사·내부조사** 맥락에서, 증거를 다루는 사람이
자기 손으로 돌려 보고 결과를 설명할 수 있는 작은 CLI들을 모았습니다.

외부 패키지는 쓰지 않습니다. Python 3.9 이상 표준 라이브러리만으로 동작하고,
저장소를 받아 그 자리에서 바로 실행할 수 있습니다.

```
forenzer_dfir/
  hash_manifest.py      파일 해시 매니페스트 생성·검증
  timeline_builder.py   파일시스템 타임라인 생성·필터
  ioc_scanner.py        로그에서 IOC 추출·집계
  m365_audit_triage.py  M365 감사 로그 고위험 이벤트 트리아지
  email_forensics.py    메일 헤더·첨부·URL 위조 신호 분석
  access_audit_diff.py  계정·권한 스냅샷 비교와 직무분리 점검
  evidence_reconcile.py 원천 원장과 수집 증적의 ID 대사
  auth_log_triage.py    SSH·웹 인증 로그 브루트포스·이상 로그인 트리아지
  browser_history_triage.py 브라우저 History·CSV 방문·다운로드 트리아지
tests/                  unittest 9종 (304 케이스)
examples/               합성 샘플 (실제 자료 없음)
```

## 왜 이렇게 만들었나

감사 요청이 들어오면 대개 시간이 없습니다. "이 폴더 그대로인지 확인해 주세요",
"누가 언제 이 파일들을 건드렸나요", "이 로그에서 의심스러운 것만 뽑아 주세요" 같은
질문에 답하려면 손으로 훑는 대신 기준을 정해 두고 같은 방식으로 돌릴 수 있어야 합니다.
각 도구는 **결과를 JSON·CSV·Markdown 중 지원하는 형식으로 남기고, 종료 코드로 성공·차이·오류를
구분**하도록 맞췄습니다. 자동화에 끼워 넣거나, 나중에 "그때 이렇게 돌렸다"를 보여 주기
좋게 하려는 것입니다.

동시에, 이 도구들이 판단을 대신하지는 않습니다. 대량 다운로드는 백업 클라이언트도
합니다. 사설 IP는 대개 정상 자산입니다. 결과는 후보 목록이고, 결론은 사람이 맥락을
보고 내려야 합니다. README의 각 도구 설명에도 그 경계를 적어 두었습니다.

## 1. `hash_manifest` — 그 시점의 파일 목록을 해시로 남긴다

증거 수집 직후의 파일 목록·크기·수정 시각·해시를 매니페스트로 남기고, 나중에 같은
디렉터리를 다시 훑어 **추가·누락·내용 변경·시각만 변경**을 가려냅니다.

```bash
# SHA-256과 MD5를 함께 기록
python3 -m forenzer_dfir.hash_manifest create ./evidence \
    --output manifest.json --algo sha256,md5

# 엑셀로 열어 보기 좋은 CSV
python3 -m forenzer_dfir.hash_manifest create ./evidence \
    --output manifest.csv --format csv

# 검증: 변경 없으면 0, 추가/누락/변경이 있으면 1
python3 -m forenzer_dfir.hash_manifest verify manifest.json
python3 -m forenzer_dfir.hash_manifest verify manifest.csv --root ./evidence --json
```

CSV 매니페스트에는 디렉터리 경로가 들어가지 않으므로 검증할 때 `--root`로 지정합니다.
내용이 같고 mtime만 바뀐 파일은 `metadata_changed`로 따로 세어, "복사만 다시 했다"와
"내용이 바뀌었다"를 구분합니다. 심볼릭 링크는 기본적으로 따라가지 않습니다. 증거
디렉터리 밖의 파일이 목록에 섞여 들어가는 것을 막기 위해서입니다.

## 2. `timeline_builder` — 흩어진 시각을 한 줄로 세운다

디렉터리의 mtime/ctime/atime을 축으로 삼아 시간순 타임라인을 만듭니다. 특정 시간 창,
야간 구간, 확장자로 걸러 볼 수 있고, 짧은 시간에 이벤트가 몰린 구간(burst)을 표시합니다.

```bash
# 기본: mtime 기준 CSV 타임라인
python3 -m forenzer_dfir.timeline_builder build ./evidence --output timeline.csv

# 사건 당일 야간(22시~6시)만, 5분 안에 5건 이상 몰린 구간 표시
python3 -m forenzer_dfir.timeline_builder build ./evidence --axis mtime \
    --start "2026-12-01 00:00" --end "2026-12-02 00:00" \
    --only-night --burst-window 300 --burst-min-count 5 \
    --output night.json --format json
```

ctime은 POSIX에서 inode 변경 시각이라 파일명·권한·소유자가 바뀔 때도 갱신됩니다.
mtime과 ctime이 크게 벌어진 파일은 "내용은 그대로인데 메타데이터만 바뀐" 경우라
따로 눈여겨볼 만한데, 이 도구는 세 시각을 모두 결과에 남겨 그 차이를 지우지 않습니다.
`birth` 축은 파일시스템이 생성 시각을 제공할 때만 쓸 수 있습니다.

## 3. `ioc_scanner` — 로그에서 다시 찾아볼 값만 뽑는다

텍스트·로그에서 IPv4, 도메인, URL, 이메일, SHA-256/SHA-1/MD5를 추출해 중복을 제거하고
등장 횟수와 출처 파일을 셉니다. 사내 IP를 그대로 공유하기 어려운 상황을 위해 제외와
마스킹, 그리고 그대로 붙여 넣을 수 있는 defang 출력을 넣었습니다.

```bash
# Markdown 리포트, 사내 IP는 호스트 부분만 가림
python3 -m forenzer_dfir.ioc_scanner ./logs \
    --format markdown --output ioc-report.md --mask-private

# 공유용 defang + 특정 유형만
python3 -m forenzer_dfir.ioc_scanner auth.log \
    --types ipv4,domain,sha256 --defang --format json

# CI에서 "지표가 하나라도 나오면 실패"로 쓰기
python3 -m forenzer_dfir.ioc_scanner ./logs --fail-on-ioc
```

`--exclude-private`는 사설·예약 대역을 아예 빼고, `--mask-private`는 `10.20.30.40`을
`10.x.x.x`처럼 가립니다. 도메인은 TLD 목록으로 검사해 `config.json`, `setup.exe` 같은
파일명이 도메인으로 잡히는 것을 줄였습니다(`--no-tld-check`로 끌 수 있음).
바이너리로 보이는 파일은 건너뜁니다.

## 4. `m365_audit_triage` — 감사 로그에서 먼저 볼 것만 추린다

M365 Unified Audit Log를 CSV 또는 JSON으로 내보낸 뒤, 사람이 먼저 확인해야 할
이벤트를 규칙으로 훑습니다.

```bash
python3 -m forenzer_dfir.m365_audit_triage ./audit_log.csv \
    --format markdown --output triage.md

# 조직이 쓰는 IP 대역을 알려 주면 그 밖의 로그인을 표시
python3 -m forenzer_dfir.m365_audit_triage ./audit_log.json \
    --allow-cidr office-cidrs.txt --work-hours 9:00-18:00 --fail-on high
```

기본으로 보는 항목은 이렇습니다.

- 짧은 창(기본 10분) 안에 임계 건수(기본 20건)를 넘는 파일 다운로드·열람
- 업무 시간(기본 8~19시, Asia/Seoul) 밖 로그인, 허용 대역 밖 IP 로그인
- 짧은 시간에 반복된 로그인 실패
- 메일 자동전달·리디렉션 흔적이 있는 사서함 규칙 생성/변경
- 사서함 권한(FullAccess, SendAs 등) 부여
- OAuth 앱 동의·서비스 주체 추가, 관리 역할 할당
- 짧은 시간에 몰린 대량 삭제

필드 이름은 내보내기 방식마다 달라서(`CreationDate`/`CreationTime`, `UserId`/
`UserPrincipalName`, `ClientIP`/`ActorIpAddress` 등) 주요 별칭을 흡수합니다.
시각은 UTC로 결과에 남기고, 업무 시간 판정에만 `--business-tz`를 씁니다.

## 5. `email_forensics` — 메일 한 통이 스스로 말하는 것을 꺼낸다

"이 메일 좀 봐 주세요" 하고 한 통이 전달되어 오면, 대개 본문부터 읽게 됩니다.
그런데 정작 판단에 필요한 것은 본문 위쪽의 몇 줄입니다. 누가 보낸다고 적혀 있는지,
답장은 어디로 가게 되어 있는지, 반송 주소는 어디인지, 수신 서버가 SPF·DKIM·DMARC를
어떻게 판정했는지, 어떤 서버를 거쳐 왔는지. 손으로 읽으면 놓치기 쉬운 이 줄들을 같은
순서로 훑어 Markdown이나 JSON으로 남기는 도구입니다.

```bash
# 받은 메일을 폴더째 리포트로
python3 -m forenzer_dfir.email_forensics ./reported-mail \
    --format markdown --output email-report.md

# 공유하기 전에 URL을 defang하고, 의심 신호가 있으면 실패로 처리
python3 -m forenzer_dfir.email_forensics phishing.eml \
    --json --defang --fail-on medium
```

`Received` 헤더는 최근에 붙은 것이 위에 오므로, 리포트에서는 뒤집어 발신 → 수신
순으로 번호를 매깁니다. 다만 중간 서버가 헤더를 덧붙이거나 지우는 일이 있어 순서
자체를 증거로 삼기보다 IP와 시각을 나란히 두고 보는 편이 낫습니다. 인증 결과는
보낸 사람이 주장하는 값이 아니라 받는 쪽 서버가 남긴 `Authentication-Results`를
읽고, 그 헤더가 없으면 `Received-SPF`로 대신합니다.

표시 이름 사칭은 이름만 보면 "IT 보안팀"처럼 그럴듯하지만 실제 주소는
`example-mailer.org` 같은 다른 도메인인 경우입니다. 이름 안에 다른 주소나 도메인,
URL이 섞여 있는지, 서비스 이름이 발신 도메인에 없는지를 봅니다. 서비스 이름 목록에
기대는 휴리스틱이라 브랜드마다 잡히는 정도가 다르고, 목록에 없는 이름은 그냥
지나갑니다. 위험 확장자와
이중 확장자(`invoice.pdf.exe`), 파일 앞부분(매직 바이트)과 확장자가 어긋나는 첨부는
따로 표시하고 SHA-256을 남겨, 같은 파일이 다른 메일에 또 왔는지 비교할 수 있게 합니다.

이 도구도 판정하지 않습니다. SPF 하나 실패한 것으로 피싱이라 말할 수 없고, 세 가지가
모두 통과해도 계정이 탈취된 메일은 통과합니다. 첨부를 실행하거나 압축을 풀지도
않습니다. 남는 것은 "사람이 먼저 볼 자리"와 그 근거입니다.

## 6. `access_audit_diff` — 지난번과 무엇이 달라졌는지 한눈에

권한 감사에서 시간을 잡아먹는 쪽은 "지금 무엇이 잘못됐나"보다 "지난번 이후 무엇이
달라졌나"입니다. 전월 말 스냅샷과 이번 달 스냅샷을 나란히 놓고 그사이에 생긴 계정과
권한, 조용히 사라진 계정과 권한을 세고, 인사 원장과 맞춰 퇴직자 계정이 아직 살아
있는지 봅니다. 마지막으로 한 사람이 요청과 승인을 동시에 가진 직무분리(SoD) 후보를
표시합니다.

```bash
# 두 시점 비교: 신규·회수 계정과 권한, 퇴직자 잔존, 직무분리 후보
python3 -m forenzer_dfir.access_audit_diff diff before.csv after.csv \
    --roster hr_roster.csv --format markdown --output access-diff.md

# 인사 원장과 현재 시스템 계정만 대조
python3 -m forenzer_dfir.access_audit_diff roster accounts.csv \
    --roster hr_roster.csv --sod-policy sod_policy.json --fail-on high

# 권한 변동이 하나라도 있으면 실패 (정기 감시에 끼워 넣기)
python3 -m forenzer_dfir.access_audit_diff diff before.csv after.csv \
    --roster hr_roster.csv --fail-on-change --format json
```

스냅샷은 "계정 하나 + 권한 하나"를 한 줄로 적는 CSV를 가정합니다. 한 계정이 권한을
여러 개 가지면 여러 줄로 적으면 되고, 성명·사번·부서·상태 같은 계정 정보는 첫 줄의
값을 씁니다. 내보내기 도구마다 다른 열 이름(`Account`/`계정`, `Permission`/`권한`,
`EmployeeID`/`사번` 등)은 별칭으로 흡수하고, `--delimiter`로 탭 구분도 받습니다.

무엇을 보여 주는지는 크게 세 갈래입니다.

- **바뀐 것**: 기준 스냅샷에 없던 계정, 새로 붙은 권한과 사라진 권한. 새 권한 중
  권한 이름에 `admin`, `root`, `dba`, `fullcontrol` 같은 관리자급 표지가 있으면
  High로 올리고, 역할(직무)이 관리자급으로 바뀐 경우도 따로 표시합니다.
- **남아 있는 것**: 인사 원장상 퇴직·휴직인데 계정과 권한이 살아 있는 경우,
  원장에서 사번·계정·메일 어느 것으로도 찾지 못한 계정, 스냅샷 상태와 원장이
  어긋난 경우. `--as-of`로 기준일을 주면 퇴직일이 지난 원장 행을 퇴직으로 봅니다.
- **겹쳐 있는 것**: 같은 업무 영역의 요청 계열(`.REQUEST`)과 승인 계열
  (`.APPROVE`)을 한 계정이 같이 가진 경우를 자동으로 찾고, `--sod-policy` JSON에
  적어 둔 glob 패턴 쌍(예: 급여 기준 관리 ↔ 급여 지급 실행)으로 조직의 실제 상충
  조합을 더할 수 있습니다.

여기서도 경계는 분명합니다. 관리자급 판정은 권한 이름의 키워드와 패턴에 기대는
휴리스틱이라, 권한 이름을 `시스템.업무.동작`처럼 규칙적으로 붙여 둘수록 정확해집니다.
직무분리 후보는 작은 조직에서 업무 형편상 겸직으로 승인해 둔 경우가 적지 않으니
"위반"이 아니라 "확인할 조합"으로 읽어야 합니다. 서비스 계정은 원장에 없는 것이
당연하므로 `--exclude-account '^svc-'`처럼 미리 빼 두고, 그래도 남는 미등록 계정만
사람이 보는 편이 낫습니다. 기준 스냅샷이 비어 있으면 모든 계정이 신규로 보이므로
첫 회차는 `roster` 모드로 현재 상태부터 정리하는 쪽을 권합니다.

## 7. `auth_log_triage` — 인증 로그에서 먼저 볼 로그인만 추린다

"어젯밤에 누가 계속 로그인을 시도했다더라"는 말은 대개 로그 파일 한가운데서 시작됩니다.
Linux `auth.log`나 `secure`에는 sshd가 남긴 실패·성공·Invalid user 줄이 시간순으로 쌓여
있고, 웹 서비스라면 로그인 API가 JSONL이나 CSV로 남긴 기록이 따로 있습니다. 두 로그를
한 번에 넘기며 같은 기준으로 훑어, 사람이 먼저 볼 만한 로그인만 골라내는 도구입니다.

```bash
# SSH auth.log 한 파일을 Markdown 리포트로 (사설 IP는 가림)
python3 -m forenzer_dfir.auth_log_triage /var/log/auth.log \
    --format markdown --output auth-triage.md --mask-private

# SSH 로그와 웹 인증 로그를 함께, 사내 대역을 알려 주고
python3 -m forenzer_dfir.auth_log_triage examples/sample_auth \
    --allow-cidr examples/sample_auth/allow-cidrs.txt \
    --mask-private --format json --fail-on high

# 정기 점검에 끼워 넣기: High 항목이 하나라도 있으면 종료 코드 1
python3 -m forenzer_dfir.auth_log_triage /var/log/auth.log \
    --brute-threshold 8 --success-fail-threshold 5 --fail-on high
```

SSH 로그는 고전 syslog 시각(`Dec 18 02:15:01`)과 ISO 시각을 모두 읽고, 연도가 없는
시각에는 `--syslog-year`(기본 현재 연도)를 붙입니다. `Failed password`뿐 아니라
`Failed publickey`, `Invalid user`, `Accepted password/publickey` 줄을 인증 결정으로
보고, 세션 열림·PAM 잡음·CRON 같은 줄은 실패로 세지 않고 미해석 줄 수에만 남깁니다.
웹 로그는 확장자와 첫 줄을 보고 JSONL·CSV를 가려내며, `timestamp`/`time`, `user`/`username`,
`src_ip`/`client_ip`, `status`/`result`/`event`, `user_agent` 같은 흔한 별칭을
흡수합니다(`--input-format`으로 형식을 고정할 수도 있습니다). 깨진 줄이 섞여 있어도
멈추지 않고 건너뛴 뒤, 몇 줄을 건너뛰었는지 결과에 함께 적습니다.

무엇을 잡는지도 정해 두었습니다. 한 IP가 짧은 시간에 임계 건수(기본 5건, 10분)를 넘겨
실패하면 `brute_force_ip`, 그 실패가 서로 다른 계정 이름 여러 개(기본 5개, 15분)로
흩어지면 `password_spray`로 올립니다. 실패가 쌓인 직후 같은 IP나 같은 계정에서 성공이
나오면 `brute_force_success`로 High에 두고 성공 직전 창의 실패 건수를 함께 적습니다.
심야 시간(기본 00:00~06:00, `--site-tz` 기준, `--night-hours`로 조정)의 성공은
`success_off_hours`, 로그 기간 안에서 처음 보이는 IP의 성공은 `success_new_ip`입니다.
`--allow-cidr`로 사내 대역을 알려 주면 그 밖에서 성공한 로그인을 `success_untrusted_ip`로
따로 세고, 존재하지 않는 계정 이름(`Invalid user`)이 반복되면 `invalid_user_repeat`으로
묶습니다.

여기서도 결과는 후보 목록입니다. 같은 IP의 반복 실패는 오래된 비밀번호를 가진 자동화
계정이나 관리 스크립트의 오설정에서도 나오고, 야간 로그인은 교대 근무나 해외 출장일 수
있습니다. 처음 보이는 IP는 수집 기간이 짧으면 정상 사용자도 모두 처음에는 새 IP로
잡힙니다. sshd는 한 번의 시도에 `Invalid user` 줄과 `Failed password for invalid user`
줄을 함께 남기므로 같은 시도가 두 줄로 셀 수 있다는 점도 감안해 기준을 잡으세요.
공유용 리포트에는 `--mask-private`를 붙이면 되고, 사설·예약 대역 IP는 기존 `ioc_scanner`와
같은 규칙으로 가려집니다.

## 8. `browser_history_triage` — 브라우저 기록에서 먼저 볼 흔적을 추린다

"어제 뭐 좀 내려받았다더라" 같은 말이 나오면 확인 대상은 Chrome·Edge의 `History`
파일입니다. 이 파일은 SQLite라서 그냥 열면 브라우저가 쓰는 원본을 건드리기 쉽습니다.
이 도구는 사본을 `?mode=ro` 읽기 전용 URI로만 열고, 방문(`visits`·`urls`)과 다운로드
(`downloads`·`downloads_url_chains`)를 한 타임라인으로 펼칩니다. CSV로 옮겨 둔 기록
(`timestamp`, `url`, `title`, `type`, `target_path`, `total_bytes` 등 흔한 열 이름)도
같은 방식으로 읽습니다.

```bash
# Chrome History 사본을 Markdown 리포트로 (원본은 읽기 전용으로만 열림)
python3 -m forenzer_dfir.browser_history_triage ./History-copy \
    --format markdown --out browser-triage.md

# CSV·SQLite를 함께, 심야 기준과 대용량 임계를 바꿔 High가 있으면 실패
python3 -m forenzer_dfir.browser_history_triage examples/sample_browser \
    --night-hours 22:00-06:00 --large-download-mb 100 --fail-on high --format json
```

Chrome 시각은 1601-01-01 UTC 기준 마이크로초(WebKit epoch)라 그대로 두면 숫자만 남습니다.
이 도구는 UTC와 지정 시간대(기본 Asia/Seoul)를 함께 남기고, CSV의 ISO 8601·Unix epoch·
WebKit 값은 크기와 표기를 보고 가려냅니다. 0이나 허용 범위를 벗어난 값은 버리지 않고
`invalid_timestamps`로 셉니다.

무엇을 먼저 보여 주는지는 이렇습니다.

- **클라우드 스토리지·파일 공유**: Google Drive·Dropbox·OneDrive·MEGA·WeTransfer 등
  도메인 분류에 속한 방문·다운로드. URL 경로나 제목에 업로드 표지(`upload`, `업로드`
  등)가 있으면 `cloud_upload_suspected`로 High에 둡니다.
- **의심 도구 다운로드**: AnyDesk·TeamViewer·RustDesk·rclone·7-Zip·Tor처럼 원격 제어,
  익명화, 압축·유출에 쓰이는 도구 이름이 파일명·도메인에 있는 다운로드. 실행·압축
  확장자(`.exe`, `.zip`, `.7z`, `.rar`, `.msi` 등) 다운로드는 `risky_extension_download`로
  따로 셉니다.
- **이중 확장자와 대용량**: `report.pdf.exe`처럼 문서·압축 확장자 뒤에 실행 확장자가
  붙은 파일은 `double_extension_download`(High), 기본 100MB 이상은 `large_download`입니다.
  `rustdesk-1.2.3-x86_64.exe` 같은 버전 번호는 이중 확장자로 보지 않습니다.
- **심야·업무 외 시간**: 기본 22:00~06:00(`--night-hours`, `--site-tz`)의 방문·다운로드를
  `off_hours_activity` 하나로 묶어 세고, 다운로드가 있으면 Medium으로 올립니다.

결과는 Markdown·JSON에 도메인 상위, 카테고리별 집계, 규칙별 항목, 시간순 통합 타임라인을
함께 담습니다. `--out`(또는 `-o`/`--output`)으로 파일에 저장하고 `--fail-on high`로
정기 점검에 끼워 넣을 수 있으며, 종료 코드는 다른 도구와 같습니다(0 정상, 1 `--fail-on`
해당, 2 오류).

여기서도 결과는 후보 목록입니다. 클라우드 사이트 접속은 정상 업무일 수 있고, 대용량
다운로드는 백업이나 설치 미디어일 수 있으며, 원격 제어 도구는 IT 지원용으로 설치한 것일
수 있습니다. 업로드 경로가 잡혔다고 파일이 실제로 올라갔다고 말할 수는 없습니다.
다운로드 경로와 당시 계정·단말 맥락, 네트워크 로그를 함께 보고 판단하세요.

## 샘플로 바로 돌려 보기

`examples/`의 자료는 전부 합성입니다. 회사 이름도, 실제 인물도, 사내 자료도 없습니다.

```bash
git clone https://github.com/forenzer86/forenzer-dfir-toolkit.git
cd forenzer-dfir-toolkit

python3 -m forenzer_dfir.hash_manifest create examples/sample_evidence -o out/manifest.json
python3 -m forenzer_dfir.hash_manifest verify out/manifest.json
python3 -m forenzer_dfir.timeline_builder build examples/sample_evidence -o out/timeline.csv
python3 -m forenzer_dfir.ioc_scanner examples/sample_logs --format markdown -o out/ioc.md
python3 -m forenzer_dfir.m365_audit_triage examples/sample_m365/audit_log_sample.csv \
    --allow-cidr examples/sample_m365/office-cidrs.txt --format markdown -o out/triage.md
python3 -m forenzer_dfir.email_forensics examples/sample_email \
    --format markdown -o out/email-report.md --defang
python3 -m forenzer_dfir.access_audit_diff diff \
    examples/sample_access/accounts_baseline.csv examples/sample_access/accounts_current.csv \
    --roster examples/sample_access/hr_roster.csv \
    --sod-policy examples/sample_access/sod_policy.json \
    --exclude-account '^svc-' --format markdown -o out/access-diff.md
python3 -m forenzer_dfir.access_audit_diff roster \
    examples/sample_access/accounts_current.csv \
    --roster examples/sample_access/hr_roster.csv --exclude-account '^svc-' \
    --format json -o out/access-roster.json
python3 -m forenzer_dfir.auth_log_triage examples/sample_auth \
    --allow-cidr examples/sample_auth/allow-cidrs.txt \
    --mask-private --syslog-year 2026 --format markdown -o out/auth-triage.md
python3 examples/sample_browser/make_sample_db.py out/sample_browser/History
python3 -m forenzer_dfir.browser_history_triage examples/sample_browser out/sample_browser/History \
    --format markdown -o out/browser-triage.md
```

`examples/run_all.sh`로 위 과정을 한 번에 돌릴 수도 있습니다. 결과는 `out/`에 쌓이고
`.gitignore`에 들어 있습니다.

## `evidence_reconcile` — 건수가 같아도 놓친 ID를 찾는다

이미 같은 단위로 맞춘 원천 원장과 수집 CSV를 비교합니다. 누락·예상 밖 ID·중복·제외 불일치를 구분하며, 원천 추출의 완전성이나 통제 작동 여부 자체를 검증하지는 않습니다. [실행 예제와 종료 코드](README-evidence-reconcile.md)를 참고하세요.

## 테스트

```bash
python3 -m unittest discover -s tests -v
```

정상 케이스, 경계값, 샘플 데이터 검증을 포함해 304개 케이스가 돌아갑니다. 모든 도구가
CLI 진입점까지 테스트하므로, 리팩터링 후에도 종료 코드와 출력 형식이 유지되는지
바로 확인할 수 있습니다.

## 쓰기 전에

이 저장소는 **도구**이고, 도구를 어떻게 쓰는지는 각자의 몫입니다. 다만 몇 가지는
분명히 적어 둡니다.

- 실제 사건 증거에 그대로 쓰지 마세요. 수집 순서와 보관 이력(chain of custody)이
  남지 않으면 증거로서의 가치를 잃기 쉽습니다. 이 도구의 매니페스트는 그 이력의
  일부를 도울 뿐, 대신하지 않습니다.
- 개인정보·통신비밀 관련 법령과 사내 규정 검토는 사용하는 조직의 책임입니다.
  임직원 단말이나 메일을 조사할 때는 적법성 검토가 먼저입니다.
- 로그와 결과 파일에는 계정명·IP·파일 경로가 그대로 들어갑니다. 공유 전에
  `--mask-private`/`--defang`을 쓰고, 외부로 내보낼 때는 한 번 더 확인하세요.
- 테넌트 ID, API 키, 실제 증거 파일은 이 저장소에 올리지 않습니다. `.gitignore`에
  흔한 증거 확장자와 `.env`를 넣어 두었지만, 그것만 믿지는 마세요.

## 글과 채널

도구를 만들며 들었던 생각은 글로도 남기고 있습니다.

- 브런치: <https://brunch.co.kr/@forenzer>
- 네이버 블로그: <https://blog.naver.com/forenzer>
- 유튜브: <https://www.youtube.com/@forenzer>

## English summary

Small, dependency-free Python CLIs for corporate forensics and IT audit work:

- `hash_manifest` — build and verify SHA-256/SHA-1/MD5 file manifests (JSON/CSV),
  separating content changes from timestamp-only changes.
- `timeline_builder` — filesystem timelines by mtime/ctime/atime with time-window,
  night-hour and burst detection filters.
- `ioc_scanner` — extract and count IPv4, domains, URLs, emails and hashes from logs,
  with private-IP exclusion/masking and defanged output.
- `m365_audit_triage` — triage Microsoft 365 Unified Audit Log exports for bulk
  downloads, off-hours/untrusted-IP sign-ins, inbox forwarding rules, permission and
  role changes, app consent, and mass deletion.
- `email_forensics` — read `.eml` headers (From/Reply-To/Return-Path mismatches,
  SPF/DKIM/DMARC verdicts, display-name spoofing, Received hop chain), extract body
  URLs (with defang), and hash attachments while flagging risky or double extensions.
- `access_audit_diff` — diff two account/permission snapshots or compare one against
  an HR roster: new and revoked accounts/grants, privileged escalation, terminated or
  suspended accounts still holding access, unmatched accounts, and segregation-of-duties
  candidate pairs (built-in request/approve rule plus a JSON policy of glob patterns).
- `auth_log_triage` — triage SSH `auth.log`/`secure` and web JSONL/CSV auth logs for
  brute-force and password-spray bursts, failures right before a successful login,
  off-hours and first-seen/untrusted-IP successes, and repeated invalid-user attempts.
- `browser_history_triage` — triage Chrome/Edge `History` SQLite copies (read-only)
  or CSV exports for cloud storage/file-sharing visits and upload hints, remote-control/
  anonymizer/archive tool downloads, risky extensions, double extensions, large downloads,
  and off-hours activity, with WebKit-epoch conversion and a unified timeline.

- `evidence_reconcile` — compare pre-aligned source and collected evidence CSV IDs,
  with optional approved exclusions and a counts-only report.

Python 3.9+, standard library only. Run `python3 -m unittest discover -s tests`.
The `examples/` data is entirely synthetic. Not a substitute for proper evidence
handling, legal review, or an investigation — it only narrows down what a human
should look at first.

## License

MIT. See [LICENSE](LICENSE).
