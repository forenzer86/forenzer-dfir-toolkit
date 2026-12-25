# 예제 자료

여기 있는 파일은 전부 손으로 만든 **합성 데이터**입니다. 실제 회사, 실제 인물, 실제
사내 시스템과는 관계가 없고, IP도 문서용 예약 대역(RFC 5737)과 사설 대역만 씁니다.
`example.com` 계열 도메인은 예약된 예제 도메인입니다.

| 경로 | 용도 |
| --- | --- |
| `sample_evidence/case-sample/notes/triage-note.txt` | hash_manifest·timeline_builder 대상 (가짜 조사 메모) |
| `sample_evidence/case-sample/exports/edr-events.csv` | 같은 대상의 가짜 EDR 이벤트 내보내기 |
| `sample_logs/proxy_access.log` | ioc_scanner 대상 (프록시·DNS·인증·메일 혼합 로그) |
| `sample_m365/audit_log_sample.csv` | m365_audit_triage 대상 (UAL CSV 형태) |
| `sample_m365/audit_log_sample.json` | 같은 성격의 JSON 형태 (필드 별칭 확인용) |
| `sample_m365/office-cidrs.txt` | 허용 IP 대역 예시 |
| `sample_email/normal_sample.eml` | email_forensics 대상 (정상 메일·인증 통과·무해한 첨부) |
| `sample_email/phishing_sample.eml` | 같은 도구의 의심 메일 (스푸핑·인증 실패·이중 확장자 첨부) |
| `sample_access/accounts_baseline.csv` | access_audit_diff 기준 시점 스냅샷 (2026-11-30 가정) |
| `sample_access/accounts_current.csv` | 같은 도구의 현재 스냅샷 (신규 계정·권한 상승·퇴직자 잔존 심음) |
| `sample_access/hr_roster.csv` | 인사 원장 예시 (사번·가명·퇴직일) |
| `sample_access/sod_policy.json` | 직무분리 정책 예시 (glob 패턴 쌍) |
| `sample_auth/auth.log` | auth_log_triage 대상 (합성 OpenSSH auth.log) |
| `sample_auth/web_auth.jsonl` | 같은 도구의 웹 인증 JSONL 로그 (별칭 필드·깨진 줄 포함) |
| `sample_auth/web_auth.csv` | 같은 도구의 웹 인증 CSV 로그 |
| `sample_auth/allow-cidrs.txt` | 예제용 허용 대역 (`192.0.2.0/24`, `192.168.0.0/16`) |
| `sample_browser/history_sample.csv` | browser_history_triage 대상 (방문·다운로드 혼합 CSV) |
| `sample_browser/make_sample_db.py` | 합성 Chrome History SQLite 생성 스크립트 (실행하면 `out/sample_browser/History` 생성) |
| `sample_cloud/aws_credential_report.csv` | cloud_iam_audit 대상 (합성 AWS 자격증명 리포트 CSV·가짜 계정 `111122223333`) |
| `sample_cloud/aws_iam_policies.json` | 같은 도구의 IAM 정책 리포트 (`get-account-authorization-details` 형태 합성 JSON) |
| `sample_cloud/aws_security_groups.json` | 같은 도구의 보안그룹 인바운드 규칙 합성 JSON |
| `sample_cloud/gcp_iam_policy.json` | 같은 도구의 GCP IAM 바인딩 합성 JSON (선택 필드 `mfa` 맵 포함) |

## 한 번에 돌려 보기

```bash
./examples/run_all.sh
```

결과는 저장소 루트의 `out/`에 만들어집니다.

## 일부러 넣어 둔 것

샘플 로그에는 탐지 규칙이 실제로 걸리는지 확인할 수 있도록 몇 가지를 심어 두었습니다.

- 10분 안에 28건의 파일 다운로드 (대량 다운로드)
- 업무 시간 밖 로그인과, 허용 대역 밖 IP 로그인
- `ForwardTo`가 들어간 사서함 규칙 생성
- OAuth 앱 동의, 관리 역할 할당
- 30초 안에 26건의 `HardDelete`
- 같은 해시가 메일 첨부와 실행 파일에서 반복 등장 (IOC 중복 제거 확인용)

메일 샘플에도 확인할 거리를 심어 두었습니다.

- `phishing_sample.eml`: 표시 이름에 다른 도메인 주소(`helpdesk@example-help.net`)가
  들어 있는 From, Reply-To·Return-Path 도메인 불일치, SPF·DKIM·DMARC `fail`, IP를
  직접 가리키는 URL과 `@`로 도메인을 가리는 URL, `보안정책_위반_내역.pdf.exe`
  이중 확장자 첨부, Received 2홉
- `normal_sample.eml`: 세 인증 모두 `pass`, 같은 도메인의 Return-Path, 본문 링크
  1개와 텍스트 첨부 1개만 있는 대조군

동시에, 정상으로 보아야 할 것도 섞어 두었습니다. 업무 시간 안의 파일 열람, 사설 IP
대역의 평범한 프록시 접속, `config.json` 같은 파일명이 도메인으로 오인되지 않는지
확인하는 문자열들입니다. 탐지 도구는 "무엇을 잡았나"만큼 "무엇을 잡지 않았나"로
검증해야 하기 때문입니다.

권한 샘플에도 같은 원칙을 적용했습니다.

- `jiho.seo`: 인사 원장상 2026-11-30 퇴직인데 계정과 권한 2건이 그대로 남아 있음
- `chaewon.yoon`: 인사 원장상 휴직인데 운영 배포 권한 보유
- `haneul.kim`: 기준 시점 이후 `ERP.AP.APPROVE`가 붙어 요청·승인 겸직이 됨
- `yujin.choi`: `HR.PAYROLL.EXECUTE`가 붙어 `sod_policy.json` 첫 규칙에 걸림
- `minseo.jung`: `DB.ADMIN` 신규 부여, `DB.CUSTOMER.READ`는 회수됨
- `seojun.park`: 역할이 `IT 운영`에서 `IT 관리자`로 바뀜
- `haram.lim`: 기준 스냅샷에 없던 신규 계정
- `audit-temp`: 현재 스냅샷에서 사라진 임시 계정
- `vendor-portal`: 인사 원장에 없는 외부 계정 (서비스 계정 `svc-etl`은 `--exclude-account`로 제외)

반대로 `doyun.lee`의 거래처 관리·지급 실행 겸직은 기준 시점에도 이미 있던 항목이라
"변경"에는 잡히지 않고 직무분리 후보로만 남습니다. diff가 놓치는 기존 위반을
현재 상태 점검이 메우는지 확인하는 용도입니다.

인증 로그 샘플에도 탐지 규칙이 실제로 걸리는지 확인할 장면을 심어 두었습니다
(`--syslog-year 2026`, `--allow-cidr examples/sample_auth/allow-cidrs.txt` 가정).

- `203.0.113.5`: 02:15 무렵 root로 6번 실패한 데 이어 `Invalid user admin`·`oracle`
  시도까지 남아 `brute_force_ip`와 `invalid_user_repeat`에 걸림
- `203.0.113.9`: 02:31 deploy로 3번 실패한 직후 `Accepted publickey` 성공 —
  `brute_force_success`(IP+계정), `success_off_hours`, `success_untrusted_ip`
- `198.51.100.7`: 10:40 무렵 6개 계정 이름으로 실패를 흩뿌려 `password_spray`와
  `brute_force_ip`에 동시에 걸림
- `192.168.10.20`: 01:12 backup의 심야 `Accepted password` — `success_off_hours`
  (허용 대역 안이라 `success_untrusted_ip`에는 잡히지 않음)
- `203.0.113.44`(JSONL): 03:12 hana.lee@example.com으로 3번 실패 후 성공
- `203.0.113.60`(JSONL): 10:05 처음 보이는 IP의 성공(`success_new_ip`), 이어 ghost@example.com
  `invalid_user` 시도 1건
- `198.51.100.23`(CSV): 10:20 무렵 6개 계정 이름으로 실패 — `password_spray`, `brute_force_ip`
- `198.51.100.99`(CSV): ghost@example.com `invalid_user` 3건 — IP 범위 `invalid_user_repeat`와,
  다른 IP(198.51.100.23, 203.0.113.60)의 같은 계정 시도까지 합친 계정 범위 항목
- 반대로 `192.0.2.10`·`192.0.2.11`·`192.168.10.31`의 낮 시간대 성공은 허용 대역 안의
  평범한 로그인이라 High 항목이 붙지 않음
- `Connection closed`, `pam_unix`, `CRON`, 깨진 JSON 줄은 미해석 줄 수에만 잡힘

브라우저 히스토리 샘플에도 탐지 규칙이 걸리도록 장면을 심어 두었습니다. CSV 샘플과
`make_sample_db.py`가 만드는 SQLite 샘플(WebKit epoch 시각)을 함께 넣으면 이렇습니다.

- `drive.google.com/drive/u/0/upload`(CSV)와 `dropbox.com/upload`(SQLite): 클라우드
  업로드 경로·제목 표지 → `cloud_upload_suspected`(High)와 `cloud_storage_activity`
- `wetransfer.com`(CSV), `mega.nz`(SQLite): 파일 공유·클라우드 도메인 분류
- `anydesk.com`·`teamviewer.com`(도메인), `rustdesk`·`rclone`·`7z2408-x64.exe`(파일명):
  원격 제어·유출 의심 도구 다운로드 → `suspicious_tool_download`(High)
- `q4_payroll_2026.pdf.exe`(CSV): 이중 확장자 다운로드 → `double_extension_download`(High)
- `archive_2026-12.zip`(250MB): 대용량 다운로드 → `large_download`
- 22:00~06:00(Asia/Seoul) 사이의 방문·다운로드 10건 → `off_hours_activity`
- 반대로 `intranet.example.com`·`docs.example.com`의 낮 시간 방문, `invoice_2026-12.pdf`
  같은 일반 문서 다운로드, `rustdesk-1.2.3-x86_64.exe`의 버전 번호 점(.)은 이중 확장자로
  잡지 않음

클라우드 샘플(`sample_cloud/`, 기준 시각 `--as-of 2026-12-25`, 키 임계 90일 가정)에도
탐지 규칙이 걸리도록 장면을 심어 두었습니다.

- `<root_account>`: MFA 미사용 + 활성 액세스 키 → `root_mfa_disabled`, `root_access_key_active`(CRITICAL)
- `alice.admin`: 그룹 `Administrators`를 통해 `AdministratorAccess` 부여, MFA 미사용 →
  `admin_without_mfa`(CRITICAL). 액세스 키 1은 교체 후 207일(`access_key_old`), 키 2는 마지막
  사용 후 207일(`access_key_unused`, MEDIUM)
- `bob.ops`: `OpsReadOnly`의 `Resource: "*"` → `policy_wildcard_resource`, 인라인 `s3:*` →
  `policy_service_wildcard`. `Deny` 문과 `DocsBucketRead`의 좁은 `Resource`는 잡히지 않음
- `carol.dev`: 활성 키를 만든 뒤 344일간 한 번도 사용하지 않음 → `access_key_old`(HIGH)와
  `access_key_unused`(HIGH, 미사용)
- `dave.contractor`: MFA는 없지만 관리자 권한이 아니고 키도 최근에 교체·사용해 High 항목이
  붙지 않음(대조군)
- `ci-deployer` 역할: `iam:*` + `sts:AssumeRole` + `Resource: "*"` →
  `policy_sensitive_service_wildcard`(CRITICAL)
- `break-glass` 역할: `Action: "*"` + `Condition`(MFA) → `policy_wildcard_admin`이 HIGH로 한 단계
  낮춰지고 Condition 근거가 함께 남음
- 보안그룹: `db-tier`의 3306, `jump-hosts`의 20-25 범위(22·23 포함), `legacy-open`의 `-1` 전체
  프로토콜과 `::/0` 6379가 CRITICAL, `web-public`의 443 전체 개방은 MEDIUM.
  `internal-only`(192.0.2.0/24만 22 허용)와 `198.51.100.0/24`·`192.0.2.0/24` 범위는 잡히지 않음
- GCP: `alice.admin@example.com` owner + MFA 미적용 → `admin_without_mfa`(CRITICAL),
  `frank.temp@example.com` owner + MFA 정보 없음 → `admin_mfa_unknown`(MEDIUM)과 경고 1건,
  서비스 계정 owner → `gcp_service_account_admin`(HIGH), `allAuthenticatedUsers` viewer →
  `gcp_public_binding`(CRITICAL), `erin.dev@example.com`(editor, MFA 적용)과 `group:developers`는
  `admin_privilege_granted`
- 계정·ARN·키 식별자는 모두 합성이며(`111122223333`, `example.com`), 실제 AWS 키 패턴(`AKIA…`)은
  쓰지 않음
