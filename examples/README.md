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

동시에, 정상으로 보아야 할 것도 섞어 두었습니다. 업무 시간 안의 파일 열람, 사설 IP
대역의 평범한 프록시 접속, `config.json` 같은 파일명이 도메인으로 오인되지 않는지
확인하는 문자열들입니다. 탐지 도구는 "무엇을 잡았나"만큼 "무엇을 잡지 않았나"로
검증해야 하기 때문입니다.
