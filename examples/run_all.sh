#!/usr/bin/env bash
# 예제 자료로 열 도구를 한 번씩 실행한다. 결과는 out/ 에 쌓인다.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT=${OUT:-out}
mkdir -p "$OUT"

echo "== hash_manifest: 매니페스트 생성 =="
python3 -m forenzer_dfir.hash_manifest create examples/sample_evidence \
    --output "$OUT/manifest.json" --algo sha256,md5

echo "== hash_manifest: 검증 =="
python3 -m forenzer_dfir.hash_manifest verify "$OUT/manifest.json"

echo "== timeline_builder: 타임라인 =="
python3 -m forenzer_dfir.timeline_builder build examples/sample_evidence \
    --output "$OUT/timeline.csv" --burst-window 300 --burst-min-count 2 \
    --summary-json "$OUT/timeline-summary.json"

echo "== ioc_scanner: IOC 리포트 =="
python3 -m forenzer_dfir.ioc_scanner examples/sample_logs \
    --format markdown --output "$OUT/ioc.md" --mask-private

echo "== m365_audit_triage: 감사 로그 트리아지 =="
python3 -m forenzer_dfir.m365_audit_triage examples/sample_m365/audit_log_sample.csv \
    --allow-cidr examples/sample_m365/office-cidrs.txt \
    --format markdown --output "$OUT/triage.md"

echo "== email_forensics: 메일 리포트 =="
python3 -m forenzer_dfir.email_forensics examples/sample_email \
    --format markdown --output "$OUT/email-report.md" --defang

echo "== access_audit_diff: 두 시점 권한 비교 =="
python3 -m forenzer_dfir.access_audit_diff diff \
    examples/sample_access/accounts_baseline.csv \
    examples/sample_access/accounts_current.csv \
    --roster examples/sample_access/hr_roster.csv \
    --sod-policy examples/sample_access/sod_policy.json \
    --exclude-account '^svc-' \
    --format markdown --output "$OUT/access-diff.md"

echo "== access_audit_diff: 인사 원장 대조 =="
python3 -m forenzer_dfir.access_audit_diff roster \
    examples/sample_access/accounts_current.csv \
    --roster examples/sample_access/hr_roster.csv \
    --exclude-account '^svc-' \
    --format json --output "$OUT/access-roster.json"

echo "== auth_log_triage: SSH·웹 인증 로그 트리아지 =="
python3 -m forenzer_dfir.auth_log_triage examples/sample_auth \
    --allow-cidr examples/sample_auth/allow-cidrs.txt \
    --mask-private --syslog-year 2026 \
    --format markdown --output "$OUT/auth-triage.md"
python3 -m forenzer_dfir.auth_log_triage examples/sample_auth \
    --allow-cidr examples/sample_auth/allow-cidrs.txt \
    --mask-private --syslog-year 2026 \
    --format json --output "$OUT/auth-triage.json"

echo "== browser_history_triage: 브라우저 히스토리 트리아지 =="
mkdir -p "$OUT/sample_browser"
python3 examples/sample_browser/make_sample_db.py "$OUT/sample_browser/History"
python3 -m forenzer_dfir.browser_history_triage examples/sample_browser "$OUT/sample_browser/History" \
    --format markdown --out "$OUT/browser-triage.md"
python3 -m forenzer_dfir.browser_history_triage examples/sample_browser "$OUT/sample_browser/History" \
    --format json --out "$OUT/browser-triage.json"

echo "== cloud_iam_audit: 클라우드 IAM·보안그룹 점검 =="
python3 -m forenzer_dfir.cloud_iam_audit examples/sample_cloud \
    --as-of 2026-12-25 --format markdown --output "$OUT/cloud-iam-audit.md"
python3 -m forenzer_dfir.cloud_iam_audit examples/sample_cloud \
    --as-of 2026-12-25 --format json --output "$OUT/cloud-iam-audit.json"

echo
echo "완료. 결과: $OUT/"
