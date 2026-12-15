# evidence_reconcile | 원천 원장과 수집 증적 대사

알림이 0건이어도 탐지 입력에 누락된 거래가 있을 수 있습니다. 이 도구는 원천 원장과 실제 수집 목록을 같은 ID로 맞춰 확인할 차이를 분리합니다.

## 실행

Python 3.9 이상, 외부 패키지 없이 저장소 루트에서 실행합니다.

```sh
python3 -m forenzer_dfir.evidence_reconcile examples/evidence_reconcile/source.csv \
  examples/evidence_reconcile/received.csv --exclude examples/evidence_reconcile/excluded.csv
python3 -m unittest discover -s tests -v
```

합성 샘플은 기대 대상 3건 중 2건 일치, 수집 누락 1건, 원천에 없는 수집 ID 1건을 보여줍니다. 이 샘플의 정상 종료 코드는 1입니다.

- 0: 입력 ID가 일치합니다.
- 1: 누락, 예상 밖 ID, 제외 불일치 또는 중복이 있습니다.
- 2: CSV 형식 오류, 빈 ID·원천 또는 파일 접근 오류입니다.

UTF-8 CSV(BOM 허용)의 기본 헤더는 `event_id`입니다. 다른 이름은 `--column`으로 양쪽에 적용합니다. ID 양끝 공백만 제거하며 대소문자는 유지합니다. `--exclude`에는 승인된 제외 ID만 넣으세요. 의도적으로 빈 원천을 검사할 때만 `--allow-empty-source`를 쓰고, 공유용 집계에는 `--summary-only`로 ID 출력을 끕니다.

## 판단의 한계

비교 전에 기간·시간대·상태·재전송·다대일 매핑을 같은 집계 단위로 맞춰야 합니다. 일치 결과는 두 입력 목록의 ID가 같다는 뜻이며, 원천 추출이 완전했거나 통제가 실제로 작동했다는 보증은 아닙니다. 생성 기준·시각·버전을 따로 기록하고 ID가 든 결과는 접근이 승인된 곳에만 저장하세요.
