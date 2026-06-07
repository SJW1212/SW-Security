# security_log_collector_v4_split

`local_security_log_collector_oop_v4_suricata_dns_llm.py`를 클래스/역할별 모듈로 분리한 버전입니다.

## 실행 방법

압축 해제 후 `run_v4_split.py`가 있는 폴더에서 실행합니다.

```powershell
python run_v4_split.py --sources all --since-hours 168 --max-events 0 --min-risk-score 7 --output security_output_split
```

Suricata DNS 로그만 테스트할 경우:

```powershell
python run_v4_split.py --sources none --suricata-eve-json "C:\ProgramData\Suricata\log\eve.json" --suricata-include-alert-dns --suricata-max-records 1000 --min-risk-score 7 --output test_suricata_dns
```

패키지 모듈로도 실행할 수 있습니다.

```powershell
python -m security_log_collector_v4_split --sources all --since-hours 168 --max-events 0 --min-risk-score 7 --output security_output_split
```

## 파일 구조

- `analyzer_config.py`: 실행 설정 데이터 클래스
- `log_source.py`: 로그 소스 모델
- `normalized_event.py`: 정규화 이벤트 모델
- `security_case.py`: 사건 Case 모델
- `security_rules.py`: 탐지 룰/키워드/이벤트 ID 매핑
- `text_utils.py`: 공통 문자열/시간/파싱 유틸
- `result_writer.py`: 결과 파일 저장
- `powershell_event_collector.py`: Windows Event Log 수집
- `suricata_eve_dns_collector.py`: Suricata EVE DNS 로그 수집
- `event_xml_parser.py`: Windows Event XML 파싱
- `field_extractor.py`: 주요 필드 추출
- `risk_classifier.py`: Windows/Sysmon/Defender 위험도 분류
- `suricata_dns_normalizer.py`: Suricata DNS 이벤트 정규화/분류
- `event_normalizer.py`: Windows 로그 정규화
- `case_grouper.py`: 사건 단위 그룹화
- `llm_payload_builder.py`: LLM 입력 payload 생성
- `markdown_report_generator.py`: 기본 Markdown 보고서 생성
- `llm_explained_report_generator.py`: LLM 설명형 보고서 생성
- `security_log_analyzer.py`: 전체 파이프라인 오케스트레이션
- `cli.py`: CLI 옵션 파싱
- `factory.py`: 객체 조립
- `main.py`: 엔트리포인트
