피드백 반영본  |  2026년 11월 22일
보고서와 함께 제공하는 공개용 근거 묶음이다. 조사일은 10월 30일이다.
TLS 기록 37개(직접·초기·최종 각각 12개와 예비 1개)는 협상 필드와 공개 인증서만 보존했다. 제외한 행은 빈 줄로 남겨 원본 행 번호를 유지했다.
qa/log_provenance.csv에서 비공개 원본과 발췌본의 SHA-256을 구분한다. 결과표와 메타데이터의 tls_sha256은 동봉한 발췌본을 가리킨다.
수집기 1.0.3은 새 측정에서도 같은 공개 필드만 TLS 로그에 쓴다. 1.0.1·1.0.2는 과거 관측과 판독 기록을 설명하는 보존 소스다.
qa/review_20261122.txt에 이번 회귀 테스트와 저장 근거의 오프라인 검증 결과가 있다. 기존 날짜가 적힌 기록은 해당 시점의 이력이다.
파일 무결성을 먼저 확인한 다음, 재검증은 압축을 푼 사본에서 실행한다. 검증기가 기록을 갱신하면 해당 기록의 해시도 달라진다.

국내 웹사이트의 PQC 적용 및 디지털 인증서 현황 조사
조사일 2026-10-30 / 시간대 Asia/Seoul (UTC+09:00)

먼저 볼 파일
  word_20261030/output/암호프로그래밍고급_중간고사_최종제출본.docx   편집 가능한 한국어 보고서
  word_20261030/qa/rubric_20261109/evidence_check.json   인증서 발급자와 키 교환 유형별 대조 기록
  output/PQC_조사표.xlsx     비교·AI직접·프로그램 조사표
  output/direct_results.csv 직접 조사표
  output/comparison.csv     방식 간 비교표
  evidence/program_final/results.csv   프로그램 최종 조사표

실행 환경
  Windows 11, Python 3.14.7, OpenSSL 3.6.0 (2025-10-01), IPv4 TCP 443.
  조사 프로그램은 Python 표준 라이브러리만 사용. OpenSSL 3.5 이상 필요.
  원본 조사에서는 C:\msys64\ucrt64\bin\openssl.exe를 사용.
  2026-10-30 본조사 버전은 1.0.1, 2026-11-09 판독 보완 버전은 1.0.2, 11-22 제출용 로그 보완 버전은 1.0.3이다.
  본조사 소스와 실행 메타데이터의 SHA-256을 대조하려면 evidence/development/survey_tls_1.0.1.py를 사용한다.
  수정본은 암호 스위트를 로컬 OpenSSL 카탈로그와 대조하고 TLS 1.3용 스위트와 이전 계열을 구분한다.
  TLS·x509의 정상 종료와 시간 초과 여부, 지문의 형식과 리프 DER의 SHA-256 일치를 검사한다.
  입력 도메인은 ASCII DNS 형식을 확인하고 소문자로 통일하여 접속 전에 중복을 검사한다.

재실행 방법 (PowerShell에서 이 README가 있는 폴더를 작업 디렉터리로 설정)
  py -3.14 src/survey_tls.py --sites sites.csv --cafile evidence/ca-bundle.pem --out evidence/rerun_01

다른 환경에서는 py -3.14 대신 python3 또는 python을 사용한다.
OpenSSL이 PATH에 없으면 --openssl "C:\msys64\ucrt64\bin\openssl.exe"를 덧붙인다.
--out은 새 폴더를 지정한다. 비어 있지 않은 폴더는 원본 보존을 위해 거부한다.
sites.csv에는 id,sector,name,domain 열을 유지한다. 도메인만 쓰고 https://나 경로는 넣지 않는다.
--timeout 25가 기본이며, 사이트별 1회 연결 후 CSV/JSON/원본로그/메타데이터를 저장한다.
프로그램이 제공하는 --groups 및 --tls13은 보충 실험용이다. 바꾸면 본조사와 조건이 달라진다.
인증서 검증 실패·접속 실패·시간 초과·미등록 그룹은 확인 불가로 기록하며 자동으로 미지원 처리하지 않는다.

공통 실행 조건
  그룹 제안 순서 X25519MLKEM768:X25519:P-256:P-384
  TLS 버전/암호 스위트는 OpenSSL 기본값. SNI 및 hostname 검증 사용.
  -verify_return_error와 저장된 CA 묶음 사용. ALPN 미설정.
  IPv4만 조사. HTTP 요청, 리다이렉트 추적, 로그인, 세션 재개 없음.
  직접 조사는 같은 옵션의 openssl s_client와 openssl x509를 사이트별로 개별 호출.
  commands.txt와 사이트별 .time.txt / .tls.txt / .cert.txt에 근거 보존.

원본 근거와 코드
  evidence/assignment.png     사용자 첨부 과제
  evidence/direct/            직접 조사 원본 및 AI 수동 전사 manual_findings.json
  evidence/program_final/     최종 프로그램 실행 12개 관측과 run_metadata.json
  evidence/program/           1.0.0 최초 실행 (본비교 집계에서는 제외)
  evidence/development/       원 조사 소스 1.0.0 및 1.0.1
  evidence/naver_pilot_without_CA.*  CA 미지정 예비 조사 (본집계 제외)
  evidence/sources/           공개 1차 자료 스냅샷과 URL 목록
  evidence/ca-bundle.pem      curl.se/ca/cacert.pem에서 받은 CA 묶음
  src/survey_tls.py           제출용 자동 조사 프로그램 1.0.3 (src/share_tls.py와 함께 사용)
  src/verify_results.py       저장 로그 독립 대조 및 비교표 작성 (오프라인)
  src/test_survey_tls.py      실제 로그 및 예외 입력에 대한 회귀 테스트 13개
  src/build_report.py         PDF 보고서 재작성용 (reportlab 필요)
  src/build_workbook.mjs      XLSX 작성용 (@oai/artifact-tool 필요)
  qa/evidence_anchors.csv     프로토콜·스위트·그룹·검증 결과의 원본 행 번호
  qa/verification_summary.json 120개 기술 필드 비교 및 인증서 독립 검증 요약
  qa/test_results.txt         원 조사 회귀 테스트 6개 결과
  qa/test_results_1.0.2.txt   1.0.2 회귀 테스트 12개 결과
  qa/replay_1.0.2.json        원본 24건의 재판독 및 두 버전의 소스 SHA-256
  AI_활용기록.txt             실제 조사·개발·수정 과정
  MANIFEST_SHA256.txt         최종 파일 무결성 목록

검증 재실행
  python -m unittest discover -s src -p test_survey_tls.py -v
  python src/verify_results.py
두 번째 명령에는 cryptography가 필요하다. 조사 프로그램 자체에는 필요하지 않다.
verify_results.py는 본 패키지의 고정 직접 조사와 program_final을 검증한다.
새 시점의 재조사는 자동으로 과거 직접 관측과 동일해지지 않는다. 새 수동 조사와 비교해야 한다.

해석 주의
  관측 대상은 지정 도메인에서 해당 시점 선택된 IP의 TLS 종단이다.
  TLS 1.3 자체와 RSA/ECDSA 인증서 종류는 PQC 키 교환의 증거가 아니다.
  ML-KEM 키 교환 적용과 인증서의 PQC 전자서명 전환은 별도 항목이다.
  공개 웹 자료는 용어·판정 기준의 근거이며 개별 사이트 관측값을 대신하지 않았다.
  확인 불가 0개는 본연결의 핵심 판정에 한정된다. 전체 사이트의 지원 범위는 미조사이다.

11월 30일 후속 실험
  evidence/followup_20261130/results.csv  도메인 3곳의 A·B 연결 6건
  evidence/followup_20261130/run.json  실행 조건과 명령
  python src/verify_tls_followup.py  저장된 후속 실험 대조
