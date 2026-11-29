# 국내 웹사이트 12곳의 TLS·인증서·PQC 실측 조사

2026년 10월 30일, 금융·공공·포털·전자상거래에서 각각 3개 도메인에 접속했다. AI 직접 분석과 프로그램 분석 모두 네이버·쿠팡·11번가·G마켓에서 하이브리드 키 교환을 확인했다. 나머지 8곳에서는 고전 키 교환을 관측했다. 서버 인증서의 발급자 서명은 12곳 모두 RSA 또는 ECDSA였다. 이 결과는 당시 접속 조건에서 실제로 협상된 값이다.

[최종 보고서 PDF](word_20261030/output/암호프로그래밍고급_중간고사_최종제출본.pdf) · [Word](word_20261030/output/암호프로그래밍고급_중간고사_최종제출본.docx) · [전체 조사표 Excel](output/PQC_조사표.xlsx)

## 도메인별 실측 결과

사이트 이름을 누르면 해당 연결의 TLS 기록이 열린다. 비교 항목 10개의 정의는 보고서 10쪽에 있다.

| 분야 | 사이트 | TLS | 협상 그룹 또는 키 교환 | 키 교환에서 PQC 사용 | 두 방식의 일치 항목 |
|---|---|---|---|---|---|
| 금융 | [KB국민은행](evidence/direct/www.kbstar.com.tls.txt) | 1.2 | secp256r1 | 미사용 | 10/10 |
| 금융 | [신한은행](evidence/direct/www.shinhan.com.tls.txt) | 1.2 | secp256r1 | 미사용 | 10/10 |
| 금융 | [우리은행](evidence/direct/www.wooribank.com.tls.txt) | 1.2 | secp256r1 | 미사용 | 10/10 |
| 공공 | [정부24](evidence/direct/www.gov.kr.tls.txt) | 1.3 | X25519 | 미사용 | 10/10 |
| 공공 | [국세청 홈택스](evidence/direct/www.hometax.go.kr.tls.txt) | 1.2 | 정적 RSA | 미사용 | 10/10 |
| 공공 | [대한민국 정책브리핑](evidence/direct/www.korea.kr.tls.txt) | 1.3 | X25519 | 미사용 | 10/10 |
| 포털 | [네이버](evidence/direct/www.naver.com.tls.txt) | 1.3 | X25519MLKEM768 | 확인 | 10/10 |
| 포털 | [다음](evidence/direct/www.daum.net.tls.txt) | 1.3 | X25519 | 미사용 | 10/10 |
| 포털 | [네이트](evidence/direct/www.nate.com.tls.txt) | 1.2 | X25519 | 미사용 | 10/10 |
| 전자상거래 | [쿠팡](evidence/direct/www.coupang.com.tls.txt) | 1.3 | X25519MLKEM768 | 확인 | 10/10 |
| 전자상거래 | [11번가](evidence/direct/www.11st.co.kr.tls.txt) | 1.3 | X25519MLKEM768 | 확인 | 10/10 |
| 전자상거래 | [G마켓](evidence/direct/www.gmarket.co.kr.tls.txt) | 1.3 | X25519MLKEM768 | 확인 | 10/10 |

두 방식은 같은 OpenSSL 환경을 사용했다. 12곳 × 10개 항목에서 120개 값이 일치했다. 직접 분석과 프로그램 분석의 각 12건은 별도 연결이다.

- [실제 조사 대상](sites.csv) · [AI 직접 분석 결과](output/direct_results.csv) · [프로그램 분석 결과](output/program_results.csv) · [도메인별 비교](output/comparison.csv)
- [직접 분석 로그와 인증서](evidence/direct/) · [프로그램 로그와 인증서](evidence/program_final/) · [원본 로그에서 값을 찾을 수 있는 94개 행 위치](qa/evidence_anchors.csv)
- [실측 결과 검증 코드](src/verify_results.py) · [회귀 테스트](src/test_survey_tls.py) · [검증 결과 요약](qa/verification_summary.json)

## 11월 30일 후속 실험

정부24·대한민국 정책브리핑·다음에서 도메인별 IP를 고정하고 TLS 1.3 제안 그룹만 바꿨다. 기존 그룹 목록에서는 세 곳 모두 X25519를 협상했다. 하이브리드만 제안한 연결은 세 곳 모두 핸드셰이크를 완료하지 못했다. 이 6건은 10월 본조사와 별도다.

[세 도메인의 조건별 로그와 해석](evidence/followup_20261130/) · [후속 실측 CSV](evidence/followup_20261130/results.csv) · [후속 실험 검증 코드](src/verify_tls_followup.py)

## 저장된 결과 검증

저장소를 내려받아 최상위 폴더에서 실행한다. 첫 번째 Python 명령은 검증에 쓰이는 패키지를 설치한다. 이후 두 검증 명령은 저장된 자료만 사용한다.

```sh
python -m pip install cryptography
python -m unittest discover -s src -p test_survey_tls.py -v
python src/verify_results.py
```

테스트 13개가 통과하면 검증 코드가 24건의 연결·서버 인증서를 대조하고 비교표와 검증 요약을 다시 작성한다. 제출 당시 파일의 무결성을 확인하려면 이 명령들을 실행하기 전에 저장소 최상위에서 SHA-256 목록을 확인한다. Git Bash와 Linux에서는 다음과 같이 실행할 수 있다.

```sh
sha256sum -c MANIFEST_SHA256.txt
```

## 수집 프로그램

- [10월 30일 실측에 사용한 소스](evidence/development/survey_tls_1.0.1.py)
- [재실행용 수집기](src/survey_tls.py) · [공개 인증서와 협상 항목을 저장하는 로그 필터](src/share_tls.py)

실측 환경은 Python 3.14.7과 OpenSSL 3.6.0이다. 수집기에는 Python 표준 라이브러리와 OpenSSL 실행 파일이 필요하다. 예시 도메인으로 새 결과를 만들려면 다음 명령을 사용한다.

```sh
python src/survey_tls.py --sites examples/sites.csv --cafile evidence/ca-bundle.pem --out results
```

실측에 사용한 입력은 `sites.csv`다. 새로 수집한 값은 접속 시각과 클라이언트 환경에 따라 달라질 수 있다. [제출 자료 구성과 실측 환경](README.txt)
