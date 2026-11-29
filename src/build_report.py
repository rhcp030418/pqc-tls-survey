"""Create the Korean PDF report from audited observations (reportlab)."""
import json
from pathlib import Path
from datetime import datetime
from collections import Counter
from xml.sax.saxutils import escape
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

ROOT = Path(__file__).resolve().parents[1]
read = lambda f: json.loads((ROOT/f).read_text(encoding='utf-8'))
D = read('output/direct_results.json')
A = read('evidence/program_final/results.json')
C = read('output/comparison.json')
V = read('qa/verification_summary.json')
M = read('evidence/program_final/run_metadata.json')
assert V['matching_fields'] == V['field_comparisons'] == 120
assert Counter(r['pqc_status'] for r in A) == {'적용 확인':4,'해당 연결에서 PQC 미사용':8}
assert all(r['handshake_verified'] for r in A)
pdfmetrics.registerFont(TTFont('Malgun','C:/Windows/Fonts/malgun.ttf'))
pdfmetrics.registerFont(TTFont('MalgunBold','C:/Windows/Fonts/malgunbd.ttf'))
pdfmetrics.registerFontFamily('Malgun',normal='Malgun',bold='MalgunBold',italic='Malgun',boldItalic='MalgunBold')
W,H = A4
WIDTH = W-84
styles = {
 'title': ParagraphStyle('title',fontName='MalgunBold',fontSize=23,leading=31,spaceAfter=15,textColor=colors.black,wordWrap='CJK'),
 'h1': ParagraphStyle('h1',fontName='MalgunBold',fontSize=16,leading=23,spaceBefore=4,spaceAfter=12,wordWrap='CJK',textColor=colors.black),
 'h2': ParagraphStyle('h2',fontName='MalgunBold',fontSize=11.5,leading=17,spaceBefore=10,spaceAfter=6,wordWrap='CJK',textColor=colors.black),
 'body': ParagraphStyle('body',fontName='Malgun',fontSize=10,leading=16,spaceAfter=9,wordWrap='CJK'),
 'small': ParagraphStyle('small',fontName='Malgun',fontSize=8.3,leading=12.3,spaceAfter=6,wordWrap='CJK',textColor=colors.HexColor('#3E4B56')),
 'cell': ParagraphStyle('cell',fontName='Malgun',fontSize=8.3,leading=12,wordWrap='CJK'),
 'head': ParagraphStyle('head',fontName='MalgunBold',fontSize=8.6,leading=12,wordWrap='CJK',textColor=colors.white),
 'code': ParagraphStyle('code',fontName='Malgun',fontSize=8.2,leading=12.5,spaceAfter=9,wordWrap='CJK'),
}
story=[]
def p(text,kind='body'):
    story.append(Paragraph(text,styles[kind]))
def h(text): p(text,'h1')
def sub(text): p(text,'h2')
def page(): story.append(PageBreak())
def table(headers, rows, widths, small=False):
    def cell(x,header=False):
        return Paragraph(escape(str(x)).replace('\n','<br/>'),styles['head' if header else 'cell'])
    t=Table([[cell(x,True) for x in headers]]+[[cell(x) for x in row] for row in rows],colWidths=widths,repeatRows=1,hAlign='LEFT')
    t.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#23394D')),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F1F4F7')]),
        ('GRID',(0,0),(-1,-1),0.4,colors.HexColor('#D9D9D9')),
        ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
        ('LEFTPADDING',(0,0),(-1,-1),7),('RIGHTPADDING',(0,0),(-1,-1),7),
        ('TOPPADDING',(0,0),(-1,-1),6 if small else 7),('BOTTOMPADDING',(0,0),(-1,-1),6 if small else 7),
    ]))
    story.append(t);story.append(Spacer(1,9))
def tm(s):return s[11:19]
aliases={'TLS_AES_256_GCM_SHA384':'A','ECDHE-RSA-AES256-GCM-SHA384':'B','ECDHE-RSA-AES128-GCM-SHA256':'C','AES256-SHA':'D'}
def connections(rows):
    table(['ID와 사이트','시작 시각\nKST','TLS\n스위트','실제 그룹 또는 키 교환','PQC 판정'],[
        [f"{r['id']} {r['name']}",tm(r['started_at']),r['protocol'].replace('TLSv','')+' / '+aliases[r['cipher']],
         r['group'].replace('해당 없음 (정적 RSA)','정적 RSA\n그룹 해당 없음'),
         '적용 확인' if r['pqc_status']=='적용 확인' else '해당 연결\nPQC 미사용'] for r in rows],
         [116,64,61,157,WIDTH-398],True)
def cipher_legend():
    p('암호 스위트 약어는 표를 읽기 위한 표기이며 원본 조사표에는 전체 이름을 저장했다.','small')
    p('A = TLS_AES_256_GCM_SHA384<br/>B = ECDHE-RSA-AES256-GCM-SHA384<br/>C = ECDHE-RSA-AES128-GCM-SHA256<br/>D = AES256-SHA = TLS_RSA_WITH_AES_256_CBC_SHA','small')
def certs(rows):
    table(['ID','리프 발급자 CN','리프 공개키','리프 인증서 서명'],[
        [r['id'],r['issuer_cn'],('EC 256비트\nprime256v1' if r['public_key_algorithm']=='id-ecPublicKey' else 'RSA 2048비트'),
         'ECDSA / SHA-256' if r['certificate_signature']=='ecdsa-with-SHA256' else 'RSA / SHA-256'] for r in rows],
         [32,247,113,WIDTH-392],True)

# Page 1
p('국내 웹사이트의 PQC 적용 및<br/>디지털 인증서 현황 조사','title')
p('AI 직접 분석과 AI 개발 프로그램의 실제 연결 결과 비교<br/>조사일 2026년 10월 30일 · 모든 시각은 한국 표준시 UTC+09:00','small')
h('1 조사 목적과 두 가지 접근 방향')
p('국내 웹사이트 12개의 TLS 연결과 서버 인증서를 조사하여 양자내성암호(PQC) 키 교환의 실제 사용 여부를 확인했다. AI가 기존 OpenSSL 도구의 출력을 직접 읽는 방식과, AI가 작성한 Python 프로그램으로 같은 도구를 호출·정리하는 방식을 비교했다.')
p('<b>핵심 관측 결과</b> 두 방식 모두 네이버·쿠팡·11번가·G마켓의 연결에서 X25519MLKEM768을 확인했다. 나머지 8개 연결은 고전 키 교환이었다. 공통 기술 필드 120개는 모두 일치했다. 이 결과는 선정한 도메인의 관측 연결에 한정되며 국내 전체 사이트의 보급률을 뜻하지 않는다.')
h('2 공통 조사 대상과 항목')
p('금융·공공·포털·전자상거래에서 각 3개 대표 도메인을 목적 표집했다. 특정 분야에 치우치지 않도록 수를 맞췄으며, 난수 표본이나 이용량 가중 표본은 아니다. 로그인·거래·개인정보 입력 없이 TLS 연결만 수행했다.','small')
table(['분야','ID','서비스','조사 도메인'],[[r['sector'],r['id'],r['name'],r['domain']] for r in D],[69,32,172,WIDTH-273],True)
p('공통 조사 항목: 협상 TLS 버전과 암호 스위트, 리프 인증서 발급자·공개키·서명 알고리즘, 실제 키 교환 그룹, ML-KEM 및 하이브리드 PQC 판정.','small')

# Page 2
page();h('2 공통 조사 대상과 항목 계속')
sub('실행 조건과 관측 범위')
table(['조건','두 방식에 적용한 내용'],[
 ['시각','직접 조사 시작 15:10:26~15:11:20\n최종 자동 조사 15:15:15~15:15:28'],
 ['도구','OpenSSL 3.6.0, Library 3.6.0, mingw64\n자동 수집 Python 3.14.7 / 프로그램 1.0.1'],
 ['접속','같은 Windows 11 호스트에서 IPv4 TCP 443. 도메인별 SNI 지정.'],
 ['TLS 제안','버전·암호 스위트는 OpenSSL 기본값. 그룹은\nX25519MLKEM768:X25519:P-256:P-384 순서.'],
 ['신뢰 검증','같은 CA 묶음과 -verify_hostname, -verify_return_error 사용.'],
 ['기타','ALPN 미설정. HTTP 요청·리다이렉트 추적·로그인·세션 재개 없음. 자동 조사는 순차 1회, 제한 25초.']
 ],[81,WIDTH-81],True)
p('CA 묶음은 curl.se의 Mozilla CA 추출 파일을 2026-10-30에 내려받아 고정했다. 파일·OpenSSL 실행파일·코드 해시와 절대경로는 run_metadata.json에 있다. 접속 IP는 DNS 전체 목록이 아니라 OpenSSL이 실제 접속한 주소를 기록했다. [8]','small')
sub('판정 기준')
p('<b>적용 확인</b>: 검증에 성공한 연결에서 ML-KEM을 포함하는 실제 협상 그룹을 확인했다. <b>해당 연결에서 PQC 미사용</b>: 고전 그룹 또는 TLS 1.2 정적 RSA 키 교환이 확인됐다. <b>확인 불가</b>: 연결 실패·검증 실패·시간 초과·그룹 증거 누락 등으로 판정을 뒷받침할 수 없다.')
p('TLS 1.3의 암호 스위트는 키 교환 그룹과 별도로 확인해야 한다. ML-KEM은 공유 비밀을 설정하는 KEM이고, ML-DSA는 전자서명 알고리즘이다. X25519MLKEM768은 X25519와 ML-KEM-768을 결합한 그룹으로 등록되어 있다. RSA/ECDSA 인증서와 하이브리드 TLS 키 교환은 함께 사용될 수 있다. [1][4][5][6]')
h('3 AI 직접 분석 방법과 결과')
p('맞춤 수집 프로그램을 작성하기 전에 사이트별 openssl s_client와 openssl x509를 개별 실행했다. 원본 출력 전체를 저장하고, 기존 검색 도구 rg로 필요한 행을 표시한 뒤 AI가 읽어 manual_findings.json에 전사했다. 별도 웹 평가 서비스의 점수나 제품 홍보로 실제 협상 결과를 대체하지 않았다. 공개 자료는 용어와 판정 기준에만 사용했다. [2][3][7]')
p('직접 명령은 evidence/direct/commands.txt, 개별 시작 시각은 도메인.time.txt, TLS 출력과 인증서 설명은 각각 도메인.tls.txt와 도메인.cert.txt에 보존했다. CSV 변환·메타데이터 병합은 직접 판독을 확정한 뒤 수행한 산출물 후처리다.','small')

# Page 3
page();h('3 AI 직접 분석 결과 TLS와 키 교환')
p('아래는 2026-10-30의 직접 관측이다. 각 행은 한 연결이며, 모든 본조사 연결의 인증서 검증이 성공했다. 시각은 명령 시작 시각으로 초 단위 표시했다. 도메인은 1쪽의 ID와 대응한다.','small')
connections(D);cipher_legend()
sub('직접 판독에서 확인한 사항')
p('TLS 1.3은 7개, TLS 1.2는 5개 연결이었다. X25519MLKEM768은 4개, X25519는 4개, secp256r1은 3개, 정적 RSA는 1개였다. secp256r1은 로그의 prime256v1과 같은 곡선이므로 비교표에서 이름을 통일했다.')
p('홈택스는 Protocol: TLSv1.2와 AES256-SHA를 관측했다. 동일 로그의 New, SSLv3 문구를 버전 판정에 사용하지 않았다. openssl ciphers 출력에서 AES256-SHA의 Kx=RSA를 확인했고, 별도의 -tls1_2 -brief 연결에서도 TLSv1.2와 같은 스위트가 확인됐다. 명명 그룹이 없는 정적 RSA이므로 “그룹 해당 없음”으로 기록했다. [7]')
p('근거 예: 네이버 .tls.txt 100행의 그룹, 홈택스 262~263행의 스위트와 실제 Protocol. 전체 행별 근거는 qa/evidence_anchors.csv에 있다. 홈택스 보충 로그는 hometax_brief.txt이며 본 12개 집계에 추가하지 않았다.','small')

# Page 4
page();h('3 AI 직접 분석 결과 디지털 인증서')
p('인증기관은 서버가 보낸 <b>리프 인증서를 직접 발급한 중간 CA의 CN</b>이다. 인증서 체인의 루트 CA와 동일한 개념이 아니다. 공개키는 리프 SubjectPublicKeyInfo, 서명은 CA가 리프 인증서에 적용한 Signature Algorithm이다.','small')
certs(D)
p('표의 RSA / SHA-256은 sha256WithRSAEncryption, ECDSA / SHA-256은 ecdsa-with-SHA256을 뜻한다. EC 공개키의 정확한 필드 이름은 id-ecPublicKey이며 곡선은 prime256v1이다. RSA 공개키의 곡선 필드는 해당 없음이다. 전체 DN과 원문 알고리즘은 인증서 로그에 보존했다.','small')
sub('키 교환과 인증서 서명의 분리')
p('리프 공개키는 RSA 2048비트 10개와 EC 256비트 2개였다. 리프 인증서 서명은 RSA/SHA-256 11개와 ECDSA/SHA-256 1개였으며, 본 관측에서 PQC 인증서 서명은 확인되지 않았다.')
p('네이버는 EC 공개키를 가진 리프 인증서가 RSA/SHA-256으로 서명되어 있었고, TLS 키 교환은 X25519MLKEM768이었다. G마켓은 EC 공개키와 ECDSA/SHA-256 인증서 서명을 쓰면서 같은 하이브리드 키 교환을 했다. 따라서 “RSA 인증서이므로 PQC가 아니다” 또는 “EC 인증서이므로 PQC이다”라는 판정은 성립하지 않는다.')
p('확인하지 못한 범위: 모든 인증서 체인의 PQC 전환 상태, 인증서 투명성·폐지 상태 전체 점검, 사이트 내부 PKI, 다른 가상호스트·모바일 앱의 인증 체계. TLS 기본 검증 통과를 이들 항목의 통과로 확대하지 않았다.','small')

# Page 5
page();h('4 AI를 활용한 프로그램 개발 및 분석 결과')
sub('개발 방식과 저장 구조')
p('AI가 Python 표준 라이브러리로 survey_tls.py를 작성했다. CSV 사이트 목록을 읽어 OpenSSL을 인수 배열로 실행하고, 원본 바이트를 먼저 저장한 후 필드를 추출한다. 사이트별 인증서 PEM·TLS/인증서 로그·명령·시간·종료코드·해시를 남기고 CSV와 JSON을 생성한다. 기존 파일이 있는 출력 폴더는 덮어쓰지 않는다.')
p('실제 Protocol 필드 우선, 리프 인증서와 TLS peer signature 분리, 알려진 그룹의 명시적 판정, 정적 RSA 예외, 시간 초과와 검증 실패 시 확인 불가 처리를 구현했다. 최초 1.0.0을 실행한 뒤 콘솔 UTF-8 출력을 수정한 1.0.1을 전체 사이트에 재실행했다. 양 실행의 기술 필드는 동일했다.','small')
sub('프로그램이 수집한 TLS와 키 교환')
connections(A)
p('스위트 A~D의 전체 이름은 3쪽과 같다. 프로그램은 문자열 전체를 저장한다. 최종 실행 구간은 '+tm(M['started_at'])+'~'+tm(M['ended_at'])+'이며, 연결의 핵심 판정에 확인 불가는 0개였다. 모든 행의 종료코드는 0, Verify return code는 0 (ok)였다.','small')
p('원본: evidence/program_final/도메인.tls.txt 및 도메인.cert.txt.<br/>추출값: results.csv, results.json. 실행 조건: run_metadata.json.','small')

# Page 6
page();h('4 프로그램 분석 결과 인증서와 검증')
certs(A)
p('프로그램에서도 리프 공개키 RSA 10개·EC 2개, 리프 서명 RSA 11개·ECDSA 1개가 수집됐다. 리프 인증서 서명에서 PQC 사용을 확인한 사례는 0개다. 표의 알고리즘 약어는 4쪽과 동일하며, 이 표는 최종 프로그램 실행 결과에서 작성했다.','small')
sub('추출값과 원본 대조')
p('수동 전사와 프로그램 결과를 사이트별 10개 필드로 비교하여 120개 모두 일치했다. 원본 로그의 버전·스위트·그룹·검증 결과는 행 번호를 붙여 대조했다. OpenSSL 파서와 별도로 cryptography 50.0.2로 두 방식의 PEM 24개를 해석하여 발급자 CN·키 종류·길이·EC 곡선·서명 OID·SHA-256 지문을 확인했다.')
p('프로그램의 저장 로그 해시 12쌍을 대조했고 불일치는 없었다. 회귀 테스트 6개는 실제 하이브리드 연결, SSLv3 문구 오독 방지, 비정상 종료, 시간 초과, 그룹 누락, 미등록 그룹을 다뤘다. 모두 통과했다. 테스트용 변형 데이터는 관측 표에 포함하지 않았다.','small')
p('검증 결과: qa/verification_summary.json, qa/evidence_anchors.csv, qa/test_results.txt. 재검증 소스: src/verify_results.py, src/test_survey_tls.py. 이 독립 검증은 인증서 형식 해석과 증거 대조이며, 다른 네트워크에서 새 연결을 수행한 독립 실험은 아니다.','small')

# Page 7
page();h('5 두 방식의 결과 비교')
table(['비교 항목','실제 결과'],[
 ['공통 기술 항목','TLS 버전·스위트·발급자 CN·공개키 알고리즘·비트·곡선·리프 서명·그룹·키 교환 방식·PQC 판정: 12개 × 10개 = 120개 모두 일치'],
 ['핵심 정보의 확보','두 방식 모두 12개 연결의 핵심 항목 확인. 정적 RSA에는 그룹이 해당 없음. 두 방식의 항목별 확보 범위가 같음.'],
 ['PQC 키 교환','각 방식 적용 확인 4개, 해당 연결에서 미사용 8개, 확인 불가 0개.'],
 ['인증서 동일성','리프 인증서 SHA-256 지문 12개 모두 동일.'],
 ['시점','사이트별 두 방식 시작 시각 차이 '+f"{min(r['time_gap_seconds'] for r in C):.1f}~{max(r['time_gap_seconds'] for r in C):.1f}"+'초. 약 4~5분 간격.']
 ],[105,WIDTH-105],True)
sub('달랐던 접속 IP와 설명 가능한 범위')
table(['도메인','직접 조사 IP','프로그램 IP'],[[r['domain'],r['direct_ip'],r['program_ip']] for r in C if not r['same_ip']],[207,152,WIDTH-359],True)
p('<b>실제 관측</b> 세 도메인의 연결 IP는 달랐지만 인증서 지문과 기술 항목은 같았다. <b>AI의 해석</b> DNS 응답 순환·로드밸런싱·CDN 종단 선택은 가능한 원인이다. DNS 응답 전체나 사업자 구성 정보를 수집하지 않았으므로 어떤 메커니즘 때문인지는 확인 불가이다.')
sub('반복 조사와 결과 정리의 장단점')
table(['관점','AI 직접 분석','AI 개발 프로그램'],[
 ['이상값 해석','홈택스 표기·CA 문제를 문맥과 추가 도구로 점검. 전사 오류와 누락 위험이 있음.','같은 판정 규칙을 반복 적용. 규칙 오류가 있으면 모든 행에 확산될 수 있음.'],
 ['반복과 정리','새 도메인마다 개별 실행·판독 필요. 원본과 설명을 함께 검토하기 쉬움.','목록만 바꿔 수집·CSV·해시 기록 가능. 미등록 출력 형식은 판정 보류 필요.'],
 ['이번 실험의 한계','판독·정리 작업 시간을 별도로 재지 않음.','최종 수집 약 13.9초이나 개발·수정·검증 시간은 제외됨.']
 ],[66,(WIDTH-66)/2,(WIDTH-66)/2],True)
p('이번 결과는 정보량의 우열을 보여주지 않는다. 자동화의 반복성과 직접 판독의 문맥 검토가 함께 유용했다. 두 방식이 같은 OpenSSL을 사용했으므로 구현 다양성에 의한 검증도 아니며, 전체 작업 효율의 정량적 우열은 측정하지 않았다.','small')

# Page 8
page();h('6 PQC 전환을 위한 개선 방향과 조사 한계')
sub('표본에서 관측된 PQC 현황')
table(['분야','조사 연결 수','적용 확인','해당 연결 미사용'],[
 [sector,3,sum(r['pqc_status']=='적용 확인' for r in A if r['sector']==sector),sum(r['pqc_status']!='적용 확인' for r in A if r['sector']==sector)] for sector in ['금융','공공','포털','전자상거래']],
 [140,110,110,WIDTH-360],True)
p('각 방식의 관측 연결 12개 중 4개(33.3%)에서 하이브리드 PQC가 확인됐다. 모두 X25519MLKEM768이었다. 순수 ML-KEM 그룹은 이번 클라이언트가 제안하지 않았으므로 별도의 지원 여부를 판단할 수 없다. 인증서 PQC 서명도 이번 리프 인증서에서는 확인되지 않았다.')
sub('관측에 근거한 기술적 개선 제안')
p('<b>고전 키 교환이 선택된 종단</b> 정부24·정책브리핑·다음처럼 TLS 1.3이어도 고전 그룹이 선택될 수 있다. TLS 종료 지점의 라이브러리·로드밸런서·CDN 설정을 점검하고 표준 ML-KEM 하이브리드 그룹의 협상 가능성과 우선순위를 시험할 필요가 있다. 이번 미사용 관측만으로 미지원이라고 단정해서는 안 된다. [1][3][6]')
p('<b>TLS 1.2가 선택된 종단</b> 국민·신한·우리은행, 홈택스, 네이트의 관측 연결은 TLS 1.2였다. 호환성 조사 후 TLS 1.3과 하이브리드 전환을 검토할 수 있다. 특히 홈택스의 관측 스위트는 정적 RSA와 CBC를 사용하므로 ECDHE 및 AEAD 중심으로 점검할 우선순위가 있다. 이는 해당 연결의 개선 제안이며 서비스 전체 설정에 대한 취약성 판정이 아니다. [1][7]')
p('<b>이미 하이브리드를 협상한 종단</b> 다른 IP·지역·IPv6·클라이언트에서 유지되는지 확인하고, 큰 키 교환 메시지에 따른 중간장비 호환성·핸드셰이크 지연·실패율을 측정해야 한다. OpenSSL 문서도 큰 ClientHello와 방화벽 호환성 문제를 설명한다. 기존 Kyber 시험 그룹과 표준 ML-KEM 그룹을 구분해야 한다. [3][6]')
p('<b>인증서 전환은 별도 추진</b> 키 교환 전환으로 인증서 서명까지 양자내성이 생기지 않는다. CA·브라우저·검증 라이브러리·키 보관 장비의 지원 및 정책을 확인하며 ML-DSA 등 서명 체계의 적용을 별도 검토해야 한다. 본조사는 해당 서비스의 인증서 전환 로드맵이나 상용 지원 가능성을 확인하지 않았다. [4][5]')
sub('확인 불가 항목과 확대 조사')
p('이 조사는 동일 호스트의 IPv4 TCP 한 경로, 짧은 시간대, 특정 그룹 제안 순서에 제한된다. 모든 지원 버전·스위트·그룹을 열거하지 않았고 다른 그룹을 강제하는 완전 탐색도 하지 않았다. IPv6·QUIC/HTTP3·브라우저별 ClientHello·다른 지역·시간·하위 도메인·내부 원본 서버는 미조사이다. 표본 전체에 확인 불가 0개라는 표현은 핵심 연결 판정만 뜻한다.')
p('후속 조사는 동일 조건의 시계열 반복, IPv4/IPv6 및 여러 네트워크, 지원 그룹별 통제 실험, 다른 TLS 구현을 포함해야 한다. 인증서 서명과 키 교환을 각각 계측하고 실패 원인을 별도 보존하면 관측 범위를 넓힐 수 있다.','small')

# Page 9
page();h('7 AI 활용 내용과 참고문헌')
p('OpenAI Codex가 첨부 요구 해석, 표본 선정, 개별 명령 실행·로그 판독, 프로그램·회귀 테스트 작성, 결과 비교와 보고서 작성을 수행했다. 다른 AI를 사용했다고 주장하지 않는다. AI_활용기록.txt에 실제 작업·오류·수정 내용을 보존했다. 사람의 독립 검토를 받았다는 가정도 두지 않았다.')
p('예비 네이버 연결의 CA 오류는 CA 묶음을 지정한 검증 성공 연결로 재확인했다. 예비 연결은 본집계에서 제외했다. 홈택스의 버전 표시 문제는 별도 brief 연결과 스위트 설명으로 대조했다. 이 과정에서 AI의 초안 해석을 원본 근거로 수정·검증했다.','small')
sub('참고문헌과 근거 자료')
refs=[
 ('1','IETF RFC 8446 The Transport Layer Security Protocol Version 1.3','https://www.rfc-editor.org/rfc/rfc8446.html','TLS 1.3 구조와 키 교환·인증 분리'),
 ('2','OpenSSL 3.6 openssl s_client','https://docs.openssl.org/3.6/man1/openssl-s_client/','SNI·호스트 검증·인증서 출력 옵션'),
 ('3','OpenSSL 3.6 SSL_CTX_set1_curves','https://docs.openssl.org/3.6/man3/SSL_CTX_set1_curves/','그룹 제안과 키 공유, 하이브리드 그룹 및 호환성'),
 ('4','NIST FIPS 203 Module Lattice Based Key Encapsulation Mechanism Standard','https://csrc.nist.gov/pubs/fips/203/final','ML-KEM의 역할'),
 ('5','NIST FIPS 204 Module Lattice Based Digital Signature Standard','https://csrc.nist.gov/pubs/fips/204/final','ML-DSA 전자서명의 역할'),
 ('6','IANA Transport Layer Security Parameters Supported Groups','https://www.iana.org/assignments/tls-parameters','X25519MLKEM768 등록값 4588 및 구성'),
 ('7','OpenSSL 3.6 openssl ciphers','https://docs.openssl.org/3.6/man1/openssl-ciphers/','스위트 명칭·도입 버전·키 교환 설명'),
 ('8','curl CA Extract','https://curl.se/docs/caextract.html','Mozilla CA 묶음의 출처'),
]
for n,title,url,usage in refs:
    p(f'[{n}] <link href="{url}" color="#1C4D78">{escape(title)}</link><br/>{escape(usage)}. 열람 2026-10-30.','small')
p('공개 자료의 URL과 로컬 스냅샷 대응은 evidence/sources/index.json에 기록했다. 개별 사이트 값의 1차 근거는 직접·프로그램 원본 로그이며, 첨부 과제는 evidence/assignment.png에 보존했다. 공개 자료와 사이트 실측을 섞어 집계하지 않았다.','small')
sub('산출물 확인과 재실행')
p('output/PQC_조사표.xlsx의 방식비교·AI직접·프로그램 시트와 CSV 조사표를 제공한다. src/survey_tls.py가 제출용 수집기이며, 실행 방법과 파일 목록은 README.txt에 있다. MANIFEST_SHA256.txt로 파일 무결성을 확인할 수 있다.','small')
p('재실행 예시 (과제 폴더에서):<br/>py -3.14 src/survey_tls.py --sites sites.csv --cafile evidence/ca-bundle.pem --out evidence/rerun_01','code')
p('같은 명령이라도 시점·DNS·접속 경로가 바뀌면 결과가 달라질 수 있다. 새 결과는 새 관측으로 보존하며 과거 직접 조사값을 덮어쓰지 않는다.','small')

def footer(canvas,doc):
    canvas.saveState()
    canvas.setFont('Malgun',8)
    canvas.setFillColor(colors.HexColor('#53616D'))
    canvas.drawString(42,24,'국내 웹사이트 PQC 현황 조사  |  2026-10-30')
    canvas.drawRightString(W-42,24,str(doc.page))
    canvas.restoreState()

outfile=ROOT/'output/PQC_비교보고서.pdf'
doc=SimpleDocTemplate(str(outfile),pagesize=A4,rightMargin=42,leftMargin=42,topMargin=39,bottomMargin=43,title='국내 웹사이트의 PQC 적용 및 디지털 인증서 현황 조사',author='AI 활용 조사 보고서',pageCompression=1)
doc.build(story,onFirstPage=footer,onLaterPages=footer)
print(str(outfile))
