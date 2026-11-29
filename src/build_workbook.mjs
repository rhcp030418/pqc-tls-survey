import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Workbook, SpreadsheetFile } from '@oai/artifact-tool';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = async f => JSON.parse(await fs.readFile(path.join(root,f),'utf8'));
const direct = await read('output/direct_results.json');
const program = await read('evidence/program_final/results.json');
const comparisons = await read('output/comparison.json');
const wb = Workbook.create();
const summary = wb.worksheets.add('방식비교');
const ds = wb.worksheets.add('AI직접');
const ps = wb.worksheets.add('프로그램');
const cols = [
 ['id','ID',9],['sector','분야',13],['name','사이트',23],['domain','도메인',27],
 ['started_at','조사 시작 KST',30],['protocol','TLS 버전',13],['cipher','암호 스위트',38],
 ['group','협상 그룹',28],['pqc_status','연결의 PQC 판정',31],['issuer_cn','리프 발급자 CN',59],
 ['public_key_algorithm','리프 공개키 알고리즘',25],['public_key_bits','공개키 비트',14],
 ['public_key_curve','공개키 곡선',18],['certificate_signature','리프 인증서 서명',32],
 ['key_exchange','키 교환 방식',26],['remote_ip','접속 IPv4',20],
 ['certificate_sha256','리프 인증서 SHA256',98],['evidence','TLS 원본 로그',65],['certificate_evidence','인증서 원본 로그',65]
];
for(const [sheet,records,method] of [[ds,direct,'direct'],[ps,program,'program_final']]){
 const data = [cols.map(c=>c[1]),...records.map(r=>cols.map(([k])=>{
   if(k==='started_at') return new Date(r[k].replace(/\+09:00$/, 'Z')); // Store KST wall clock, keeping fractional seconds away from a rounding boundary.
   if(k==='evidence') return `evidence/${method}/${r.domain}.tls.txt`;
   if(k==='certificate_evidence') return `evidence/${method}/${r.domain}.cert.txt`;
   return r[k] ?? '';
 }))];
 sheet.getRange('A1:S13').values=data;
 sheet.showGridLines=false;
 sheet.getRange('A1:S13').format.font={name:'Malgun Gothic',size:10,color:'#17212B'};
 sheet.getRange('A1:S13').format.verticalAlignment='center';
 sheet.getRange('A1:S13').format.rowHeight=30;
 sheet.getRange('A1:S1').format.fill='#23394D';
 sheet.getRange('A1:S1').format.font={name:'Malgun Gothic',size:10,bold:true,color:'#FFFFFF'};
 sheet.getRange('A1:S1').format.horizontalAlignment='center';
 cols.forEach((c,i)=>sheet.getRangeByIndexes(0,i,13,1).format.columnWidth=c[2]);
 sheet.getRange('E2:E13').setNumberFormat('yyyy-mm-dd hh:mm:ss.000');
 sheet.getRange('L2:L13').setNumberFormat('0');
 sheet.getRange('E2:F13').format.horizontalAlignment='center';
 sheet.getRange('L2:L13').format.horizontalAlignment='center';
 for(let r=3;r<=13;r+=2)sheet.getRange(`A${r}:S${r}`).format.fill='#F0F4F7';
 sheet.tables.add('A1:S13',true,method==='direct'?'DirectObservations':'ProgramObservations');
 sheet.freezePanes.freezeRows(1); sheet.freezePanes.freezeColumns(4);
}
summary.showGridLines=false;
summary.getRange('B2:G27').format.font={name:'Malgun Gothic',size:10,color:'#17212B'};
summary.getRange('B2:G27').format.verticalAlignment='center';
summary.getRange('B2:G27').format.rowHeight=29;
summary.getRange('B2').values=[['PQC 조사 두 방식 비교']];
summary.getRange('B2').format.font={name:'Malgun Gothic',size:15,bold:true};
summary.getRange('B4:D7').values=[['연결 판정','AI 직접','프로그램'],['적용 확인',null,null],['해당 연결에서 PQC 미사용',null,null],['확인 불가',null,null]];
for(let r=5;r<=7;r++){
 summary.getRange(`C${r}`).formulas=[[`=COUNTIF('AI직접'!$I$2:$I$13,B${r})`]];
 summary.getRange(`D${r}`).formulas=[[`=COUNTIF('프로그램'!$I$2:$I$13,B${r})`]];
}
summary.getRange('B9').values=[['2026-10-30 관측 연결 12개씩. 전체 사이트 지원률이 아님.']];
summary.getRange('B11:G11').values=[['사이트','기술 필드 일치','접속 IP 일치','리프 지문 일치','조사 간격 초','PQC 판정']];
for(let i=0;i<12;i++){
 const r=12+i,s=i+2;
 summary.getRange(`B${r}:G${r}`).values=[[direct[i].name,null,null,null,comparisons[i].time_gap_seconds,direct[i].pqc_status]];
 summary.getRange(`C${r}`).formulas=[['='+Array.from('FGHIJKLMNO',c=>`IF('AI직접'!${c}${s}='프로그램'!${c}${s},1,0)`).join('+')]];
 summary.getRange(`D${r}`).formulas=[[`=IF('AI직접'!P${s}='프로그램'!P${s},"일치","다름")`]];
 summary.getRange(`E${r}`).formulas=[[`=IF('AI직접'!Q${s}='프로그램'!Q${s},"일치","다름")`]];
 if(i%2===1)summary.getRange(`B${r}:G${r}`).format.fill='#F0F4F7';
}
summary.getRange('B25').values=[['일치 기술 필드 합계']];
summary.getRange('C25').formulas=[['=SUM(C12:C23)']];
summary.getRange('D25').values=[['총 120개']];
summary.getRange('B27').values=[['핵심 10필드 비교. RSA 공개키 곡선 공란은 해당 없음. 근거는 각 조사표의 원본 경로 참조.']];
for(const rg of ['B4:D4','B11:G11']){
 summary.getRange(rg).format.fill='#23394D';
 summary.getRange(rg).format.font={name:'Malgun Gothic',size:10,bold:true,color:'#FFFFFF'};
 summary.getRange(rg).format.horizontalAlignment='center';
}
summary.getRange('B11:G11').format.rowHeight=35;
summary.getRange('B:B').format.columnWidth=31;
summary.getRange('C:F').format.columnWidth=18;
summary.getRange('G:G').format.columnWidth=32;
summary.getRange('F12:F23').setNumberFormat('0.0');
summary.getRange('C5:F25').format.horizontalAlignment='center';
summary.getRange('B9:G9').format.font={name:'Malgun Gothic',size:10,color:'#4E5D6B'};
wb.recalculate();
const expected = [[4,4],[8,8],[0,0]];
const values=summary.getRange('C5:D7').values;
if(JSON.stringify(values)!==JSON.stringify(expected))throw new Error('Count mismatch '+JSON.stringify(values));
if(summary.getRange('C25').values[0][0]!==120)throw new Error('Comparison mismatch');
await fs.writeFile(path.join(root,'qa/workbook_inspection.json'),(await wb.inspect({kind:'table',range:'방식비교!B4:G25',include:'values,formulas',tableMaxRows:25,tableMaxCols:6,maxChars:18000})).ndjson);
const errors=await wb.inspect({kind:'match',searchTerm:'#REF!|#DIV/0!|#VALUE!|#NAME\\?|#NUM!|#NULL!',options:{useRegex:true,maxResults:30}});
await fs.writeFile(path.join(root,'qa/workbook_errors.json'),errors.ndjson);
const xlsx=await SpreadsheetFile.exportXlsx(wb);
await xlsx.save(path.join(root,'output/PQC_조사표.xlsx'));
const preview=await wb.render({sheetName:'방식비교',range:'B2:G27',scale:1.5,format:'png'});
await fs.writeFile(path.join(root,'qa/workbook_summary.png'),new Uint8Array(await preview.arrayBuffer()));
for(const [sheetName,range,file] of [['AI직접','D1:I13','direct_tls'],['프로그램','D1:I13','program_tls'],['프로그램','J1:O13','program_cert']]){
 const img=await wb.render({sheetName,range,scale:1.3,format:'png'});
 await fs.writeFile(path.join(root,`qa/workbook_${file}.png`),new Uint8Array(await img.arrayBuffer()));
}
console.log(JSON.stringify({counts:values,matchingFields:summary.getRange('C25').values,output:'output/PQC_조사표.xlsx'}));
