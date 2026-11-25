"""Read scanner evidence for this controlled fixture; never execute Java or print secrets."""
import argparse,json,re
from pathlib import Path

SQL_FILES=('CustomerSearch.java','OrderLookup.java','InvoiceExport.java','AuditSearch.java')

def check(reports):
    reports=Path(reports)
    manifest=json.loads((reports/'run.json').read_text())
    sast=json.loads((reports/'semgrep.json').read_text())['results']
    secrets=json.loads((reports/'gitleaks.json').read_text())
    sca=json.loads((reports/'trivy.json').read_text()).get('Results',[])
    receipt=json.loads((reports/'dojo-import.json').read_text())
    checks=[]
    def record(name,ok,detail):checks.append(dict(id=name,passed=bool(ok),detail=detail))
    def cwe(item,value):return bool(re.search(r'CWE-'+str(value)+r'\b',str(item.get('extra',{}).get('metadata',{}).get('cwe',''))))
    for index,name in enumerate(SQL_FILES,1):
        hits=[v for v in sast if v['path'].endswith('/'+name) and cwe(v,89)]
        record('SQL-0'+str(index),bool(hits),str(len(hits))+' SQL-signals')
    record('CMD-01',any(v['path'].endswith('/CommandRunner.java') and cwe(v,78) for v in sast),'HTTP input reaches process API')
    safe=[v for v in sast if v['path'].endswith('/SafeCustomerSearch.java') and cwe(v,89)]
    record('SAFE-01',not safe,'Expected no CWE-89; observed '+str(len(safe)))
    record('SECRET-01',any(v.get('File','').endswith('config/credentials.properties') for v in secrets),'Fabricated token detected; value intentionally omitted')
    for case_id,name,rule in [
        ('SECRET-AWS','aws.properties','aws-access-token'),
        ('SECRET-GITLAB','gitlab.properties','gitlab-pat'),
        ('SECRET-SLACK','slack.properties','slack-bot-token'),
        ('SECRET-STRIPE','stripe.properties','stripe-access-token'),
        ('SECRET-SENDGRID','sendgrid.properties','sendgrid-api-token')]:
        record(case_id,any(v.get('File','').endswith('config/'+name) and v.get('RuleID')==rule for v in secrets),'Service detector '+rule+'; fabricated value omitted')
    record('SAFE-ENV',not any(v.get('File','').endswith('config/safe-environment.properties') for v in secrets),'Environment references must not be reported as literal secrets')
    for case_id,name,category in [('HASH-01','WeakHash.java',328),('XML-01','UnsafeXml.java',611),('PATH-01','UnsafeFileRead.java',22),('DESER-01','UnsafeDeserialization.java',502)]:
        record(case_id,any(v['path'].endswith('/'+name) and cwe(v,category) for v in sast),'Expected CWE-'+str(category)+' in '+name)
    for case_id,name,category in [('SAFE-HASH','SafeHash.java',328),('SAFE-XML','SafeXml.java',611)]:
        record(case_id,not any(v['path'].endswith('/'+name) and cwe(v,category) for v in sast),'Expected no CWE-'+str(category)+' in '+name)
    record('SECRET-REDACTION',all(v.get('Secret')=='REDACTED' for v in secrets),'Raw secret values must not enter reports')
    record('SCA-01',any(v.get('VulnerabilityID')=='CVE-2021-44228' and 'log4j-core' in v.get('PkgName','') for target in sca for v in target.get('Vulnerabilities',[])),'Known Log4j training dependency identified')
    for case_id,package,version in [('SCA-02','commons-text','1.9'),('SCA-03','jackson-databind','2.9.9'),('SCA-04','commons-fileupload','1.3.1')]:
        hits=[v for target in sca for v in target.get('Vulnerabilities',[]) if v.get('PkgName','').split(':')[-1]==package and v.get('InstalledVersion')==version]
        record(case_id,bool(hits),package+' '+version+': '+str(len(hits))+' vulnerability signals')
    gaps=[dict(id='GAP-DESER-FQ',detected=any(v['path'].endswith('/DeserializationQualifiedGap.java') and cwe(v,502) for v in sast),detail='Fully qualified ObjectInputStream variant: diagnostic coverage observation, not an asserted-safe example')]
    links=receipt.get('sast_problems',{}).get('observation_links',[])
    sql_links=[v for v in links if any(v.get('path','').endswith('/'+name) for name in SQL_FILES) and v.get('category')=='CWE-89']
    ids={v['finding_id'] for v in sql_links}
    files={v['path'].rsplit('/',1)[-1] for v in sql_links}
    record('FOUR-CASES-ONE-CATEGORY',len(ids)==4 and files==set(SQL_FILES),'CWE-89: '+str(len(ids))+' cases; '+str(len(sql_links))+' signals')
    record('TECHNICAL-STATUS',manifest.get('status')=='complete' and receipt.get('status')=='complete','Scan and Dojo import complete')
    return dict(schema=1,status='passed' if all(v['passed'] for v in checks) else 'failed',commit=manifest.get('git',{}).get('commit'),run_id=manifest.get('run_id'),sql_cases=len(ids),sql_signals=len(sql_links),checks=checks,known_gaps=gaps)

def main():
    p=argparse.ArgumentParser();p.add_argument('--reports',required=True,type=Path);p.add_argument('--output',required=True,type=Path);args=p.parse_args()
    result=check(args.reports);args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    lines=['# Черновой отчёт для тимлида','', 'Учебный проект. Результаты сканеров не заменяют ручной разбор. Статус passed относится к обязательным ожиданиям; известные диагностические пропуски перечислены отдельно.', '', 'Коммит: `'+str(result['commit'])+'`','Запуск: `'+str(result['run_id'])+'`','', '| Проверка ловушки | Результат |','|---|---|']
    lines += ['| '+c['id']+' | '+('Ожидание выполнено' if c['passed'] else 'НЕ выполнено — требуется разбор')+' |' for c in result['checks']]
    lines += ['', 'SQL-категория: '+str(result['sql_cases'])+' независимых случаев и '+str(result['sql_signals'])+' сигналов.', '', '## Решение тимлида — заполнить после разбора', '', '- Ответственный и дата: не указаны.', '- Подтверждённые случаи: не оценены человеком.', '- Ложные срабатывания: не утверждены.', '- Временные исключения, обоснование и срок: не утверждены.', '- Решение о merge: не принято. Pipeline работает в режиме отчёта.']
    lines += ['', '## Диагностические варианты и известные пропуски'] + ['- '+g['id']+': '+('обнаружен' if g['detected'] else 'НЕ обнаружен — известный пробел') for g in result['known_gaps']]
    args.output.with_name('lead-report.md').write_text('\n'.join(lines)+'\n')
    for c in result['checks']:print(('PASS ' if c['passed'] else 'FAIL ')+c['id']+': '+c['detail'])
    for gap in result['known_gaps']:print(('FOUND ' if gap['detected'] else 'GAP ')+gap['id']+': '+gap['detail'])
    return 0 if result['status']=='passed' else 1

if __name__=='__main__':raise SystemExit(main())
