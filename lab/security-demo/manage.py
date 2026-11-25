"""Operate only the controlled demo; never re-provision historical applications."""
import argparse,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
STATE=ROOT/'lab/local-gitlab/.state'
sys.path.insert(0,str(ROOT/'lab/local-gitlab'))
from provision import api

def compose(file,action,*services):
    subprocess.run(['docker','compose','-f',str(ROOT/file),action,*services],check=True)

def runner(start):
    pidfile=STATE/'runner.pid'
    if pidfile.exists():
        pid=int(pidfile.read_text());assert pid>1
        p=subprocess.run(['ps','-p',str(pid),'-o','command='],capture_output=True,text=True)
        if p.returncode==0:
            if not p.stdout.strip().startswith(str(STATE/'gitlab-runner')+' run --config '):raise RuntimeError('Runner PID belongs to another process')
            if start:return
            os.kill(pid,15)
        pidfile.unlink()
    if start:
        with (STATE/'runner.log').open('ab') as log:
            p=subprocess.Popen([str(STATE/'gitlab-runner'),'run','--config',str(STATE/'runner.toml'),'--working-directory',str(STATE)],stdout=log,stderr=log,start_new_session=True,env=dict(os.environ,PATH='/usr/local/bin:/opt/homebrew/bin:'+os.environ['PATH']))
        pidfile.write_text(str(p.pid))

def main():
    p=argparse.ArgumentParser(description='Управление одним контролируемым демо-проектом');p.add_argument('command',choices=['start','scan','results','stop']);args=p.parse_args()
    data=json.loads((STATE/'controlled-demo.json').read_text());pid=int(data['project_id'])
    if args.command=='start':
        compose('lab/local-gitlab/compose.yaml','start','gitlab')
        compose('infra/defectdojo/compose.yaml','start','postgres','valkey','uwsgi','celeryworker','nginx')
        runner(True);print('Приложения и Runner запущены. Дождитесь загрузки GitLab; pipeline автоматически не запускается.');return
    if args.command in ('scan','stop'):
        for status in ('running','pending'):
            if api('GET',f'projects/{pid}/pipelines?status={status}'):raise RuntimeError('Демо-pipeline ещё выполняется; дождитесь завершения.')
    if args.command=='stop':
        runner(False);compose('lab/local-gitlab/compose.yaml','stop','gitlab');compose('infra/defectdojo/compose.yaml','stop','nginx','uwsgi','celeryworker','valkey','postgres');return
    if args.command=='scan':
        result=api('POST',f'projects/{pid}/pipeline',{'ref':'main'});data.update(pipeline_id=result['id'],pipeline_url=result['web_url']);(STATE/'controlled-demo.json').write_text(json.dumps(data,indent=2));(STATE/'demo-last-run.json').write_text(json.dumps({'project':pid,'pipeline':result['id'],'source_commit':result['sha']}));print(result['web_url']);return
    result=api('GET',f"projects/{pid}/pipelines/{data['pipeline_id']}");print(result['status'],result['web_url'])
    for job in api('GET',f"projects/{pid}/pipelines/{data['pipeline_id']}/jobs"):
        print(job['name'],job['status'],job['web_url'])
        if job.get('artifacts_file'):print(job['web_url']+'/artifacts/browse/.securecode-reports/')

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,AssertionError) as e:raise SystemExit(str(e))
