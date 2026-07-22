#!/usr/bin/env python3
from __future__ import annotations
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/'qa/container_build_report.json'
LOG=ROOT/'qa/logs/CONTAINER-SEED-VALIDATION.log'

def wait_json(url:str, timeout:float=8.0):
    deadline=time.time()+timeout; last=None
    while time.time()<deadline:
        try:
            with urllib.request.urlopen(url,timeout=1) as r:
                return r.status,json.loads(r.read())
        except Exception as e:
            last=repr(e); time.sleep(.1)
    raise RuntimeError(f'endpoint timeout {url}: {last}')

def main():
    lines=[]; checks={}; proc=None
    try:
        dockerfile=(ROOT/'docker/Dockerfile').read_text(encoding='utf-8')
        build=yaml.safe_load((ROOT/'BUILD_PROFILE.yaml').read_text(encoding='utf-8'))
        compose=yaml.safe_load((ROOT/'docker/compose.yaml').read_text(encoding='utf-8'))
        py_ref=build['base_images']['python']; ng_ref=build['base_images']['nginx']
        from_ref=next(x.split(None,1)[1] for x in dockerfile.splitlines() if x.startswith('FROM '))
        proxy_ref=compose['services']['proxy']['image']
        copies=[]; missing=[]
        for m in re.finditer(r'^COPY\s+(?:--[^ ]+\s+)*(\S+)\s+(\S+)',dockerfile,re.M):
            src,dst=m.groups(); copies.append({'source':src,'destination':dst})
            if not (ROOT/src).exists(): missing.append(src)
        checks['copy_sources_exist']=not missing
        checks['python_base_digest_exact']=from_ref==py_ref and re.fullmatch(r'.+@sha256:[0-9a-f]{64}',from_ref) is not None
        checks['nginx_base_digest_exact']=proxy_ref==ng_ref and re.fullmatch(r'.+@sha256:[0-9a-f]{64}',proxy_ref) is not None
        checks['nonroot_user_directive']='USER 10001:10001' in dockerfile
        checks['healthcheck_defined']='HEALTHCHECK ' in dockerfile and '/health/live' in dockerfile
        checks['entrypoint_source_exists']=(ROOT/'seed_app/app/main.py').exists()
        if not all(checks.values()): raise RuntimeError(f'static Dockerfile checks failed: {checks}, missing={missing}')
        # Execute the exact seed entrypoint under UID/GID 10001 in an isolated copied context.
        with tempfile.TemporaryDirectory(prefix='pdfapp-container-seed-') as td:
            td=Path(td); os.chmod(td,0o755); appdir=td/'seed_app'; shutil.copytree(ROOT/'seed_app',appdir); os.chmod(appdir,0o755)
            for p in appdir.rglob('*'):
                try: os.chown(p,10001,10001)
                except PermissionError: pass
            def demote():
                os.setgid(10001); os.setuid(10001); os.setsid()
            child_env={k:v for k,v in os.environ.items() if not k.startswith('PDFAPP_')}
            child_env.update({'PDFAPP_ENV':'test','PDFAPP_PUBLIC_BASE_URL':'http://localhost:8000',
                              'PDFAPP_DATA_ROOT':str(td/'data'),'PDFAPP_SESSION_COOKIE_NAME':'pdfapp_session_test',
                              'PDFAPP_REVIEWER_COOKIE_NAME':'pdfapp_reviewer_test','PDFAPP_SESSION_COOKIE_SECURE':'false'})
            proc=subprocess.Popen([sys.executable,'-m','app.main'],cwd=appdir,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                  text=True,preexec_fn=demote,env=child_env)
            live_status,live=wait_json('http://127.0.0.1:8000/health/live')
            ready_status,ready=wait_json('http://127.0.0.1:8000/health/ready')
            uid_line=next((x for x in Path(f'/proc/{proc.pid}/status').read_text().splitlines() if x.startswith('Uid:')),'')
            runtime_uid=int(uid_line.split()[1]) if uid_line else None
            checks['runtime_uid_10001']=runtime_uid==10001
            checks['live_200']=live_status==200 and live=={'status':'live'}
            checks['ready_200_seed_incomplete']=ready_status==200 and ready.get('contract_version')=='3.2.0' and ready.get('product_complete') is False
            if not all(checks.values()): raise RuntimeError(f'runtime checks failed: {checks}')
            lines += [f'pid={proc.pid}',f'runtime_uid={runtime_uid}',f'live={live_status} {json.dumps(live,sort_keys=True)}',f'ready={ready_status} {json.dumps(ready,sort_keys=True)}']
        available={x:bool(shutil.which(x)) for x in ['docker','podman','buildah','nerdctl']}
        report={
          'passed':True,'exit_code':0,
          'validation_scope':'Dockerfile/Compose context completeness, immutable base-image references, and exact seed entrypoint smoke test as UID/GID 10001',
          'actual_oci_daemon_build_executed':False,
          'actual_oci_daemon_build_reason':'No Docker/Podman/Buildah/nerdctl CLI is installed in this execution environment. The product agent remains required to execute docker compose build as a product-completion gate.',
          'oci_tools_available':available,'dockerfile_copy':copies,'missing_copy_sources':missing,
          'python_base_image':from_ref,'nginx_base_image':proxy_ref,'checks':checks,
          'live_response':live,'ready_response':ready,'runtime_uid':runtime_uid}
    except Exception as e:
        proc_output=''
        if proc and proc.poll() is not None and proc.stdout:
            try: proc_output=proc.stdout.read()
            except Exception: pass
        report={'passed':False,'exit_code':1,'error':f'{type(e).__name__}: {e}','checks':checks,'process_output':proc_output}
    finally:
        if proc and proc.poll() is None:
            try: os.killpg(proc.pid,signal.SIGTERM); proc.wait(timeout=3)
            except Exception:
                try: proc.kill()
                except Exception: pass
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    LOG.write_text('\n'.join(lines+[json.dumps(report,ensure_ascii=False,sort_keys=True),f"exit_code={report['exit_code']}"])+"\n",encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False,sort_keys=True))
    return report['exit_code']
if __name__=='__main__': raise SystemExit(main())
