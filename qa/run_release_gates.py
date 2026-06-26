#!/usr/bin/env python3
from __future__ import annotations
import argparse,json,shlex,subprocess,sys
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1]

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--exclude',action='append',default=[]); ap.add_argument('--only',action='append',default=[]); ap.add_argument('--append',action='store_true'); args=ap.parse_args()
 c=yaml.safe_load((ROOT/'contracts/release_gates.yaml').read_text()); results=[]
 for g in c['gates']:
  if g['id'] in args.exclude or (args.only and g['id'] not in args.only): continue
  env=dict(__import__('os').environ); env['PYTHONDONTWRITEBYTECODE']='1'
  proc=subprocess.run(g['command'],cwd=ROOT,shell=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env)
  evidence=ROOT/g['evidence']; evidence.parent.mkdir(parents=True,exist_ok=True)
  body=proc.stdout
  if not body.endswith('\n'): body+='\n'
  body+=f'exit_code={proc.returncode}\n'
  evidence.write_text(body,encoding='utf-8')
  passed=proc.returncode==g['expected_exit']; results.append({'id':g['id'],'command':g['command'],'exit_code':proc.returncode,'expected_exit':g['expected_exit'],'passed':passed,'evidence':g['evidence']})
  print(('PASS' if passed else 'FAIL')+f" {g['id']} exit={proc.returncode}",flush=True)
 selected_failed=sum(not r['passed'] for r in results)
 outpath=ROOT/'qa/release_gate_results.json'
 if args.append and outpath.exists():
  prior=json.loads(outpath.read_text()); merged={r['id']:r for r in prior.get('results',[])}; merged.update({r['id']:r for r in results})
  order=[g['id'] for g in c['gates']]; results=[merged[i] for i in order if i in merged]
 report={'gate_count':len(results),'passed':sum(r['passed'] for r in results),'failed':sum(not r['passed'] for r in results),'results':results}
 outpath.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(f"SUMMARY {report['passed']}/{report['gate_count']} passed",flush=True)
 return 0 if selected_failed==0 else 1
if __name__=='__main__': sys.exit(main())
