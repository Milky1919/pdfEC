#!/usr/bin/env python3
from __future__ import annotations
import csv,json,sys
from pathlib import Path
import yaml
from lib_checks import ROOT,run_check,auth_ops,openapi_ops,deref

def db_result(tid):
 p=ROOT/'qa/db_invariants_report.json'
 if not p.exists(): return False,'db_invariants_report.json missing',{}
 r=json.loads(p.read_text()); x=next((x for x in r['results'] if x['id']==tid),None)
 return bool(x and x['passed']),x['evidence'] if x else 'result missing',x or {}

def computation_result(tid):
 p=ROOT/'qa/computation_rules_report.json'
 if not p.exists(): return False,'computation_rules_report.json missing',{}
 r=json.loads(p.read_text()); x=next((x for x in r.get('results',[]) if x.get('id')==tid),None)
 passed=bool(x and x.get('passed') and x.get('rule_id')==tid.replace('AT-COMP-','CR-'))
 return passed,('dynamic computation rule passed' if passed else 'dynamic computation rule missing/failed'),x or {}

def api_result(opid):
 _,ao=auth_ops(); o,oo=openapi_ops(); a=next((x for x in ao.values() if x['operationId']==opid),None)
 if not a: return False,'authorization operation missing',{}
 op=oo.get((a['method'].lower(),a['path']))
 if not op: return False,'OpenAPI operation missing',{}
 problems=[]
 if op.get('operationId')!=opid: problems.append('operationId')
 if op.get('x-roles')!=a['roles']: problems.append('x-roles')
 expsec=([] if a['roles']==['PUBLIC'] else ([{'reviewerSession':[]}] if a['roles']==['REVIEWER'] else ([{'publicShareBearer':[]}] if a['roles']==['PUBLIC_SHARE'] else [{'internalSession':[]}])))
 if op.get('security')!=expsec: problems.append('security')
 if a['status'] not in op.get('responses',{}): problems.append('success status')
 if a['request']:
  rb=op.get('requestBody',{})
  if not rb: problems.append('requestBody')
  else:
   if a.get('special',{}).get('raw_pdf_upload'):
    s=rb.get('content',{}).get('application/pdf',{}).get('schema',{})
   elif a['request'] in ('DocumentCreateMultipart','PolicyMultipart'):
    s=rb.get('content',{}).get('multipart/form-data',{}).get('schema',{})
   else:
    s=rb.get('content',{}).get('application/json',{}).get('schema',{})
   if s.get('$ref','').split('/')[-1] != a['request']: problems.append(f'request schema {s}')
 else:
  if 'requestBody' in op: problems.append('unexpected requestBody')
 # Verify successful response type without conflating dedicated PDF with exports.
 if a['response']=='EmptyResponse':
  if 'content' in op['responses'][a['status']]: problems.append('204 content')
 elif a.get('special',{}).get('range'):
  if set(['200','206','416'])-set(op['responses']): problems.append('range status')
  if list(op['responses']['200'].get('content',{}))!=['application/pdf']: problems.append('range content type')
 elif a.get('special',{}).get('sse'):
  if 'text/event-stream' not in op['responses']['200'].get('content',{}): problems.append('SSE content type')
 elif a['response']=='PolicyBinary':
  ct=set(op['responses'][a['status']].get('content',{})); exp={'application/pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document'}
  if ct!=exp: problems.append('policy content types')
 elif a['response']=='ExportBinary':
  ct=set(op['responses'][a['status']].get('content',{})); exp={'application/zip','text/csv','application/json','application/pdf'}
  if ct!=exp: problems.append('export content types')
 else:
  s=op['responses'][a['status']].get('content',{}).get('application/json',{}).get('schema',{})
  if s.get('$ref','').split('/')[-1]!=a['response']: problems.append(f'response schema {s}')
 return not problems,('contract fields exact' if not problems else '; '.join(problems)),{'operation':a,'problems':problems}

def main():
 contract=yaml.safe_load((ROOT/'contracts/acceptance_tests.yaml').read_text())
 tests=contract['tests']; results=[]
 for t in tests:
  e=t['executor']; kind=e['kind']
  if kind=='db_invariant': passed,evidence,detail=db_result(e['result_id'])
  elif kind=='api_contract': passed,evidence,detail=api_result(e['operation_id'])
  elif kind=='contract_check':
   r=run_check(e['check']); passed,evidence,detail=r.passed,r.evidence,r.details
  elif kind=='computation_rule': passed,evidence,detail=computation_result(e['result_id'])
  else: passed,evidence,detail=False,f'unknown executor {kind}',{}
  results.append({'id':t['id'],'category':t['category'],'requirement_id':t['requirement_id'],'passed':passed,'given':t['given'],'when':t['when'],'then':t['then'],'input':t['input'],'expected':t['expected'],'assertion':t['assertion'],'assertion_evaluated':passed,'executor':e,'evidence':evidence,'details':detail})
  print(('PASS' if passed else 'FAIL')+f" {t['id']} {t['category']}: {evidence}")
 report={'version':contract['version'],'total':len(results),'passed':sum(x['passed'] for x in results),'failed':sum(not x['passed'] for x in results),'results':results}
 (ROOT/'qa/acceptance_results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 with (ROOT/'qa/acceptance_results.csv').open('w',encoding='utf-8-sig',newline='') as f:
  fields=['id','category','requirement_id','passed','given','when','then','input','expected','assertion','assertion_evaluated','executor','evidence']; w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
  for r in results:
   row={k:r[k] for k in fields}; row['input']=json.dumps(row['input'],ensure_ascii=False,sort_keys=True); row['expected']=json.dumps(row['expected'],ensure_ascii=False,sort_keys=True); row['executor']=json.dumps(row['executor'],ensure_ascii=False,sort_keys=True); w.writerow(row)
 print(f"SUMMARY {report['passed']}/{report['total']} passed")
 return 0 if report['total']==contract.get('test_count')==len(tests) and report['failed']==0 else 1
if __name__=='__main__': sys.exit(main())
