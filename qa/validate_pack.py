#!/usr/bin/env python3
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
from lib_checks import ROOT,run_check
GROUPS={
 'inventory':['inventory'],
 'consistency':['operation_set','role_matrix','state_sets','state_transitions','config_env','secret_mounts','bootstrap_isolation','bootstrap_variable','storage_mount','correction_upload','record_kind','transaction_conditional','list_schemas','range_contract','sse_contract','policy_body','transaction_fields','limits','row_version_columns','signature_columns','self_signed_boundary','aatl_boundary','search_fields','export_formats','audit_key_rotation','audit_append_only','artifact_types','integrity_triggers','policy_unique','legal_hold_triggers','purge_quorum','change_exclusion','pointer_integrity','lineage','cookie_profiles','docker_context','compose_storage','signer_secrets','seed_map','gate_commands','gate_evidence','single_canonical','requirement_references','acceptance_specificity','openapi_closed_schemas','computation_rules'],
 'nginx':['nginx_redirect','nginx_headers','dev_hsts','nginx_buffering'],
 'render':['render'],
 'findings':['findings'],
 'manifest':['manifest'],
}
GROUPS['all']=sum(GROUPS.values(),[])

def main():
 p=argparse.ArgumentParser(); p.add_argument('--check',choices=GROUPS,required=True); p.add_argument('--output'); a=p.parse_args()
 names=[]
 for x in GROUPS[a.check]:
  if x not in names: names.append(x)
 results=[]
 for name in names:
  r=run_check(name); d={'check':name,**r.to_dict()}; results.append(d); print(('PASS' if r.passed else 'FAIL')+f' {name}: {r.evidence}')
 report={'group':a.check,'total':len(results),'passed':sum(x['passed'] for x in results),'failed':sum(not x['passed'] for x in results),'results':results}
 if a.output: Path(a.output).write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 print(f"SUMMARY {report['passed']}/{report['total']} passed")
 return 0 if report['failed']==0 else 1
if __name__=='__main__': sys.exit(main())
