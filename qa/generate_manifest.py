#!/usr/bin/env python3
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1]
EXCLUDE_PARTS={'__pycache__','.pytest_cache','.ruff_cache','.mypy_cache','.git'}
EXCLUDE_PREFIXES=('docker/runtime/','runtime/','release/','tmp/')
EXCLUDE_PATHS={'docker/.env'}
DYNAMIC_PREFIXES=('qa/logs/','qa/render_contacts/','reports/')
DYNAMIC_NAMES={'SPEC_MANIFEST.yaml','SHA256SUMS','qa/acceptance_results.json','qa/acceptance_results.csv','qa/release_gate_results.json','qa/independent_review_report.json','qa/final_self_review.json','qa/consistency_report.json','qa/manifest_validation_report.json','qa/computation_rules_report.json','qa/computation_rules_results.csv','qa/db_invariants_report.json','qa/db_bypass_report.json','qa/db_bypass_attempts.csv','qa/certificate_test_report.json','qa/restore_test_report.json','qa/nginx_test_report.json','qa/prepare_host_report.json','qa/container_build_report.json','qa/seed_runtime_report.json','qa/render_validation.json','qa/reproducibility_preflight.json'}

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
 return h.hexdigest()

def files():
 def included(p):
  rel=p.relative_to(ROOT).as_posix()
  return (p.is_file() and not any(x in p.parts for x in EXCLUDE_PARTS)
          and rel not in EXCLUDE_PATHS and not rel.startswith(EXCLUDE_PREFIXES))
 return sorted((p for p in ROOT.rglob('*') if included(p)),key=lambda p:p.relative_to(ROOT).as_posix())

def normative(p):
 rel=p.relative_to(ROOT).as_posix()
 return rel not in DYNAMIC_NAMES and not rel.startswith(DYNAMIC_PREFIXES) and not rel.endswith('.pre.json')

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--full',action='store_true'); a=ap.parse_args()
 entries=[]
 for p in files():
  if normative(p): entries.append({'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)})
 manifest={'package_id':'PDFAPP-SPEC-PACK','version':'3.2.0','scope':'normative payload; local runtime, temporary files, VCS metadata, generated release bundles, reports, QA logs/results and checksum files are excluded','excluded':['.git/**','docker/.env','docker/runtime/**','runtime/**','release/**','tmp/**','reports/**','SPEC_MANIFEST.yaml','SHA256SUMS','qa/logs/**','qa/render_contacts/**','qa/acceptance_results.*','qa/release_gate_results.json','qa/independent_review_report.json','qa/final_self_review.json','qa/*_report.json','qa/*_results.json','qa/*_results.csv','qa/db_bypass_attempts.csv','**/__pycache__/**','**/.pytest_cache/**','**/.ruff_cache/**','**/.mypy_cache/**','*.pre.json'],'file_count':len(entries),'files':entries}
 (ROOT/'SPEC_MANIFEST.yaml').write_text(yaml.safe_dump(manifest,allow_unicode=True,sort_keys=False,width=140),encoding='utf-8')
 if a.full:
  current=[p for p in files() if p.name!='SHA256SUMS']
  (ROOT/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(ROOT).as_posix()}\n' for p in current),encoding='utf-8')
 print(f'manifest_files={len(entries)} full_checksums={sum(1 for _ in (ROOT/"SHA256SUMS").read_text(encoding="utf-8").splitlines()) if a.full else "not_written"}')
 return 0
if __name__=='__main__': raise SystemExit(main())
