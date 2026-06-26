#!/usr/bin/env python3
from __future__ import annotations
import importlib.util,json,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOG=ROOT/'qa/logs/REPRODUCIBILITY-PREFLIGHT.log'
REPORT=ROOT/'qa/reproducibility_preflight.json'

def load_builder():
    spec=importlib.util.spec_from_file_location('build_release',ROOT/'qa/build_release.py')
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def main():
    m=load_builder()
    with tempfile.TemporaryDirectory(prefix='pdfapp-repro-preflight-') as td:
        a=Path(td)/'build-a.zip'; b=Path(td)/'build-b.zip'
        ra=m.build(a); rb=m.build(b)
        identical=ra['sha256']==rb['sha256'] and a.read_bytes()==b.read_bytes()
    report={'passed':identical,'exit_code':0 if identical else 1,'algorithm':'ZIP_DEFLATED level=9; sorted POSIX paths; fixed 2026-06-25T00:00:00; normalized 0644/0755 modes','two_builds_identical':identical,'build_1_sha256':ra['sha256'],'build_2_sha256':rb['sha256'],'file_count':ra['files'],'zip_bytes':ra['bytes'],'scope':'preflight package state before final evidence generation; the final release is rebuilt twice after all in-package evidence is frozen'}
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    LOG.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True)+'\n'+f"exit_code={report['exit_code']}\n",encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False,sort_keys=True)); return report['exit_code']
if __name__=='__main__': raise SystemExit(main())
