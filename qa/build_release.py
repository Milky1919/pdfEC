#!/usr/bin/env python3
from __future__ import annotations
import argparse
import hashlib
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIXED_ZIP_DT=(2026,6,25,0,0,0)
EXCLUDE_PARTS={'__pycache__','.pytest_cache','.ruff_cache','.mypy_cache','.git'}
EXCLUDE_PREFIXES=('docker/runtime/','runtime/','release/','tmp/')
EXCLUDE_PATHS={'docker/.env'}

def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
 return h.hexdigest()

def build(dst:Path):
 def included(p):
  rel=p.relative_to(ROOT).as_posix()
  return (p.is_file() and not any(x in p.parts for x in EXCLUDE_PARTS)
          and rel not in EXCLUDE_PATHS and not rel.startswith(EXCLUDE_PREFIXES))
 files=sorted((p for p in ROOT.rglob('*') if included(p)),key=lambda p:p.relative_to(ROOT).as_posix())
 prefix=ROOT.name
 with zipfile.ZipFile(dst,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
  for p in files:
   rel=p.relative_to(ROOT).as_posix(); zi=zipfile.ZipInfo(f'{prefix}/{rel}',FIXED_ZIP_DT)
   zi.create_system=3; mode=0o755 if os.access(p,os.X_OK) else 0o644; zi.external_attr=(mode & 0xFFFF)<<16; zi.compress_type=zipfile.ZIP_DEFLATED
   z.writestr(zi,p.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
 return {'files':len(files),'sha256':digest(dst),'bytes':dst.stat().st_size}

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--verify-reproducible',action='store_true'); ap.add_argument('--output-dir',default=str(ROOT.parent)); args=ap.parse_args()
 out=Path(args.output_dir); out.mkdir(parents=True,exist_ok=True); final=out/f'{ROOT.name}.zip'
 if args.verify_reproducible:
  with tempfile.TemporaryDirectory() as td:
   a=Path(td)/'a.zip'; b=Path(td)/'b.zip'; ra=build(a); rb=build(b)
   identical=ra['sha256']==rb['sha256'] and a.read_bytes()==b.read_bytes()
   if not identical: raise SystemExit('deterministic ZIP mismatch')
   shutil.copyfile(a,final)
  report={'reproducible':True,'build_1_sha256':ra['sha256'],'build_2_sha256':rb['sha256'],'final_sha256':digest(final),'file_count':ra['files'],'zip_bytes':final.stat().st_size,'zip_path':final.name}
  (out/f'{ROOT.name}.reproducible_build_report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
  (out/f'{ROOT.name}.zip.sha256').write_text(f"{report['final_sha256']}  {final.name}\n")
  # Gate stdout intentionally omits ZIP hash to avoid a self-referential in-package evidence log.
  print("reproducible=true two_builds_identical=true")
 else:
  r=build(final); print(json.dumps(r,sort_keys=True))
 return 0
if __name__=='__main__': raise SystemExit(main())
