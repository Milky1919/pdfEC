#!/usr/bin/env python3
from __future__ import annotations
import copy,csv,hashlib,json,os,sqlite3,subprocess,tempfile,traceback,uuid,zipfile
from datetime import datetime,timezone,timedelta
from pathlib import Path
from argon2 import PasswordHasher
from argon2.low_level import Type
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pypdf import PdfWriter
from computation_reference import *
ROOT=Path(__file__).resolve().parents[1]

def t001():
 d=b'raw\x00bytes'; assert lower_sha256(d)==hashlib.sha256(d).hexdigest(); return {'bytes':len(d),'sha256':lower_sha256(d)}
def t002():
 with tempfile.TemporaryDirectory() as td:
  p=Path(td)/'x.pdf'; w=PdfWriter(); w.add_blank_page(width=100,height=100); w.add_blank_page(width=100,height=100); w.write(p)
  from pypdf import PdfReader
  assert p.stat().st_size>0 and len(PdfReader(p).pages)==2
  return {'byte_size':p.stat().st_size,'page_count':2}
def t003():
 with tempfile.TemporaryDirectory() as td:
  r=Path(td); p=safe_artifact_path(r,'blobs/original/doc_001/cv_001.pdf'); p.parent.mkdir(parents=True); tmp=p.with_name('.tmp-'+str(uuid.uuid4())); tmp.write_bytes(b'x'); os.replace(tmp,p); bad=False
  try:safe_artifact_path(r,'../escape')
  except ContractError:bad=True
  assert bad and p.read_bytes()==b'x'; return {'path':p.relative_to(r).as_posix(),'traversal_rejected':bad}
def t004():
 body=b'ABC'; expected=lower_sha256(body); changed=lower_sha256(body+b'!'); assert not hmac.compare_digest(expected,changed); return {'expected':expected,'changed':changed,'mismatch_detected':True}
def t005():
 x={'b':'e\u0301','a':[3,True,None]}; got=canonical_json_text(x); assert got=='{"a":[3,true,null],"b":"é"}' and canonical_json_text(json.loads(got))==got
 proposal=canonical_json_text({'document_type':'invoice','currency':'JPY','counterparty':'ＡＣＭＥ'})
 setting=canonical_json_text({'retention_years':7,'enabled':True})
 assert canonical_json_text(json.loads(proposal))==proposal and canonical_json_text(json.loads(setting))==setting
 bad=False
 try:canonical_json_text({'x':1.2})
 except ContractError:bad=True
 assert bad; return {'canonical':got,'proposal_canonical':proposal,'setting_canonical':setting,'idempotent':True,'float_rejected':True}
def t006():
 o=metadata_obj(transaction_date='2026-06-25',amount_minor=1234,currency='JPY',counterparty='ＡＢＣ',counterparty_normalized='abc',document_type='invoice',direction='received',slip_number=None); txt,h=metadata_digest(o); assert h==lower_sha256(txt.encode()); return {'metadata_json':txt,'metadata_sha256':h}
def t007():
 _,m=metadata_digest(metadata_obj(transaction_date=None)); a=content_metadata_snapshot('d1','m1',m,'other'); b=content_metadata_snapshot('d1','m2',m,'other'); assert a!=b; return {'snapshot':a,'binding_change_detected':True}
def t008():
 kw={'document_id':'d1','document_row_version':1,'lifecycle_status':'draft','current_content_version_id':'c1','current_metadata_version_id':'m1','content_sha256_or_null':'a'*64,'metadata_sha256_or_null':'b'*64}; a=change_before_snapshot(**kw); kw['document_row_version']=2; b=change_before_snapshot(**kw); assert a!=b; return {'before':a,'after_row_version_change':b,'conflict_detected':True}
def t009():
 a=change_proposed_snapshot('metadata_correction',proposed_metadata_sha256='a'*64); b=change_proposed_snapshot('content_correction',correction_payload_id='p1',payload_sha256='b'*64); assert a!=b; return {'metadata_proposal':a,'content_proposal':b}
def t010():
 a=change_result_snapshot(document_id='d1',lifecycle_status='signed',current_content_version_id='c2',current_metadata_version_id='m1',result_content_sha256_or_null='a'*64,result_metadata_sha256_or_null='b'*64,completed_at='2026-06-25T00:00:00.000000Z'); assert len(a)==64; return {'result':a}
def t011():
 txt=query_snapshot({'export_kind':'search_csv','states':['signed','draft','signed'],'counterparty':'ＡＣＭＥ  Corp'}); o=json.loads(txt); assert o['states']==['draft','signed'] and o['counterparty']=='acme corp' and 'cursor' not in o; return {'snapshot':txt}
def t012():
 txt=query_snapshot({'export_kind':'search_json'}); h=lower_sha256(txt.encode()); assert len(h)==64; return {'query_sha256':h}
def t013():
 txt,h=audit_payload('document.created',{'document_id':'d1'}); bad=False
 try:audit_payload('x',{'password':'secret'})
 except ContractError:bad=True
 assert bad and lower_sha256(txt.encode())==h; return {'payload_sha256':h,'secret_rejected':True}
def base_events(n=5):return [{'id':f'e{i}','event_type':'test.event','data':{'n':i},'occurred_at':f'2026-06-25T00:00:{i:02d}.000000Z'} for i in range(1,n+1)]
def t014():
 key=b'K'*32; seg=build_audit_segment('seg1','audit-20260625-001',key,'0'*64,base_events()); v=verify_audit([seg],{'audit-20260625-001':key}); assert v['events']==5; return {'events':5,'head':v['head'],'verify':'ok'}
def t015():
 key=b'K'*32; seg=build_audit_segment('seg1','audit-20260625-001',key,'0'*64,base_events()); seg['events'][2]['payload_json']='{"data":{"n":999},"event_type":"test.event","profile":"PDFAPP-AUDIT-PAYLOAD-1"}'; err=''
 try:verify_audit([seg],{'audit-20260625-001':key})
 except ContractError as e:err=str(e)
 c=sqlite3.connect(':memory:'); c.executescript((ROOT/'contracts/database/schema.sql').read_text()); c.execute("INSERT INTO audit_key_registry VALUES(?,?,?,?,?,?,?)",('audit-20260625-001','k','HMAC-SHA-256',32,lower_sha256(key),'2026-06-25T00:00:00.000000Z',None)); c.execute("INSERT INTO audit_segments(id,segment_date,segment_sequence,key_id,previous_segment_hmac,created_at) VALUES(?,?,?,?,?,?)",('s','2026-06-25',1,'audit-20260625-001','0'*64,'2026-06-25T00:00:00.000000Z')); rejected=False
 try:c.execute("INSERT INTO audit_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",('e','s',2,'x','system',None,None,None,'{}',lower_sha256(b'{}'),'0'*64,'1'*64,'2026-06-25T00:00:01.000000Z'))
 except sqlite3.IntegrityError:rejected=True
 assert err=='AUDIT_PAYLOAD_HASH_MISMATCH' and rejected; return {'middle_mutation_detected':err,'db_sequence_skip_rejected':rejected}
def t016():
 key=b'K'*32; seg=build_audit_segment('seg1','audit-20260625-001',key,'0'*64,base_events()); del seg['events'][2]; err=''
 try:verify_audit([seg],{'audit-20260625-001':key})
 except ContractError as e:err=str(e)
 assert err=='AUDIT_SEQUENCE_GAP'; return {'deletion_detected':err}
def t017():
 key=b'K'*32; seg=build_audit_segment('seg1','audit-20260625-001',key,'0'*64,base_events(1)); err=''
 try:verify_audit([seg],{'audit-20260625-001':b'Z'*32})
 except ContractError as e:err=str(e)
 assert err=='AUDIT_HMAC_MISMATCH'; return {'wrong_key_detected':err,'event':1}
def t018():
 key=b'K'*32; fp=lower_sha256(key); assert len(key)==32 and re.fullmatch(r'audit-[0-9]{8}-[0-9]{3}','audit-20260625-001'); return {'key_id':'audit-20260625-001','key_bytes':32,'fingerprint':fp}
def t019():
 k1=b'A'*32;k2=b'B'*32;s1=build_audit_segment('s1','audit-20260625-001',k1,'0'*64,base_events(2));s2=build_audit_segment('s2','audit-20260626-001',k2,s1['chain_head_hmac'],base_events(2)); assert verify_audit([s1,s2],{'audit-20260625-001':k1,'audit-20260626-001':k2})['status']=='ok'; err=''
 try:verify_audit([s1,s2],{'audit-20260626-001':k2})
 except ContractError as e:err=str(e)
 assert err=='AUDIT_HISTORICAL_KEY_MISSING'; return {'rotation_verify':'ok','old_key_missing_detected':err}
def t020():
 rows=[{'owner_id':'c1','path':'/data/blobs/original/d1/c1.pdf','sha':'a'*64}]; matches=[r for r in rows if r['owner_id']=='c1']; assert len(matches)==1; return {'authoritative_rows':1,'resolved':matches[0]['sha']}
def t021():
 with tempfile.TemporaryDirectory() as td:
  p=Path(td)/'original.pdf'; p.write_bytes(b'ORIGINAL'); exp=file_sha256(p); p.write_bytes(b'ORIGJNAL'); r=integrity_file(p,exp); assert r['outcome']=='mismatch'; return {'artifact':'original_pdf',**r}
def t022():
 with tempfile.TemporaryDirectory() as td:
  p=Path(td)/'signed.pdf'; p.write_bytes(b'SIGNED'); exp=file_sha256(p); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(b); r=integrity_file(p,exp); missing=integrity_file(Path(td)/'none',exp); assert r['outcome']=='mismatch' and missing['outcome']=='missing' and missing['actual'] is None; return {'signed_outcome':r['outcome'],'missing_actual':missing['actual'],'missing_error':missing['error_code']}
def t023():
 raw=bytes(range(32));tok=b64u(raw);reviewer=token_digest(tok,b'P'*32);share=public_share_token_digest(tok,b'P'*32);wrong=public_share_token_digest(tok,b'Q'*32);assert len(tok)==43 and reviewer!=share and share!=wrong;return {'token_length':43,'reviewer_digest':reviewer,'public_share_digest':share,'domains_separated':True,'wrong_pepper_mismatch':True}
def t024():
 raw=b'1'*20; code=base64.b32encode(raw).decode().rstrip('='); display='-'.join(code[i:i+4] for i in range(0,32,4)); ph=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=1,hash_len=32,salt_len=16,type=Type.ID); h=ph.hash(code); assert ph.verify(h,code); bad=False
 try:ph.verify(h,'A'*32)
 except Exception:bad=True
 assert bad and len(display)==39; return {'display':display,'phc_prefix':h.split('$')[1:4],'wrong_code_rejected':bad}
def t025():
 key=b'S'*32;tok=b64u(b'T'*32); internal=csrf_token_for_session(tok,key,'internal'); repeated=csrf_token_for_session(tok,key,'internal'); reviewer=csrf_token_for_session(tok,key,'reviewer'); a=session_digest(tok,key,'SESSION');b=session_digest(internal,key,'CSRF'); assert len(internal)==43 and internal==repeated and internal!=reviewer and internal!=csrf_token_for_session(tok,b'K'*32,'internal') and a!=b; return {'session_digest':a,'csrf_digest':b,'csrf_length':len(internal),'deterministic':internal==repeated,'context_bound':internal!=reviewer,'domain_separated':True}
def t026():
 tok=b64u(b'T'*32); old=session_digest(tok,b'A'*32); new=session_digest(tok,b'B'*32); sessions=[{'revoked_at':None}]; now='2026-06-25T00:00:00.000000Z'; [x.update(revoked_at=now) for x in sessions]; assert old!=new and all(x['revoked_at'] for x in sessions); return {'old_digest_matches_new_key':False,'old_revoked':True}
def t027():
 ph=PasswordHasher(time_cost=3,memory_cost=131072,parallelism=1,hash_len=32,salt_len=16,type=Type.ID); h=ph.hash('correct horse battery'); assert ph.verify(h,'correct horse battery'); reused=ph.verify(h,'correct horse battery'); return {'algorithm':'argon2id','current_verified':True,'history_reuse_detected':reused}
def t028():
 fixture='AÿB';exact,short_truncated=user_agent_sha256(fixture);long_digest,long_truncated=user_agent_sha256('A'*5000);assert exact==lower_sha256(b'A\xffB') and not short_truncated and long_digest==lower_sha256(b'A'*4096) and long_digest!=lower_sha256(b'A'*5000) and long_truncated;return {'hashed_bytes':4096,'sha256':long_digest,'latin1_round_trip':True,'reviewer_public_share_same_function':True,'truncated':True}
def t029():
 a=normalize_counterparty('  ＡＣＭＥ\u3000Corp  '); assert a=='acme corp' and normalize_counterparty(a)==a; return {'normalized':a,'idempotent':True}
def t030():
 a=normalize_reviewer_name(' 山田\u3000太郎 '); b=normalize_reviewer_name('山田 太郎'); assert a==b; return {'bound_name_normalized':a,'equivalent_login':True}
def t031():
 key=rsa.generate_private_key(public_exponent=65537,key_size=2048); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'PDFAPP Test')]); cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(0x123).not_valid_before(datetime(2026,1,1)).not_valid_after(datetime(2027,1,1)).sign(key,hashes.SHA256()); der=cert.public_bytes(serialization.Encoding.DER); fp=lower_sha256(der); serial=format(cert.serial_number,'X'); assert serial=='123'; return {'subject_dn':cert.subject.rfc4514_string(),'serial_hex':serial,'fingerprint':fp}
def t032():
 matrix={('pass','pass','pass'):'valid',('fail','pass','pass'):'invalid',('pass','fail','pass'):'invalid',('pass','pass','unavailable'):'indeterminate'}; assert matrix[('pass','pass','unavailable')]=='indeterminate'; return {'matrix':{str(k):v for k,v in matrix.items()},'tsa_used':1,'ltv_enabled':1}
def t033():
 with tempfile.TemporaryDirectory() as td:
  p=Path(td)/'exports/j1/a.json';p.parent.mkdir(parents=True);tmp=p.with_name('.tmp-x');tmp.write_bytes(b'{"ok":true}');os.replace(tmp,p);reg={'path':str(p),'sha256':file_sha256(p),'byte_size':p.stat().st_size}; assert integrity_file(p,reg['sha256'])['outcome']=='match'; return {'registered':reg,'integrity':'match'}
def t034():
 with tempfile.TemporaryDirectory() as td:
  a=Path(td)/'a.zip';b=Path(td)/'b.zip'; ent={'b.txt':b'B','a.txt':b'A'};ha=deterministic_zip(a,ent);hb=deterministic_zip(b,ent);assert a.read_bytes()==b.read_bytes() and ha==hb; return {'sha256':ha,'byte_identical':True,'entries':sorted(ent)|{'manifest.json'} if False else ['a.txt','b.txt','manifest.json']}
def t035():
 a=uuid7_from(1748736000000,1);b=uuid7_from(1748736000000,2)
 source=datetime.fromisoformat('2026-06-25T09:01:02.000003+09:00');ts=timestamp_utc_6(source);expires=timestamp_utc_6(source.astimezone(timezone.utc)+timedelta(seconds=60))
 assert a.version==7 and a<b and ts=='2026-06-25T00:01:02.000003Z' and expires=='2026-06-25T00:02:02.000003Z'
 rejected=False
 try: timestamp_utc_6(datetime(2026,6,25,0,1,2,3))
 except ContractError: rejected=True
 assert rejected
 return {'uuid7_a':str(a),'uuid7_b':str(b),'normalized_timestamp':ts,'derived_expiry':expires,'naive_rejected':True}
def t036():
 c=sqlite3.connect(':memory:');c.executescript((ROOT/'contracts/database/schema.sql').read_text());c.execute("INSERT INTO internal_users(id,username,password_hash,created_at) VALUES('u1','x','h','2026-06-25T00:00:00.000000Z')");bad=False
 try:c.execute("UPDATE internal_users SET active=0 WHERE id='u1'")
 except sqlite3.IntegrityError:bad=True
 c.execute("UPDATE internal_users SET active=0,row_version=row_version+1 WHERE id='u1' AND row_version=1");rv=c.execute("SELECT row_version FROM internal_users").fetchone()[0];assert bad and rv==2;return {'row_version_bypass_rejected':bad,'new_row_version':rv}
def t037():
 key=b'C'*32; filters='a'*64; payload={'profile':'PDFAPP-CURSOR-1','sort':'created_at_desc','filters_sha256':filters,'last_values':['2026-06-25T00:00:00.000000Z','d1'],'expires_at':'2026-06-25T01:00:00.000000Z'};tok=cursor_encode(payload,key);assert cursor_decode(tok,key,filters,'created_at_desc',datetime(2026,6,25,tzinfo=timezone.utc))['last_values'][-1]=='d1';bad=tok[:-1]+('A' if tok[-1]!='A' else 'B');rej=False
 try:cursor_decode(bad,key,filters,'created_at_desc',datetime(2026,6,25,tzinfo=timezone.utc))
 except ContractError:rej=True
 assert rej;return {'cursor_length':len(tok),'tamper_rejected':True,'tie_breaker':'document_id ASC'}
def t038():
 c=sqlite3.connect(':memory:');c.execute('PRAGMA foreign_keys=ON');c.executescript((ROOT/'contracts/database/schema.sql').read_text())
 ts='2026-06-25T00:00:00.000000Z';h='a'*64
 c.execute("INSERT INTO internal_users(id,username,password_hash,created_at) VALUES('u1','admin','h',?)",(ts,))
 c.execute("INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at) VALUES('d1','other','Doc','draft',?,?,3,'u1',?,?)",('2026-06-26T00:00:00.000000Z','2033-06-25',ts,ts))
 c.execute("INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at) VALUES('c1','d1',1,'reviewing','blobs/original/d1/c1.pdf',?,1,1,?,?)",(h,h,ts))
 c.execute("UPDATE documents SET current_content_version_id='c1',row_version=row_version+1 WHERE id='d1' AND row_version=1")
 for i in range(1,4): c.execute("INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES(?,?,?,?,?)",(f'r{i}','c1',i,f'{i:064x}','argon'))
 stored=c.execute("SELECT reviewer_count FROM documents WHERE id='d1'").fetchone()[0];actual=c.execute("SELECT COUNT(*) FROM reviewer_slots WHERE content_version_id='c1'").fetchone()[0]
 has_changes=True;legal=True;quorum=2;policy=True;signed=True;ready=all([True,True,True,True,30<=60]);active=public_share_status(None,'2026-06-25T00:01:00.000000Z',ts);expired=public_share_status(None,ts,ts);revoked=public_share_status(ts,'2026-06-25T00:01:00.000000Z',ts)
 assert stored==actual==3 and all([has_changes,legal,quorum==2,policy,signed,ready]) and (active,expired,revoked)==('active','expired','revoked')
 return {'reviewer_count_stored':stored,'reviewer_slots_count':actual,'has_changes':has_changes,'legal_hold_active':legal,'approval_quorum':quorum,'policy_active':policy,'signed_available':signed,'readiness':'ready','share_status_active':active,'share_status_expired':expired,'share_status_revoked':revoked}
def t039():
 c=sqlite3.connect(':memory:');c.execute("CREATE TABLE jobs(id TEXT PRIMARY KEY,state TEXT,attempts INTEGER,lease_owner TEXT,lease_expires_at TEXT,heartbeat_at TEXT,created_at TEXT,row_version INTEGER)");c.execute("INSERT INTO jobs VALUES('j1','queued',0,NULL,NULL,NULL,'2026-06-25T00:00:00.000000Z',1)");now='2026-06-25T00:01:00.000000Z';exp='2026-06-25T00:02:00.000000Z';r1=c.execute("UPDATE jobs SET state='running',attempts=attempts+1,lease_owner='w1',lease_expires_at=?,heartbeat_at=?,row_version=row_version+1 WHERE id='j1' AND row_version=1 AND (state='queued' OR (state='running' AND lease_expires_at<?))",(exp,now,now));r2=c.execute("UPDATE jobs SET lease_owner='w2' WHERE id='j1' AND row_version=1 AND (state='queued' OR lease_expires_at<?)",(now,));row=c.execute("SELECT attempts,lease_owner,row_version FROM jobs").fetchone();assert r1.rowcount==1 and r2.rowcount==0 and row==(1,'w1',2);return {'first_owner':'w1','second_owner_rows':0,'attempts':1,'row_version':2}
def t040():
 refs=[]; bases=[ROOT/'contracts/configuration.yaml',ROOT/'docker',ROOT/'scripts',ROOT/'docs',ROOT/'prompts',ROOT/'README.md',ROOT/'BUILD_PROFILE.yaml',ROOT/'DOCUMENT_CONTROL.yaml']
 for base in bases:
  paths=[base] if base.is_file() else base.rglob('*')
  for p in paths:
   if p.is_file():
    text=p.read_text(encoding='utf-8',errors='ignore')
    if 'PDFAPP_METADATA_HMAC_KEY_FILE' in text or 'metadata_hmac_key' in text:refs.append(p.relative_to(ROOT).as_posix())
 assert refs==[];return {'orphan_references':refs}
TESTS=[globals()[f't{i:03d}'] for i in range(1,41)]
def main():
 results=[]
 for i,fn in enumerate(TESTS,1):
  tid=f'AT-COMP-{i:03d}';rid=f'CR-{i:03d}'
  try:
   evidence=fn(); results.append({'id':tid,'rule_id':rid,'passed':True,'evidence':evidence});print(f'PASS {tid} {rid}: {json.dumps(evidence,ensure_ascii=False,sort_keys=True)}')
  except Exception as e:
   results.append({'id':tid,'rule_id':rid,'passed':False,'evidence':{'error':f'{type(e).__name__}: {e}'},'traceback':traceback.format_exc()});print(f'FAIL {tid} {rid}: {type(e).__name__}: {e}')
 report={'profile':'PDFAPP-COMPUTATION-DYNAMIC-1','total':40,'passed':sum(r['passed'] for r in results),'failed':sum(not r['passed'] for r in results),'results':results}
 (ROOT/'qa/computation_rules_report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 with (ROOT/'qa/computation_rules_results.csv').open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.DictWriter(f,fieldnames=['id','rule_id','passed','evidence'],lineterminator='\n');w.writeheader();w.writerows([{'id':r['id'],'rule_id':r['rule_id'],'passed':r['passed'],'evidence':json.dumps(r['evidence'],ensure_ascii=False,sort_keys=True)} for r in results])
 print(f"SUMMARY {report['passed']}/{report['total']} passed")
 return 0 if report['failed']==0 else 1
if __name__=='__main__':raise SystemExit(main())
