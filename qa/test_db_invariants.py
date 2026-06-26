#!/usr/bin/env python3
from __future__ import annotations
import json, sqlite3, sys, traceback
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCHEMA=(ROOT/'contracts/database/schema.sql').read_text(encoding='utf-8')
REPORT=ROOT/'qa/db_invariants_report.json'
HEX='a'*64
HEX2='b'*64
NOW='2026-06-25T00:00:00+09:00'
PAST='2020-01-01T00:00:00+09:00'
FUTURE='2035-01-01T00:00:00+09:00'

def conn() -> sqlite3.Connection:
    c=sqlite3.connect(':memory:')
    c.row_factory=sqlite3.Row
    c.executescript(SCHEMA)
    seed(c)
    return c

def seed(c: sqlite3.Connection) -> None:
    users=[('u_req','requester'),('u_a1','approver1'),('u_a2','approver2'),('u_admin','admin')]
    c.executemany('INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)',[(i,n,'hash',NOW) for i,n in users])
    roles=[('u_req','RECORDS_MANAGER'),('u_a1','CHANGE_APPROVER'),('u_a2','CHANGE_APPROVER'),('u_admin','SYSTEM_ADMIN')]
    c.executemany('INSERT INTO user_roles(user_id,role) VALUES(?,?)',roles)
    docs=[('d1','electronic_transaction','Document 1','draft',FUTURE,FUTURE,2,'u_req',NOW,NOW),('d2','internal_document','Document 2','draft',FUTURE,FUTURE,1,'u_req',NOW,NOW)]
    c.executemany('''INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at)
                     VALUES(?,?,?,?,?,?,?,?,?,?)''',docs)
    cvs=[('cv1','d1',1,'uploaded','/data/blobs/original/cv1.pdf',HEX,100,1,HEX,NOW),('cv2','d2',1,'uploaded','/data/blobs/original/cv2.pdf',HEX2,101,1,HEX2,NOW)]
    c.executemany('''INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at)
                     VALUES(?,?,?,?,?,?,?,?,?,?)''',cvs)
    mvs=[('mv1','d1',1,'2026-06-01',10000,'JPY','Example Co','example co','invoice','received','S-1','{}',HEX,NOW),('mv2','d2',1,None,None,None,None,None,None,None,None,'{}',HEX2,NOW)]
    c.executemany('''INSERT INTO metadata_versions(id,document_id,version_no,transaction_date,amount_minor,currency,counterparty,counterparty_normalized,document_type,direction,slip_number,metadata_json,metadata_sha256,created_at)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',mvs)
    c.execute("UPDATE documents SET current_content_version_id='cv1',current_metadata_version_id='mv1',row_version=2,updated_at=? WHERE id='d1'",(NOW,))
    c.execute("UPDATE documents SET current_content_version_id='cv2',current_metadata_version_id='mv2',row_version=2,updated_at=? WHERE id='d2'",(NOW,))
    c.commit()

def expect_reject(c, sql, params=(), contains=None):
    try:
        c.execute(sql,params)
        c.commit()
    except (sqlite3.IntegrityError, sqlite3.OperationalError) as e:
        msg=str(e)
        if contains and contains not in msg:
            raise AssertionError(f'rejected with wrong reason: {msg!r}, expected {contains!r}')
        c.rollback()
        return msg
    raise AssertionError('SQL bypass was accepted')

def mkcr(c, rid='cr1', typ='logical_delete', state='draft', doc='d1', requester='u_req', retention=None):
    if retention:
        c.execute('UPDATE documents SET retention_until=?,row_version=row_version+1,updated_at=? WHERE id=?',(retention,NOW,doc))
    c.execute('''INSERT INTO change_requests(id,document_id,request_type,state,requested_by,reason,expected_document_row_version,
                 before_content_version_id,before_metadata_version_id,before_snapshot_sha256,proposed_snapshot_sha256,proposed_metadata_json,created_at,updated_at)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',(rid,doc,typ,'draft',requester,'valid reason text',c.execute('SELECT row_version FROM documents WHERE id=?',(doc,)).fetchone()[0],
                 'cv1' if doc=='d1' else 'cv2','mv1' if doc=='d1' else 'mv2',HEX,HEX2,'{}' if typ=='metadata_correction' else None,NOW,NOW))
    if state in ('submitted','under_review'):
        c.execute("UPDATE change_requests SET state='submitted',row_version=row_version+1,updated_at=? WHERE id=?",(NOW,rid))
    if state=='under_review':
        c.execute("UPDATE change_requests SET state='under_review',row_version=row_version+1,updated_at=? WHERE id=?",(NOW,rid))
    c.commit()

def action(c,rid,actor,kind='approve',aid=None):
    c.execute('INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)',(aid or f'a_{rid}_{actor}_{kind}',rid,actor,kind,'valid action reason',NOW))
    c.commit()

def t01():
    c=conn(); msg=expect_reject(c,"INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at) VALUES('bad','missing',1,'uploaded','x',?,1,1,?,?)",(HEX,HEX,NOW),'FOREIGN KEY'); return msg

def t02():
    c=conn(); return expect_reject(c,"UPDATE documents SET current_content_version_id='cv2',row_version=row_version+1 WHERE id='d1'",contains='current_content_version_wrong_document')

def t03():
    c=conn(); return expect_reject(c,"UPDATE documents SET current_metadata_version_id='mv2',row_version=row_version+1 WHERE id='d1'",contains='current_metadata_version_wrong_document')

def t04():
    c=conn(); return expect_reject(c,"UPDATE content_versions SET original_sha256=?,row_version=row_version+1 WHERE id='cv1'",(HEX2,),'content_version_immutable')

def t05():
    c=conn(); return expect_reject(c,"UPDATE metadata_versions SET metadata_json='{}' WHERE id='mv1'",contains='metadata_version_immutable')

def t06():
    c=conn(); c.execute("UPDATE content_versions SET signed_path='/data/blobs/signed/a.pdf',signed_sha256=?,signed_at=?,row_version=row_version+1 WHERE id='cv1'",(HEX2,NOW)); c.commit(); return expect_reject(c,"UPDATE content_versions SET signed_path='/data/blobs/signed/b.pdf',row_version=row_version+1 WHERE id='cv1'",contains='signed_artifact_immutable')

def t07():
    c=conn(); c.execute("INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES('r1','cv1',1,?,'h')",(HEX,)); c.execute("UPDATE reviewer_slots SET bound_name_normalized='alice',name_bound_at=?,row_version=row_version+1 WHERE id='r1'",(NOW,)); c.commit(); return expect_reject(c,"UPDATE reviewer_slots SET bound_name_normalized='bob',row_version=row_version+1 WHERE id='r1'",contains='reviewer_name_already_bound')

def t08():
    c=conn(); c.execute("INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES('r1','cv1',1,?,'h')",(HEX,)); c.commit(); return expect_reject(c,"INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES('r2','cv1',1,?,'h')",(HEX2,),'UNIQUE')

def t09():
    c=conn(); c.execute("INSERT INTO signing_jobs(id,content_version_id,state,created_at,updated_at) VALUES('j1','cv1','queued',?,?)",(NOW,NOW)); c.commit(); return expect_reject(c,"INSERT INTO signing_jobs(id,content_version_id,state,created_at,updated_at) VALUES('j2','cv1','queued',?,?)",(NOW,NOW),'UNIQUE')

def t10():
    c=conn(); c.execute("INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash,ok_at) VALUES('r1','cv1',1,?,'h',?)",(HEX,NOW)); c.execute("INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES('r2','cv1',2,?,'h')",(HEX2,)); c.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id='cv1'"); c.execute("UPDATE content_versions SET status='approved',row_version=row_version+1 WHERE id='cv1'"); c.commit(); return expect_reject(c,"UPDATE content_versions SET status='signing',row_version=row_version+1 WHERE id='cv1'",contains='not_all_reviewers_ok')

def t11():
    c=conn(); mkcr(c,state='under_review'); return expect_reject(c,"INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES('self','cr1','u_req','approve','valid reason',?)",(NOW,),'self_approval_forbidden')

def t12():
    c=conn(); mkcr(c,state='under_review'); fail=expect_reject(c,"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,),'approval_quorum_not_met'); action(c,'cr1','u_a1'); c.execute("UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,)); c.commit(); assert c.execute("SELECT state FROM change_requests WHERE id='cr1'").fetchone()[0]=='approved'; return fail+'; positive_after_one_approver=accepted'

def t13():
    c=conn(); mkcr(c,typ='physical_purge',state='under_review',retention=PAST); action(c,'cr1','u_a1'); fail=expect_reject(c,"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,),'approval_quorum_not_met'); action(c,'cr1','u_a2'); c.execute("UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,)); c.commit(); assert c.execute("SELECT state FROM change_requests WHERE id='cr1'").fetchone()[0]=='approved'; return fail+'; positive_after_two_approvers=accepted'

def t14():
    c=conn(); mkcr(c,'cr1','logical_delete','submitted'); mkcr(c,'cr2','metadata_correction','draft'); return expect_reject(c,"UPDATE change_requests SET state='submitted',row_version=row_version+1,updated_at=? WHERE id='cr2'",(NOW,),'UNIQUE')

def t15():
    c=conn(); mkcr(c); return expect_reject(c,"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,),'invalid_change_request_transition')

def t16():
    c=conn(); return expect_reject(c,'''INSERT INTO change_requests(id,document_id,request_type,state,requested_by,reason,expected_document_row_version,before_content_version_id,before_metadata_version_id,before_snapshot_sha256,proposed_snapshot_sha256,created_at,updated_at) VALUES('crx','d1','logical_delete','draft','u_req','valid reason text',2,'cv2','mv1',?,?,?,?)''',(HEX,HEX2,NOW,NOW),'before_content_wrong_document')

def t17():
    c=conn(); vals=[('p1','POL-A','1.0','/p1.docx','/p1.pdf',HEX,HEX,'u_admin',NOW,NOW,NOW),('p2','POL-A','2.0','/p2.docx','/p2.pdf',HEX2,HEX2,'u_admin',NOW,NOW,NOW)]; c.executemany('INSERT INTO policy_documents(id,policy_code,version,docx_path,pdf_path,docx_sha256,pdf_sha256,approved_by,approved_at,effective_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',vals); c.execute("INSERT INTO active_policies(policy_code,policy_id,activated_by,activated_at) VALUES('POL-A','p1','u_admin',?)",(NOW,)); c.commit(); return expect_reject(c,"INSERT INTO active_policies(policy_code,policy_id,activated_by,activated_at) VALUES('POL-A','p2','u_admin',?)",(NOW,),'UNIQUE')

def t18():
    c=conn(); no_place=expect_reject(c,"INSERT INTO legal_hold_events(id,hold_id,document_id,event_type,reason,actor_user_id,event_at) VALUES('e2','h1','d1','release','valid release reason','u_req',?)",(NOW,),'legal_hold_place_missing'); c.execute("INSERT INTO legal_hold_events(id,hold_id,document_id,event_type,reason,actor_user_id,event_at) VALUES('e1','h1','d1','place','valid place reason','u_req',?)",(NOW,)); c.commit(); immutable=expect_reject(c,"UPDATE legal_hold_events SET reason='changed reason text' WHERE id='e1'",contains='legal_hold_append_only'); return no_place+'; '+immutable

def t19():
    c=conn(); c.execute("INSERT INTO integrity_checks(id,artifact_type,owner_type,owner_id,path,expected_sha256,actual_sha256,outcome,checked_by,checked_at,details_json) VALUES('i1','original_pdf','document','d1','/x',?,?,'match','u_req',?,'{}')",(HEX,HEX,NOW)); c.commit(); up=expect_reject(c,"UPDATE integrity_checks SET outcome='mismatch' WHERE id='i1'",contains='integrity_check_append_only'); de=expect_reject(c,"DELETE FROM integrity_checks WHERE id='i1'",contains='integrity_check_append_only'); return up+'; '+de

TESTS=[
 ('AT-DB-001','foreign key enforcement',t01),('AT-DB-002','current content pointer same document',t02),('AT-DB-003','current metadata pointer same document',t03),('AT-DB-004','content version immutable',t04),('AT-DB-005','metadata version immutable',t05),('AT-DB-006','signed artifact immutable',t06),('AT-DB-007','reviewer name binding immutable',t07),('AT-DB-008','reviewer slot unique',t08),('AT-DB-009','signing job unique per content',t09),('AT-DB-010','all reviewers OK before signing',t10),('AT-DB-011','self approval rejected',t11),('AT-DB-012','normal request approval quorum',t12),('AT-DB-013','physical purge two-person quorum',t13),('AT-DB-014','one active change request per document',t14),('AT-DB-015','change request state transition',t15),('AT-DB-016','change request versions same document',t16),('AT-DB-017','one active policy per policy code',t17),('AT-DB-018','legal hold append-only and valid release',t18),('AT-DB-019','integrity history append-only',t19)]

def run():
    results=[]
    for tid,title,fn in TESTS:
        try:
            evidence=fn(); results.append({'id':tid,'title':title,'passed':True,'evidence':evidence}); print(f'PASS {tid} {title}: {evidence}')
        except Exception as e:
            results.append({'id':tid,'title':title,'passed':False,'evidence':f'{type(e).__name__}: {e}','traceback':traceback.format_exc()}); print(f'FAIL {tid} {title}: {type(e).__name__}: {e}')
    report={'sqlite_version':sqlite3.sqlite_version,'total':len(results),'passed':sum(r['passed'] for r in results),'failed':sum(not r['passed'] for r in results),'results':results}
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(f"SUMMARY {report['passed']}/{report['total']} passed")
    return 0 if report['failed']==0 and report['total']==19 else 1
if __name__=='__main__': sys.exit(run())
