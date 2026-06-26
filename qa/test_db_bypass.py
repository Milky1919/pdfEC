#!/usr/bin/env python3
from __future__ import annotations
import csv,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_db_invariants import conn,mkcr,action,NOW,PAST
ROOT=Path(__file__).resolve().parents[1]

def reject(c,sql,params,expected):
    try:
        c.execute(sql,params); c.commit()
    except (sqlite3.IntegrityError,sqlite3.OperationalError) as e:
        c.rollback(); msg=str(e)
        if expected not in msg: raise AssertionError(f'expected {expected}, got {msg}')
        return msg
    raise AssertionError('bypass accepted')

def main():
    cases=[]
    def run(cid,control,setup,sql,params,expected):
        c=conn(); setup(c); msg=reject(c,sql,params,expected); c.close()
        r={'id':cid,'control':control,'sql':sql,'params':json.dumps(params,ensure_ascii=False),'expected_error':expected,'actual_error':msg,'passed':True}; cases.append(r); print(f'PASS {cid}: {msg}')
    run('BYPASS-01','状態遷移','lambda',"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,), 'invalid_change_request_transition') if False else None
    run('BYPASS-01','draft→approved直接更新',lambda c:mkcr(c),"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,), 'invalid_change_request_transition')
    run('BYPASS-02','承認actionなしのapproved更新',lambda c:mkcr(c,state='under_review'),"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,), 'approval_quorum_not_met')
    run('BYPASS-03','申請者の自己承認action',lambda c:mkcr(c,state='under_review'),"INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES('self','cr1','u_req','approve','valid reason',?)",(NOW,), 'self_approval_forbidden')
    def one_purge(c): mkcr(c,typ='physical_purge',state='under_review',retention=PAST); action(c,'cr1','u_a1')
    run('BYPASS-04','physical_purgeを1名だけで承認',one_purge,"UPDATE change_requests SET state='approved',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,), 'approval_quorum_not_met')
    def competing(c): mkcr(c,'cr1','logical_delete','submitted'); mkcr(c,'cr2','metadata_correction','draft')
    run('BYPASS-05','同一文書の異種active申請',competing,"UPDATE change_requests SET state='submitted',row_version=row_version+1,updated_at=? WHERE id='cr2'",(NOW,), 'UNIQUE')
    run('BYPASS-06','draft状態で承認actionを先入れ',lambda c:mkcr(c),"INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES('early','cr1','u_a1','approve','valid reason',?)",(NOW,), 'approval_action_invalid_state')
    run('BYPASS-07','申請者を後から差替え',lambda c:mkcr(c,state='under_review'),"UPDATE change_requests SET requested_by='u_a1',row_version=row_version+1,updated_at=? WHERE id='cr1'",(NOW,), 'change_request_identity_immutable')
    report={'total':len(cases),'passed':sum(x['passed'] for x in cases),'failed':sum(not x['passed'] for x in cases),'cases':cases}
    (ROOT/'qa/db_bypass_report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    with (ROOT/'qa/db_bypass_attempts.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(cases[0])); w.writeheader(); w.writerows(cases)
    print(f"SUMMARY {report['passed']}/{report['total']} bypass attempts rejected")
    return 0 if report['failed']==0 else 1
if __name__=='__main__': sys.exit(main())
