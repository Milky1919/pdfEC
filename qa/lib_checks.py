from __future__ import annotations
import csv, fnmatch, hashlib, json, os, re, shlex, sqlite3, subprocess, tempfile, zipfile
from dataclasses import dataclass, asdict
from functools import lru_cache
from pathlib import Path
from typing import Any
import yaml
from jsonschema import Draft202012Validator, RefResolver

ROOT=Path(__file__).resolve().parents[1]
HTTP_METHODS={'get','post','put','patch','delete','options','head','trace'}

@dataclass
class CheckResult:
    passed: bool
    evidence: str
    details: dict[str,Any]
    def to_dict(self): return asdict(self)

def ok(evidence:str,**details): return CheckResult(True,evidence,details)
def fail(evidence:str,**details): return CheckResult(False,evidence,details)
@lru_cache(maxsize=None)
def load_yaml(rel): return yaml.safe_load((ROOT/rel).read_text(encoding='utf-8'))
def sha256(path:Path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()
@lru_cache(maxsize=1)
def auth_ops():
    a=load_yaml('contracts/authorization.yaml')
    return a,{(x['method'].lower(),x['path']):x for x in a['operations']}
@lru_cache(maxsize=1)
def openapi_ops():
    o=load_yaml('contracts/openapi.yaml')
    return o,{(m,p):v for p,item in o['paths'].items() for m,v in item.items() if m in HTTP_METHODS}
def deref(schema,o):
    while isinstance(schema,dict) and '$ref' in schema:
        schema=o['components']['schemas'][schema['$ref'].split('/')[-1]]
    return schema

def sqlite_schema():
    c=sqlite3.connect(':memory:'); c.row_factory=sqlite3.Row
    c.executescript((ROOT/'contracts/database/schema.sql').read_text(encoding='utf-8'))
    return c

def check_operation_set():
    a,ao=auth_ops(); o,oo=openapi_ops()
    missing=sorted(set(ao)-set(oo)); extra=sorted(set(oo)-set(ao))
    iddiff=[]
    for k in set(ao)&set(oo):
        if ao[k]['operationId']!=oo[k].get('operationId'): iddiff.append((k,ao[k]['operationId'],oo[k].get('operationId')))
    passed=a['operation_count']==len(ao)==len(oo) and not missing and not extra and not iddiff
    return (ok if passed else fail)(f'auth={len(ao)} openapi={len(oo)} missing={len(missing)} extra={len(extra)} iddiff={len(iddiff)}',missing=missing,extra=extra,iddiff=iddiff)

def check_role_matrix():
    _,ao=auth_ops(); _,oo=openapi_ops(); diffs=[]
    for key,a in ao.items():
        op=oo.get(key,{})
        if op.get('x-roles')!=a['roles']: diffs.append({'operationId':a['operationId'],'field':'x-roles','expected':a['roles'],'actual':op.get('x-roles')})
        sec=op.get('security')
        expected=([] if a['roles']==['PUBLIC'] else
                  ([{'reviewerSession':[]}] if a['roles']==['REVIEWER'] else
                   ([{'publicShareBearer':[]}] if a['roles']==['PUBLIC_SHARE'] else [{'internalSession':[]}])))
        if sec!=expected: diffs.append({'operationId':a['operationId'],'field':'security','expected':expected,'actual':sec})
    return (ok if not diffs else fail)(f'operations={len(ao)} differences={len(diffs)}',differences=diffs)

def _sql_lookup_states(table):
    text=(ROOT/'contracts/database/schema.sql').read_text(encoding='utf-8')
    m=re.search(rf"INSERT INTO {re.escape(table)}\(value\) VALUES\s*(.*?);",text,re.S)
    if not m: return []
    return re.findall(r"\('([^']+)'\)",m.group(1))

def check_state_sets():
    sm=load_yaml('contracts/state_machines.yaml')['machines']
    mapping={'documents.lifecycle_status':'document_states','content_versions.status':'content_version_states','signing_jobs.state':'signing_job_states','export_jobs.state':'export_job_states','change_requests.state':'change_request_states'}
    diffs=[]
    for machine,table in mapping.items():
        db=_sql_lookup_states(table); y=sm[machine]['states']
        if db!=y: diffs.append({'machine':machine,'db':db,'yaml':y})
    return (ok if not diffs else fail)(f'machines={len(mapping)} differences={len(diffs)}',differences=diffs)

def _trigger_sql(name):
    c=sqlite_schema(); row=c.execute("select sql from sqlite_master where type='trigger' and name=?",(name,)).fetchone(); c.close(); return row[0] if row else ''
def _pairs_from_trigger(sql,oldcol,newcol):
    pairs=set()
    # OLD.x='a' AND NEW.x='b'
    for m in re.finditer(rf"OLD\.{oldcol}='([^']+)'\s+AND\s+NEW\.{newcol}='([^']+)'",sql): pairs.add((m.group(1),m.group(2)))
    # OLD.x='a' AND NEW.x IN ('b','c')
    for m in re.finditer(rf"OLD\.{oldcol}='([^']+)'\s+AND\s+NEW\.{newcol}\s+IN\s*\(([^)]+)\)",sql,re.S):
        for x in re.findall(r"'([^']+)'",m.group(2)): pairs.add((m.group(1),x))
    return pairs

def check_state_transitions():
    sm=load_yaml('contracts/state_machines.yaml')['machines']
    mapping={
      'documents.lifecycle_status':('trg_document_state_transition','lifecycle_status','lifecycle_status'),
      'content_versions.status':('trg_content_state_transition','status','status'),
      'signing_jobs.state':('trg_signing_job_update','state','state'),
      'export_jobs.state':('trg_export_job_update','state','state'),
      'change_requests.state':('trg_change_request_state_transition','state','state')}
    diffs=[]
    for machine,(trig,oc,nc) in mapping.items():
        got=_pairs_from_trigger(_trigger_sql(trig),oc,nc)
        expected={(a,b) for a,bs in sm[machine]['transitions'].items() for b in bs}
        if got!=expected: diffs.append({'machine':machine,'missing':sorted(expected-got),'extra':sorted(got-expected)})
    return (ok if not diffs else fail)(f'machines={len(mapping)} differences={len(diffs)}',differences=diffs)

def _env_keys():
    out={}
    for line in (ROOT/'docker/.env.example').read_text().splitlines():
        line=line.strip()
        if not line or line.startswith('#') or '=' not in line: continue
        k,v=line.split('=',1); out[k]=v
    return out

def check_config_env():
    cfg=load_yaml('contracts/configuration.yaml'); expected=set(cfg['application_variables']); actual={k for k in _env_keys() if k.startswith('PDFAPP_')}
    missing=sorted(expected-actual); unknown=sorted(actual-expected)
    return (ok if not missing and not unknown else fail)(f'expected={len(expected)} actual={len(actual)} missing={len(missing)} unknown={len(unknown)}',missing=missing,unknown=unknown)

def _compose_services(rel): return (load_yaml(rel) or {}).get('services',{})
def _volume_targets(service):
    targets=[]
    for v in service.get('volumes',[]) or []:
        if isinstance(v,str):
            # Compose source may itself contain the default-value token ':-'. The target is the final absolute path segment.
            m=re.search(r':(/[^:]+)(?::(?:ro|rw))?$',v)
            targets.append(m.group(1) if m else v)
        elif isinstance(v,dict): targets.append(v.get('target'))
    return targets


def check_secret_mounts():
    cfg=load_yaml('contracts/configuration.yaml')
    variables=cfg['application_variables']; requirements=cfg.get('service_secret_requirements',{})
    regular=_compose_services('docker/compose.yaml'); boot=_compose_services('docker/compose.bootstrap.yaml')
    diffs=[]; checked=0
    for svc,vars_ in requirements.items():
        service=(boot if svc=='bootstrap' else regular).get(svc,{})
        targets=set(_volume_targets(service))
        for var in vars_:
            checked+=1
            meta=variables.get(var)
            if not meta:
                diffs.append({'service':svc,'variable':var,'issue':'variable missing'}); continue
            target=meta.get('default')
            if target not in targets:
                diffs.append({'service':svc,'variable':var,'target':target,'issue':'mount target missing'})
    # Every declared secret variable with an explicit services list must appear in the requirements map.
    declared={(svc,var) for var,meta in variables.items() if meta.get('secret_file') or meta.get('secret_directory') for svc in meta.get('services',[])}
    required={(svc,var) for svc,vars_ in requirements.items() for var in vars_}
    diffs.extend({'service':svc,'variable':var,'issue':'declared/requirements mismatch'} for svc,var in sorted(declared^required))
    return (ok if not diffs else fail)(f'service_secret_bindings={checked} differences={len(diffs)}',differences=diffs)
def check_bootstrap_isolation():
    target='/run/secrets/bootstrap_admin_password'; regular=_compose_services('docker/compose.yaml'); boot=_compose_services('docker/compose.bootstrap.yaml')
    reg=[n for n,s in regular.items() if target in _volume_targets(s)]; b=[n for n,s in boot.items() if target in _volume_targets(s)]
    passed=reg==[] and b==['bootstrap']
    return (ok if passed else fail)(f'regular={reg} bootstrap={b}',regular=reg,bootstrap=b)

def check_bootstrap_variable():
    text=(ROOT/'docker/compose.bootstrap.yaml').read_text(); matches=text.count('PDFAPP_BOOTSTRAP_USERNAME'); legacy=len(re.findall(r'(?<!PDFAPP_)BOOTSTRAP_USERNAME',text))
    return (ok if matches>=1 and legacy==0 else fail)(f'canonical_matches={matches} legacy_matches={legacy}',canonical=matches,legacy=legacy)

def check_storage_mount():
    reg=_compose_services('docker/compose.yaml'); boot=_compose_services('docker/compose.bootstrap.yaml'); missing=[]
    for svc in ['web','signer','worker']:
        if '/data' not in _volume_targets(reg.get(svc,{})): missing.append(svc)
    if '/data' not in _volume_targets(boot.get('bootstrap',{})): missing.append('bootstrap')
    return (ok if not missing else fail)(f'missing={missing}',missing=missing)

def _op_by_id(opid):
    _,ao=auth_ops(); _,oo=openapi_ops()
    a=next(x for x in ao.values() if x['operationId']==opid)
    return a,oo[(a['method'].lower(),a['path'])]

def check_correction_upload():
    a,o=_op_by_id('changeRequestReplacementPdfPut'); rb=o.get('requestBody',{}); ct=rb.get('content',{})
    headers={p['name']:p for p in o.get('parameters',[]) if p.get('in')=='header'}
    passed='application/pdf' in ct and all(headers.get(h,{}).get('required') for h in ['If-Match','X-Content-SHA256'])
    return (ok if passed else fail)(f'content_types={list(ct)} headers={sorted(headers)}',content_types=list(ct),headers=headers)

def check_record_kind():
    s=load_yaml('contracts/openapi.yaml')['components']['schemas']['DocumentCreateMetadata']; p=s['properties']['record_kind']
    passed='record_kind' in s.get('required',[]) and p.get('enum')==['electronic_transaction','internal_document','other']
    return (ok if passed else fail)(f"required={'record_kind' in s.get('required',[])} enum={p.get('enum')}")

def check_transaction_conditional():
    o=load_yaml('contracts/openapi.yaml'); root={'components':o['components']}
    schema=o['components']['schemas']['DocumentCreateMetadata']
    resolver=RefResolver.from_schema(root)
    v=Draft202012Validator(schema,resolver=resolver)
    base={'title':'Invoice','deadline_at':'2026-07-01T00:00:00+09:00','retention_until':'2033-06-25','reviewer_count':1}
    electronic={**base,'record_kind':'electronic_transaction'}; internal={**base,'record_kind':'internal_document'}
    evalid=not list(v.iter_errors(electronic)); ivalid=not list(v.iter_errors(internal))
    passed=(not evalid) and ivalid
    return (ok if passed else fail)(f'electronic_without_transaction={evalid} internal_without_transaction={ivalid}',electronic=evalid,internal=ivalid)

def check_list_schemas():
    ids=['internalUsersList','documentsSearch','documentEventsList','integrityChecksList','legalHoldsList','changeRequestsList','policiesList','exportsList','publicSharesList']
    o=load_yaml('contracts/openapi.yaml'); bad=[]
    for oid in ids:
        a,op=_op_by_id(oid); resp=op['responses'][a['status']]['content']['application/json']['schema']; s=deref(resp,o)
        if not (isinstance(s,dict) and s.get('type')=='object' and s.get('properties',{}).get('items',{}).get('type')=='array'): bad.append(oid)
    return (ok if not bad else fail)(f'checked={len(ids)} invalid={bad}',invalid=bad)

def check_range_contract():
    ids=['contentOriginalDownload','contentSignedDownload','reviewerPdfGet','reviewerSignedPdfGet','publicSharePdfGet']; bad=[]
    for oid in ids:
        _,op=_op_by_id(oid); params={(p['in'],p['name']):p for p in op.get('parameters',[])}; rs=op['responses']
        cond=('header','Range') in params and all(x in rs for x in ['200','206','416']) and 'Content-Range' in rs['206'].get('headers',{}) and 'Content-Range' in rs['416'].get('headers',{}) and list(rs['200'].get('content',{}))==['application/pdf']
        if not cond: bad.append(oid)
    return (ok if not bad else fail)(f'checked={len(ids)} invalid={bad}',invalid=bad)

def check_sse_contract():
    _,op=_op_by_id('reviewerEventsGet'); params={(p['in'],p['name']) for p in op.get('parameters',[])}; c=op['responses']['200'].get('content',{})
    passed=('header','Last-Event-ID') in params and 'text/event-stream' in c
    return (ok if passed else fail)(f'last_event_id={(("header","Last-Event-ID") in params)} content_types={list(c)}')

def check_policy_body():
    o=load_yaml('contracts/openapi.yaml'); _,op=_op_by_id('policyCreate'); c=op.get('requestBody',{}).get('content',{}); s=deref(c.get('multipart/form-data',{}).get('schema',{}),o); req=set(s.get('required',[]))
    expected={'metadata','docx_file','pdf_file'}; passed=c and req==expected
    return (ok if passed else fail)(f'content_types={list(c)} required={sorted(req)}')

def check_transaction_fields():
    s=load_yaml('contracts/openapi.yaml')['components']['schemas']['TransactionMetadata']; expected=['transaction_date','amount_minor','currency','counterparty','document_type','direction']
    return (ok if s.get('required')==expected else fail)(f"required={s.get('required')}")

def check_limits():
    build=load_yaml('BUILD_PROFILE.yaml')['limits']; cfg=load_yaml('contracts/configuration.yaml')['application_variables']; o=load_yaml('contracts/openapi.yaml'); nginx=(ROOT/'docker/nginx/nginx.prod.conf').read_text()
    expected={'pdf_bytes':104857600,'pdf_pages':1000,'reviewers_per_version':100,'http_request_bytes':115343360}
    actual={'build':build,'config':{'pdf_bytes':cfg['PDFAPP_MAX_PDF_BYTES']['default'],'pdf_pages':cfg['PDFAPP_MAX_PDF_PAGES']['default'],'reviewers_per_version':cfg['PDFAPP_MAX_REVIEWERS']['default'],'http_request_bytes':cfg['PDFAPP_MAX_REQUEST_BYTES']['default']},'openapi_reviewer_max':o['components']['schemas']['DocumentCreateMetadata']['properties']['reviewer_count']['maximum'],'document_request_limit':o['paths']['/api/internal/documents']['post'].get('x-max-request-body-bytes'),'policy_request_limit':o['paths']['/api/internal/policies']['post'].get('x-max-request-body-bytes'),'nginx_110m':'client_max_body_size 110m;' in nginx}
    passed=build==actual['config']==expected and actual['openapi_reviewer_max']==100 and actual['document_request_limit']==expected['http_request_bytes'] and actual['policy_request_limit']==expected['http_request_bytes'] and actual['nginx_110m'] and expected['http_request_bytes']>expected['pdf_bytes']
    return (ok if passed else fail)(json.dumps(actual,ensure_ascii=False),actual=actual)


def check_row_version_columns():
    tables=['internal_users','documents','content_versions','metadata_versions','reviewer_slots','signing_jobs','change_requests','export_jobs','system_settings','public_share_links']; c=sqlite_schema(); missing=[]
    for t in tables:
        cols={r['name'] for r in c.execute(f'PRAGMA table_info({t})')}
        if 'row_version' not in cols: missing.append(t)
    c.close(); return (ok if not missing else fail)(f'tables={len(tables)} missing={missing}',missing=missing)
def check_signature_columns():
    c=sqlite_schema(); expected={'signatures':{'trust_mode','pades_profile','certificate_fingerprint_sha256','validation_result','tsa_used','ltv_enabled'},'content_versions':{'signed_path','signed_sha256','metadata_snapshot_sha256'},'signing_jobs':{'state','heartbeat_at','row_version'}}; missing={}
    for t,cols in expected.items():
        actual={r['name'] for r in c.execute(f'PRAGMA table_info({t})')}; d=sorted(cols-actual)
        if d: missing[t]=d
    c.close(); return (ok if not missing else fail)(f'missing={missing}',missing=missing)

def check_self_signed_boundary():
    s=load_yaml('contracts/signature_profiles.yaml'); p=s['profiles']['SELF_SIGNED_ACROBAT_COMPAT']; text=' '.join([str(p),str(s.get('forbidden_claims'))]).lower()
    passed='not aatl trusted' in p['trust_statement'].lower() and 'self-signed signatures are adobe aatl trusted' in [x.lower() for x in s['forbidden_claims']]
    return (ok if passed else fail)(p['trust_statement'])

def check_aatl_boundary():
    p=load_yaml('contracts/signature_profiles.yaml')['profiles']['EXTERNAL_PKCS12_AATL_READY']; req=p.get('required_runtime_checks',[])
    passed=len(req)>=4 and 'chain validates' in p['adobe_acrobat_behavior'].lower() and 'not proof' in p['trust_statement'].lower()
    return (ok if passed else fail)(f'runtime_checks={len(req)} statement={p.get("trust_statement")}',checks=req)

def check_search_fields():
    s=load_yaml('contracts/openapi.yaml')['components']['schemas']['DocumentSearchRequest']; expected={'transaction_date_from','transaction_date_to','amount_min','amount_max','counterparty','states'}; missing=sorted(expected-set(s['properties']))
    return (ok if not missing else fail)(f'missing={missing}',missing=missing)

def check_export_formats():
    s=load_yaml('contracts/openapi.yaml')['components']['schemas']['ExportCreateRequest']; kinds=s['properties']['export_kind']['enum']; cat=load_yaml('contracts/artifact_catalog.yaml'); needed=['search_csv','search_json','search_pdf','change_history','integrity_report','evidence_zip']; missing=sorted(set(needed)-set(kinds)); mapped={'export_csv','export_json','export_pdf','evidence_zip'} <= set(cat['download_content_types'])
    return (ok if not missing and mapped else fail)(f'kinds={kinds} missing={missing} media_mapped={mapped}')


def check_audit_key_rotation():
    c=sqlite_schema();
    expected={
      'audit_key_registry':{'key_id','algorithm','key_bytes','key_fingerprint_sha256','active_from','retired_at'},
      'audit_segments':{'key_id','segment_sequence','previous_segment_hmac','chain_head_hmac','event_count','sealed_at'},
      'audit_events':{'segment_id','event_sequence','payload_sha256','previous_hmac','event_hmac'},
    }
    missing={}
    for table,cols in expected.items():
        actual={r['name'] for r in c.execute(f'PRAGMA table_info({table})')}; d=sorted(cols-actual)
        if d: missing[table]=d
    indexes={r['name']:r['sql'] or '' for r in c.execute("select name,sql from sqlite_master where type='index'")}
    triggers={r['name']:r['sql'] or '' for r in c.execute("select name,sql from sqlite_master where type='trigger'")}
    c.close()
    required_indexes={'uq_audit_key_active','uq_audit_segment_date_sequence','uq_audit_event_sequence'}
    required_triggers={'trg_audit_key_update','trg_audit_key_delete','trg_audit_segment_insert','trg_audit_segment_update','trg_audit_segment_delete','trg_audit_event_insert','trg_audit_event_after_insert','trg_audit_event_update','trg_audit_event_delete'}
    missing_indexes=sorted(required_indexes-set(indexes)); missing_triggers=sorted(required_triggers-set(triggers))
    comp=load_yaml('contracts/computation_rules.yaml'); rules={x['id']:x for x in comp['rules']}
    text=' '.join(str(rules.get(x,{})) for x in ['CR-014','CR-015','CR-016','CR-017','CR-018','CR-019']).lower()
    tokens=['uint64_be','event_sequence','previous_segment_hmac','key_fingerprint','retired','old key','compare_digest']
    missing_tokens=[x for x in tokens if x not in text]
    passed=not missing and not missing_indexes and not missing_triggers and not missing_tokens
    return (ok if passed else fail)(f'missing_columns={sum(map(len,missing.values()))} missing_indexes={len(missing_indexes)} missing_triggers={len(missing_triggers)} missing_rule_tokens={len(missing_tokens)}',missing=missing,missing_indexes=missing_indexes,missing_triggers=missing_triggers,missing_rule_tokens=missing_tokens)
def _triggers_for(table):
    c=sqlite_schema(); rows=c.execute("select name,sql from sqlite_master where type='trigger' and tbl_name=?",(table,)).fetchall(); c.close(); return {r['name']:r['sql'] for r in rows}

def check_audit_append_only():
    expected={
      'audit_events':{'trg_audit_event_insert','trg_audit_event_after_insert','trg_audit_event_update','trg_audit_event_delete'},
      'audit_segments':{'trg_audit_segment_insert','trg_audit_segment_update','trg_audit_segment_delete'},
      'audit_key_registry':{'trg_audit_key_update','trg_audit_key_delete'},
    }
    missing={}
    for table,names in expected.items():
        actual=set(_triggers_for(table)); d=sorted(names-actual)
        if d: missing[table]=d
    return (ok if not missing else fail)(f'tables={len(expected)} missing={sum(map(len,missing.values()))}',missing=missing)
def _db_artifact_types(): return _sql_lookup_states('artifact_types')
def check_artifact_types():
    cat=load_yaml('contracts/artifact_catalog.yaml'); db=_db_artifact_types(); diffs={'db_only':sorted(set(db)-set(cat['artifact_types'])),'catalog_only':sorted(set(cat['artifact_types'])-set(db)),'integrity_diff':sorted(set(cat['integrity_checkable'])^set(cat['artifact_types']))}; passed=not any(diffs.values()); return (ok if passed else fail)(json.dumps(diffs,ensure_ascii=False),**diffs)
def check_integrity_triggers():
    t=_triggers_for('integrity_checks'); expected={'trg_integrity_update','trg_integrity_delete'}; return (ok if expected<=set(t) else fail)(f'triggers={sorted(t)}')
def check_policy_unique():
    c=sqlite_schema(); info=c.execute('PRAGMA table_info(active_policies)').fetchall(); c.close(); pk=[r['name'] for r in info if r['pk']]; db=load_yaml('qa/db_invariants_report.json') if (ROOT/'qa/db_invariants_report.json').exists() else {}; passed=pk==['policy_code'] and any(r['id']=='AT-DB-017' and r['passed'] for r in db.get('results',[])); return (ok if passed else fail)(f'primary_key={pk} db_test={passed}')
def check_legal_hold_triggers():
    t=_triggers_for('legal_hold_events'); expected={'trg_legal_hold_update','trg_legal_hold_delete','trg_legal_hold_release_requires_place'}; return (ok if expected<=set(t) else fail)(f'triggers={sorted(t)}')
def check_purge_quorum():
    sql=_trigger_sql('trg_change_request_state_transition').replace('\n',' '); passed="CASE WHEN NEW.request_type='physical_purge' THEN 2 ELSE 1 END" in sql; return (ok if passed else fail)(f'quorum_expression_present={passed}')
def check_change_exclusion():
    c=sqlite_schema(); row=c.execute("select sql from sqlite_master where type='index' and name='uq_change_request_active_document'").fetchone(); c.close(); sql=row[0] if row else ''; passed='ON change_requests(document_id)' in sql.replace('\n',' ') and 'request_type' not in sql; return (ok if passed else fail)(sql,index_sql=sql)
def _db_report_pass(ids):
    p=ROOT/'qa/db_invariants_report.json'
    if not p.exists(): return False,[]
    r=json.loads(p.read_text()); found=[x for x in r['results'] if x['id'] in ids]; return len(found)==len(ids) and all(x['passed'] for x in found),found
def check_pointer_integrity():
    passed,found=_db_report_pass(['AT-DB-002','AT-DB-003']); return (ok if passed else fail)(f'passed={sum(x["passed"] for x in found)}/{len(found)}',results=found)
def check_lineage():
    schema=(ROOT/'contracts/database/schema.sql').read_text(); tokens=['trg_content_source_same_document','trg_metadata_source_same_document','trg_change_request_versions_same_document_insert','trg_change_request_versions_same_document_update']; passed=all(t in schema for t in tokens); return (ok if passed else fail)(f'controls_present={sum(t in schema for t in tokens)}/{len(tokens)}')
def check_restore_isolation():
    p=ROOT/'qa/restore_test_report.json'
    if not p.exists(): return fail('qa/restore_test_report.json missing')
    r=json.loads(p.read_text()); passed=r.get('exit_code')==0 and r.get('restore_isolated') is True and r.get('integrity')=='ok'; return (ok if passed else fail)(json.dumps(r,ensure_ascii=False),report=r)
def check_prepare_host():
    text=(ROOT/'scripts/prepare-host.sh').read_text(); log=ROOT/'qa/prepare_host_report.json'; report=json.loads(log.read_text()) if log.exists() else {}; passed='if [ "${EUID}" -ne 0 ]' in text and 'exit 77' in text and 'chmod 0440' in text and report.get('nonroot_exit')==77 and report.get('root_exit')==0; return (ok if passed else fail)(json.dumps(report,ensure_ascii=False),report=report)
def check_certificate():
    p=ROOT/'qa/certificate_test_report.json'
    if not p.exists(): return fail('certificate report missing')
    r=json.loads(p.read_text()); passed=r.get('exit_code')==0 and r.get('rsa_bits')==3072 and r.get('ca') is False and r.get('digital_signature') is True and r.get('pkcs12_verified') is True and r.get('private_pem_exists') is False; return (ok if passed else fail)(json.dumps(r,ensure_ascii=False),report=r)
def check_nginx_redirect():
    t=(ROOT/'docker/nginx/nginx.prod.conf').read_text(); passed='listen 8080;' in t and 'return 308 https://$host$request_uri;' in t; return (ok if passed else fail)(f'present={passed}')
def check_nginx_headers():
    expected=load_yaml('contracts/security_headers.yaml')['production']; t=(ROOT/'docker/nginx/nginx.prod.conf').read_text(); missing=[k for k,v in expected.items() if f'add_header {k} "{v}" always;' not in t]; return (ok if not missing else fail)(f'missing={missing}',missing=missing)
def check_dev_hsts():
    t=(ROOT/'docker/nginx/nginx.dev.conf').read_text(); n=t.count('Strict-Transport-Security'); return (ok if n==0 else fail)(f'occurrences={n}')
def check_nginx_buffering():
    p=(ROOT/'docker/nginx/nginx.prod.conf').read_text(); passed=p.count('proxy_request_buffering off;')>=2 and 'location /api/reviewer/events' in p and 'proxy_buffering off;' in p; return (ok if passed else fail)(f'upload_off={p.count("proxy_request_buffering off;")} sse_off={"proxy_buffering off;" in p}')
def check_cookie_profiles():
    p=load_yaml('contracts/configuration.yaml')['profiles']; passed=p['production']['PDFAPP_SESSION_COOKIE_NAME'].startswith('__Host-') and p['production']['PDFAPP_SESSION_COOKIE_SECURE'] is True and not p['development']['PDFAPP_SESSION_COOKIE_NAME'].startswith('__Host-') and p['development']['PDFAPP_SESSION_COOKIE_SECURE'] is False; return (ok if passed else fail)(json.dumps(p,ensure_ascii=False),profiles=p)
def check_docker_context():
    text=(ROOT/'docker/Dockerfile').read_text(); missing=[]
    for src in re.findall(r'^COPY\s+(?:--[^ ]+\s+)*(\S+)\s+\S+',text,re.M):
        if not (ROOT/src).exists(): missing.append(src)
    build=load_yaml('BUILD_PROFILE.yaml'); compose=load_yaml('docker/compose.yaml')
    expected_python=build.get('base_images',{}).get('python'); expected_nginx=build.get('base_images',{}).get('nginx')
    from_line=next((x.split(None,1)[1] for x in text.splitlines() if x.startswith('FROM ')),None)
    actual_nginx=compose.get('services',{}).get('proxy',{}).get('image')
    digest_pinned=all(isinstance(x,str) and '@sha256:' in x and len(x.rsplit('@sha256:',1)[1])==64 for x in [expected_python,expected_nginx])
    passed=not missing and digest_pinned and from_line==expected_python and actual_nginx==expected_nginx
    return (ok if passed else fail)(f'missing_copy_sources={missing} digest_pinned={digest_pinned} python_exact={from_line==expected_python} nginx_exact={actual_nginx==expected_nginx}',missing=missing,digest_pinned=digest_pinned,expected_python=expected_python,actual_python=from_line,expected_nginx=expected_nginx,actual_nginx=actual_nginx)
def check_compose_storage():
    svcs=_compose_services('docker/compose.yaml'); missing=[]; rw=[]
    for n in ['web','signer','worker']:
        s=svcs.get(n,{})
        if '/data' not in _volume_targets(s): missing.append(n)
        if s.get('read_only') is not True: rw.append(n)
    return (ok if not missing and not rw else fail)(f'missing_data={missing} not_read_only={rw}',missing=missing,not_read_only=rw)
def check_signer_secrets():
    s=_compose_services('docker/compose.yaml').get('signer',{}); t=set(_volume_targets(s)); expected={'/run/secrets/signing.p12','/run/secrets/signing_passphrase'}; missing=sorted(expected-t); return (ok if not missing else fail)(f'missing={missing}',missing=missing)

def check_seed_map():
    y=load_yaml('contracts/repository_seed_map.yaml'); invalid=[]
    for i,s in enumerate(y['steps'],1):
        if s['order']!=i or not (ROOT/s['source']).exists(): invalid.append({'step':s,'expected_order':i,'source_exists':(ROOT/s['source']).exists()})
    sources=[x['source'] for x in y['steps']]
    required=['contracts/database/schema.sql','contracts/computation_rules.yaml','contracts/state_machines.yaml','contracts/authorization.yaml','contracts/openapi.yaml','contracts/acceptance_tests.yaml','docker/']
    passed=len(y['steps'])==7 and sources==required and not invalid
    return (ok if passed else fail)(f'steps={len(y["steps"])} invalid={len(invalid)} exact_order={sources==required}',invalid=invalid,sources=sources)
def check_gate_commands():
    y=load_yaml('contracts/release_gates.yaml'); invalid=[]
    valid_checks={'inventory','consistency','nginx','render','findings','manifest','all'}
    gate_ids={g['id'] for g in y['gates']}
    for g in y['gates']:
        command=g['command']; segments=[x.strip() for x in re.split(r'\s*(?:&&|;)\s*',command) if x.strip()]
        if not segments: invalid.append({'id':g['id'],'reason':'empty command'}); continue
        for segment in segments:
            try: parts=shlex.split(segment)
            except ValueError as e: invalid.append({'id':g['id'],'reason':'shell parse','error':str(e)}); continue
            local=[]
            for i,x in enumerate(parts[:-1]):
                if x in {'python','python3','bash','sh'}:
                    candidate=parts[i+1]
                    if candidate.startswith('qa/') or candidate.startswith('scripts/'): local.append(candidate)
            for script in local:
                if not (ROOT/script).exists(): invalid.append({'id':g['id'],'reason':'script missing','script':script})
            if 'qa/validate_pack.py' in parts and '--check' in parts:
                idx=parts.index('--check')
                if idx+1>=len(parts) or parts[idx+1] not in valid_checks: invalid.append({'id':g['id'],'reason':'unsupported check','value':parts[idx+1] if idx+1<len(parts) else None})
    readme=(ROOT/'README.md').read_text(encoding='utf-8')
    for command in re.findall(r'```bash\s*(.*?)```',readme,re.S):
        if 'qa/run_release_gates.py' not in command: continue
        try: parts=shlex.split(command.strip())
        except ValueError as e: invalid.append({'id':'README','reason':'shell parse','error':str(e)}); continue
        for flag in ('--only','--exclude'):
            for i,x in enumerate(parts[:-1]):
                if x==flag and parts[i+1] not in gate_ids: invalid.append({'id':'README','reason':'unknown gate id','flag':flag,'value':parts[i+1]})
    return (ok if y.get('gate_count')==len(y['gates'])==11 and not invalid else fail)(f'gates={len(y["gates"])} invalid={len(invalid)}',invalid=invalid)

def check_gate_evidence():
    y=load_yaml('contracts/release_gates.yaml'); ev=[g['evidence'] for g in y['gates']]; invalid=[]
    for g in y['gates']:
        if g['id'] not in Path(g['evidence']).name: invalid.append(g['id'])
    cat=load_yaml('contracts/evidence_catalog.yaml'); repo=load_yaml('contracts/repository_contract.yaml')
    gate_diff=sorted(set(cat.get('spec_pack_gate_evidence',[]))^set(ev))
    product_diff=sorted(set(cat.get('product_completion_artifacts',[]))^set(repo.get('completion_artifacts',[])))
    passed=len(ev)==len(set(ev)) and not invalid and not gate_diff and not product_diff and len(ev)==11
    return (ok if passed else fail)(f'gates={len(ev)} unique={len(ev)==len(set(ev))} invalid={len(invalid)} catalog_diff={len(gate_diff)+len(product_diff)}',invalid=invalid,gate_diff=gate_diff,product_diff=product_diff)

def check_single_canonical():
    c=load_yaml('DOCUMENT_CONTROL.yaml'); docs=sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*統合仕様書*.docx'))
    declared=set(c['single_source_of_truth_order'])|set(c['supporting_machine_contracts'])
    actual={'BUILD_PROFILE.yaml','IMPLEMENTATION_DECISIONS.md'}|{p.relative_to(ROOT).as_posix() for p in (ROOT/'contracts').rglob('*') if p.is_file() and (p.suffix in {'.yaml','.sql'})}
    missing=sorted(actual-declared); extra=sorted(declared-actual)
    passed=docs==[c['canonical_human_spec']] and c.get('archived_human_specs')==[] and not missing and not extra and (ROOT/c['canonical_policy_template']).exists() and (ROOT/c['canonical_forms_template']).exists() and c.get('version')=='3.2.0'
    return (ok if passed else fail)(f'version={c.get("version")} docs={docs} canonical={c["canonical_human_spec"]} machine_missing={len(missing)} machine_extra={len(extra)}',docs=docs,missing_machine_contracts=missing,extra_machine_contracts=extra)

def check_requirement_references():
    req=load_yaml('contracts/requirements.yaml'); acc=load_yaml('contracts/acceptance_tests.yaml'); tids={t['id'] for t in acc['tests']}; rids={r['id'] for r in req['requirements']}; missing=[]
    for r in req['requirements']:
        for x in [v.strip() for v in r.get('verification','').split(',') if v.strip()]:
            if x not in tids: missing.append({'requirement':r['id'],'test':x})
    unknown=[{'test':t['id'],'requirement_id':t['requirement_id']} for t in acc['tests'] if t['requirement_id'] not in rids]
    counts_ok=req.get('count')==len(req['requirements']) and acc.get('test_count')==len(acc['tests']) and len(acc['tests'])>=159
    return (ok if counts_ok and not missing and not unknown else fail)(f'requirements={len(req["requirements"])} tests={len(acc["tests"])} missing_refs={len(missing)} unknown_requirement_ids={len(unknown)}',missing=missing,unknown=unknown)

def check_acceptance_specificity():
    acc=load_yaml('contracts/acceptance_tests.yaml'); required={'id','category','requirement_id','given','when','then','input','expected','assertion','executor'}; bad=[]; ids=[]
    generic=['適切に','正常に動作','仕様どおり','問題なく','確認するだけ']
    allowed_kinds={'db_invariant','api_contract','contract_check','computation_rule'}
    for t in acc['tests']:
        ids.append(t.get('id'))
        miss=sorted(required-set(t)); empty=[k for k in ['given','when','then','assertion'] if not isinstance(t.get(k),str) or len(t[k].strip())<8]
        executor=t.get('executor') or {}; kind=executor.get('kind')
        if miss or empty or not isinstance(t.get('input'),dict) or not t.get('input') or not isinstance(t.get('expected'),dict) or not t.get('expected') or any(g in t.get('then','') for g in generic) or kind not in allowed_kinds:
            bad.append({'id':t.get('id'),'missing':miss,'empty_or_short':empty,'executor_kind':kind})
    n=len(acc['tests']); uniqueness={k:len({t[k] for t in acc['tests']}) for k in ['given','when','then','assertion']}
    duplicate_fields=[k for k,count in uniqueness.items() if count!=n]
    missing_id_in_assertion=[t['id'] for t in acc['tests'] if t['id'] not in t['assertion']]
    passed=acc.get('test_count')==n and n>=159 and len(ids)==len(set(ids)) and not bad and not duplicate_fields and not missing_id_in_assertion
    return (ok if passed else fail)(f'tests={n} unique={len(set(ids))} invalid={len(bad)} duplicate_fields={duplicate_fields} assertion_id_missing={len(missing_id_in_assertion)}',invalid=bad,uniqueness=uniqueness,duplicate_fields=duplicate_fields,missing_id_in_assertion=missing_id_in_assertion)

def check_computation_rules():
    p=ROOT/'contracts/computation_rules.yaml'; report_path=ROOT/'qa/computation_rules_report.json'; decisions=ROOT/'IMPLEMENTATION_DECISIONS.md'
    if not p.exists(): return fail('contracts/computation_rules.yaml missing')
    c=load_yaml('contracts/computation_rules.yaml'); rules=c.get('rules',[]); ids=[r.get('id') for r in rules]; gaps=[r.get('gap_id') for r in rules]; tests=[r.get('dynamic_test_id') for r in rules]
    problems=[]
    expected_ids=[f'CR-{i:03d}' for i in range(1,41)]; expected_gaps=[f'GAP-COMP-{i:03d}' for i in range(1,41)]; expected_tests=[f'AT-COMP-{i:03d}' for i in range(1,41)]
    if ids!=expected_ids: problems.append({'issue':'rule IDs','actual':ids})
    if gaps!=expected_gaps: problems.append({'issue':'gap IDs','actual':gaps})
    if tests!=expected_tests: problems.append({'issue':'test IDs','actual':tests})
    by_id={r['id']:r for r in rules if r.get('id')}
    for rid in expected_ids:
        r=by_id.get(rid,{})
        for k in ['title','inputs','algorithm','output','verification','failure','dynamic_test_id']:
            if not r.get(k): problems.append({'issue':'empty rule field','rule':rid,'field':k})
    rule_ids=set(ids)
    conn=sqlite_schema(); table_columns={}
    for field,refs in c.get('database_field_bindings',{}).items():
        if not set(refs)<=rule_ids: problems.append({'issue':'unknown DB binding rule','field':field,'refs':refs})
        if '.' not in field: problems.append({'issue':'invalid DB binding','field':field}); continue
        table,col=field.split('.',1)
        if table not in table_columns:
            table_columns[table]={x['name'] for x in conn.execute(f'PRAGMA table_info({table})')}
        if col not in table_columns[table]: problems.append({'issue':'DB binding field missing','field':field})
    # Enforce the declared completeness policy against the live SQLite schema.
    patterns=c.get('completeness_policy',{}).get('candidate_column_patterns',[])
    candidate_fields=[]
    for table in sorted(table_columns):
        for col in sorted(table_columns[table]):
            if any(fnmatch.fnmatch(col,pattern) for pattern in patterns):
                candidate_fields.append(f'{table}.{col}')
    bound_fields=set(c.get('database_field_bindings',{}))
    unbound_candidates=sorted(set(candidate_fields)-bound_fields)
    if unbound_candidates: problems.append({'issue':'unbound computation candidates','fields':unbound_candidates})
    for rid in expected_ids:
        declared=set(by_id.get(rid,{}).get('bindings',[]))
        inverse={field for field,refs in c.get('database_field_bindings',{}).items() if rid in refs}
        if declared!=inverse:
            problems.append({'issue':'rule binding inverse mismatch','rule':rid,'missing':sorted(inverse-declared),'extra':sorted(declared-inverse)})
    policy=c.get('completeness_policy',{})
    if not (policy.get('rule_required') is True and policy.get('unbound_candidate_is_release_blocker') is True and policy.get('binding_inverse_required') is True):
        problems.append({'issue':'completeness policy enforcement flags missing'})
    conn.close()
    for namespace in ['openapi_field_bindings','header_bindings']:
        for field,refs in c.get(namespace,{}).items():
            if not set(refs)<=rule_ids: problems.append({'issue':'unknown contract binding rule','namespace':namespace,'field':field,'refs':refs})
    if c.get('gap_resolution')!={g:r for g,r in zip(expected_gaps,expected_ids)}: problems.append({'issue':'gap_resolution not exact'})
    hmac_text=' '.join(str(by_id.get(x,{})) for x in ['CR-013','CR-014','CR-015','CR-016','CR-017','CR-018','CR-019']).lower()
    for token in ['hmac-sha-256','uint64_be','event_sequence','payload_sha256','previous_hmac','64 ascii zeroes','previous_segment_hmac','key_fingerprint_sha256','old key','compare_digest']:
        if token not in hmac_text: problems.append({'issue':'HMAC contract token missing','token':token})
    integrity_text=' '.join(str(by_id.get(x,{})) for x in ['CR-020','CR-021','CR-022']).lower()
    for token in ['expected_sha256','actual_sha256','missing','mismatch','compare_digest','one-byte']:
        if token not in integrity_text: problems.append({'issue':'integrity contract token missing','token':token})
    if not decisions.exists(): problems.append({'issue':'IMPLEMENTATION_DECISIONS.md missing'})
    report={}
    if report_path.exists():
        report=json.loads(report_path.read_text(encoding='utf-8'))
        if not (report.get('total')==40 and report.get('passed')==40 and report.get('failed')==0): problems.append({'issue':'dynamic report not 40/40','report_summary':{k:report.get(k) for k in ['total','passed','failed']}})
        result_ids=[x.get('id') for x in report.get('results',[])]
        if result_ids!=expected_tests: problems.append({'issue':'dynamic result IDs not exact','actual':result_ids})
    else: problems.append({'issue':'computation_rules_report.json missing'})
    # No live operational reference to the intentionally removed orphan secret.
    operational=[]
    scan=['contracts/configuration.yaml','docker/compose.yaml','docker/compose.bootstrap.yaml','docker/.env.example','scripts/prepare-host.sh','prompts/MASTER_BUILD_PROMPT.md','docs/IMPLEMENTATION_GUIDE.md','docs/OPERATOR_RUNBOOK.md']
    forbidden='PDFAPP_METADATA_HMAC_KEY_FILE'
    for rel in scan:
        q=ROOT/rel
        if q.exists() and forbidden in q.read_text(encoding='utf-8',errors='replace'): operational.append(rel)
    if operational: problems.append({'issue':'orphan secret remains','files':operational})
    return (ok if not problems else fail)(f'rules={len(rules)} db_bindings={len(c.get("database_field_bindings",{}))} candidate_fields={len(candidate_fields)} unbound={len(unbound_candidates)} dynamic={report.get("passed",0)}/40 problems={len(problems)}',problems=problems,candidate_fields=candidate_fields,unbound_candidates=unbound_candidates)

def check_openapi_closed_schemas():
    o=load_yaml('contracts/openapi.yaml'); bad=[]
    for name,schema in o.get('components',{}).get('schemas',{}).items():
        if isinstance(schema,dict) and schema.get('type')=='object' and schema.get('additionalProperties') is not False:
            bad.append(name)
    return (ok if not bad else fail)(f'object_schemas={sum(1 for s in o["components"]["schemas"].values() if isinstance(s,dict) and s.get("type")=="object")} open={len(bad)}',open_schemas=bad)

def check_evidence_catalog():
    cat=load_yaml('contracts/evidence_catalog.yaml'); gates=load_yaml('contracts/release_gates.yaml'); repo=load_yaml('contracts/repository_contract.yaml')
    expected_gate=[g['evidence'] for g in gates['gates']]; expected_product=repo['completion_artifacts']
    passed=cat.get('spec_pack_gate_evidence')==expected_gate and cat.get('product_completion_artifacts')==expected_product and len(expected_gate)==len(set(expected_gate))==11
    return (ok if passed else fail)(f'gate_evidence={len(expected_gate)} product_artifacts={len(expected_product)} exact={passed}',gate_diff=sorted(set(cat.get('spec_pack_gate_evidence',[]))^set(expected_gate)),product_diff=sorted(set(cat.get('product_completion_artifacts',[]))^set(expected_product)))
def check_zip_builder():
    p=ROOT/'qa/build_release.py'
    if not p.exists(): return fail('qa/build_release.py missing')
    t=p.read_text(); passed='FIXED_ZIP_DT' in t and 'sorted(' in t and 'external_attr' in t; return (ok if passed else fail)(f'fixed_timestamp={"FIXED_ZIP_DT" in t} sorted={"sorted(" in t} fixed_mode={"external_attr" in t}')
def _manifest_entries():
    p=ROOT/'SPEC_MANIFEST.yaml'; return load_yaml('SPEC_MANIFEST.yaml') if p.exists() else None

def check_manifest():
    m=_manifest_entries(); sums=ROOT/'SHA256SUMS'
    if not m or not sums.exists(): return fail('SPEC_MANIFEST.yaml or SHA256SUMS missing')
    problems=[]
    dynamic_names={'SPEC_MANIFEST.yaml','SHA256SUMS','qa/acceptance_results.json','qa/acceptance_results.csv','qa/release_gate_results.json','qa/independent_review_report.json','qa/final_self_review.json','qa/consistency_report.json','qa/manifest_validation_report.json','qa/computation_rules_report.json','qa/computation_rules_results.csv','qa/db_invariants_report.json','qa/db_bypass_report.json','qa/db_bypass_attempts.csv','qa/certificate_test_report.json','qa/restore_test_report.json','qa/nginx_test_report.json','qa/prepare_host_report.json','qa/container_build_report.json','qa/seed_runtime_report.json','qa/render_validation.json','qa/reproducibility_preflight.json'}
    dynamic_prefixes=('qa/logs/','qa/render_contacts/','reports/')
    excluded_parts={'__pycache__','.pytest_cache','.ruff_cache','.mypy_cache','.git'}
    excluded_prefixes=('docker/runtime/','runtime/','release/','tmp/')
    excluded_paths={'docker/.env'}
    all_files={}
    for p in ROOT.rglob('*'):
        rel=p.relative_to(ROOT).as_posix()
        if (p.is_file() and not any(x in p.parts for x in excluded_parts)
                and rel not in excluded_paths and not rel.startswith(excluded_prefixes)):
            all_files[rel]=p
    expected_normative={rel for rel in all_files if rel not in dynamic_names and not rel.startswith(dynamic_prefixes) and not rel.endswith('.pre.json')}
    manifest_paths=[]
    for e in m.get('files',[]):
        manifest_paths.append(e['path']); p=ROOT/e['path']
        if not p.exists(): problems.append({'path':e['path'],'issue':'missing'})
        elif sha256(p)!=e['sha256']: problems.append({'path':e['path'],'issue':'sha256 mismatch'})
        elif p.stat().st_size!=e['bytes']: problems.append({'path':e['path'],'issue':'size mismatch'})
    if set(manifest_paths)!=expected_normative:
        problems.append({'issue':'manifest normative file set mismatch','missing':sorted(expected_normative-set(manifest_paths)),'extra':sorted(set(manifest_paths)-expected_normative)})
    if m.get('file_count')!=len(manifest_paths) or m.get('version')!='3.2.0': problems.append({'issue':'manifest metadata mismatch','file_count':m.get('file_count'),'actual':len(manifest_paths),'version':m.get('version')})
    sum_entries={}
    for line in sums.read_text(encoding='utf-8').splitlines():
        if not line.strip(): continue
        try: h,path=line.split('  ',1)
        except ValueError: problems.append({'issue':'invalid SHA256SUMS line','line':line}); continue
        sum_entries[path]=h
    for path,h in sum_entries.items():
        p=ROOT/path
        if not p.exists() or sha256(p)!=h: problems.append({'path':path,'issue':'SHA256SUMS mismatch'})
    expected_all=set(all_files)-{'SHA256SUMS'}
    if set(sum_entries)!=expected_all: problems.append({'issue':'SHA256SUMS file set mismatch','missing':sorted(expected_all-set(sum_entries)),'extra':sorted(set(sum_entries)-expected_all)})
    return (ok if not problems else fail)(f'manifest_files={len(manifest_paths)} checksum_files={len(sum_entries)} problems={len(problems)}',problems=problems)
def check_findings():
    p=ROOT/'contracts/findings_traceability.csv'; src=ROOT/'provenance/v3.0.0_指摘事項68件.csv'
    if not p.exists(): return fail('findings_traceability.csv missing')
    rows=list(csv.DictReader(p.open(encoding='utf-8-sig'))); source=list(csv.DictReader(src.open(encoding='utf-8-sig'))) if src.exists() else []
    ids={r['id'] for r in rows}; sourceids={r['id'] for r in source}; unresolved=[r['id'] for r in rows if r.get('status')!='resolved']; missing_ev=[]
    for r in rows:
        for ev in [x.strip() for x in r.get('evidence','').split('|') if x.strip()]:
            if not (ROOT/ev).exists(): missing_ev.append({'id':r['id'],'evidence':ev})
    passed=len(rows)==68 and ids==sourceids and not unresolved and not missing_ev
    return (ok if passed else fail)(f'rows={len(rows)} source={len(source)} unresolved={len(unresolved)} missing_evidence={len(missing_ev)}',unresolved=unresolved,missing_evidence=missing_ev,id_diff=sorted(ids^sourceids))


def check_inventory():
    c=load_yaml('DOCUMENT_CONTROL.yaml'); canonical=ROOT/c['canonical_human_spec']; duplicate=[p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*統合仕様書*.docx')]
    phase_path=ROOT/'qa/inventory_phase0.json'; phase=json.loads(phase_path.read_text(encoding='utf-8')) if phase_path.exists() else {}
    source_hashes=ROOT/'provenance/STEP1_PRE_FIX_CONTRACT_HASHES.json'; audit=ROOT/'provenance/STEP1_COMPUTATION_GAP_AUDIT.json'
    source_count=None; gap_count=None
    if source_hashes.exists():
        data=json.loads(source_hashes.read_text(encoding='utf-8')); source_count=len(data.get('files',data if isinstance(data,list) else []))
    if audit.exists(): gap_count=json.loads(audit.read_text(encoding='utf-8')).get('gap_count')
    counts_ok=(phase.get('canonical_spec_count_current')==1 and phase.get('archived_human_specs')==0 and phase.get('source_contract_file_count')==17 and phase.get('pre_fix_gap_count')==40)
    passed=canonical.exists() and duplicate==[c['canonical_human_spec']] and c['version']=='3.2.0' and counts_ok and source_count==17 and gap_count==40
    return (ok if passed else fail)(f'version={c["version"]} canonical_exists={canonical.exists()} integrated_docx={duplicate} source_contracts={source_count} gaps={gap_count} counts_ok={counts_ok}',canonical=duplicate,source_contracts=source_count,gaps=gap_count,phase=phase)
def check_render():
    p=ROOT/'qa/render_validation.json'
    if not p.exists(): return fail('render_validation.json missing')
    r=json.loads(p.read_text()); passed=r.get('passed') is True and r.get('pages_checked')==r.get('pages_total') and r.get('issues')==[]
    return (ok if passed else fail)(json.dumps(r,ensure_ascii=False),report=r)

CHECKS={
 'operation_set':check_operation_set,'role_matrix':check_role_matrix,'state_sets':check_state_sets,'state_transitions':check_state_transitions,
 'config_env':check_config_env,'secret_mounts':check_secret_mounts,'bootstrap_isolation':check_bootstrap_isolation,'bootstrap_variable':check_bootstrap_variable,
 'storage_mount':check_storage_mount,'correction_upload':check_correction_upload,'record_kind':check_record_kind,'transaction_conditional':check_transaction_conditional,
 'list_schemas':check_list_schemas,'range_contract':check_range_contract,'sse_contract':check_sse_contract,'policy_body':check_policy_body,
 'transaction_fields':check_transaction_fields,'limits':check_limits,'row_version_columns':check_row_version_columns,'signature_columns':check_signature_columns,
 'self_signed_boundary':check_self_signed_boundary,'aatl_boundary':check_aatl_boundary,'search_fields':check_search_fields,'export_formats':check_export_formats,
 'audit_key_rotation':check_audit_key_rotation,'audit_append_only':check_audit_append_only,'artifact_types':check_artifact_types,'integrity_triggers':check_integrity_triggers,
 'policy_unique':check_policy_unique,'legal_hold_triggers':check_legal_hold_triggers,'purge_quorum':check_purge_quorum,'change_exclusion':check_change_exclusion,
 'pointer_integrity':check_pointer_integrity,'lineage':check_lineage,'restore_isolation':check_restore_isolation,'prepare_host':check_prepare_host,
 'certificate':check_certificate,'nginx_redirect':check_nginx_redirect,'nginx_headers':check_nginx_headers,'dev_hsts':check_dev_hsts,
 'nginx_buffering':check_nginx_buffering,'cookie_profiles':check_cookie_profiles,'docker_context':check_docker_context,'compose_storage':check_compose_storage,
 'signer_secrets':check_signer_secrets,'seed_map':check_seed_map,'gate_commands':check_gate_commands,'gate_evidence':check_gate_evidence,
 'single_canonical':check_single_canonical,'requirement_references':check_requirement_references,'acceptance_specificity':check_acceptance_specificity,'openapi_closed_schemas':check_openapi_closed_schemas,'computation_rules':check_computation_rules,'evidence_catalog':check_evidence_catalog,'zip_builder':check_zip_builder,'manifest':check_manifest,'findings':check_findings,
 'inventory':check_inventory,'render':check_render,
}

def run_check(name):
    if name not in CHECKS: return fail(f'unknown check: {name}')
    try: return CHECKS[name]()
    except Exception as e: return fail(f'{type(e).__name__}: {e}')
