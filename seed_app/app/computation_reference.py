from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import unicodedata
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

class ContractError(ValueError):
    pass

def lower_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def user_agent_sha256(value:str)->tuple[str,bool]:
    try: raw=value.encode('latin-1')
    except UnicodeEncodeError as exc: raise ContractError('USER_AGENT_HASH_ERROR') from exc
    return lower_sha256(raw[:4096]),len(raw)>4096

def file_sha256(path: Path, chunk: int=1024*1024) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(chunk),b''): h.update(b)
    return h.hexdigest()

def _norm(v: Any) -> Any:
    if v is None or isinstance(v,bool): return v
    if isinstance(v,int) and not isinstance(v,bool):
        if not -(2**63)<=v<=2**63-1: raise ContractError('INTEGER_RANGE')
        return v
    if isinstance(v,float): raise ContractError('FLOAT_FORBIDDEN')
    if isinstance(v,str):
        if any(0xD800<=ord(c)<=0xDFFF for c in v): raise ContractError('LONE_SURROGATE')
        return unicodedata.normalize('NFC',v)
    if isinstance(v,list): return [_norm(x) for x in v]
    if isinstance(v,dict):
        out={}
        for k,val in v.items():
            if not isinstance(k,str): raise ContractError('NON_STRING_KEY')
            nk=unicodedata.normalize('NFC',k)
            if nk in out: raise ContractError('DUPLICATE_NORMALIZED_KEY')
            out[nk]=_norm(val)
        return {k:out[k] for k in sorted(out,key=lambda x:x.encode('utf-8'))}
    raise ContractError('UNSUPPORTED_JSON_TYPE')

def canonical_json_bytes(v: Any) -> bytes:
    return json.dumps(_norm(v),ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')

def canonical_json_text(v: Any) -> str: return canonical_json_bytes(v).decode('utf-8')

def timestamp_utc_6(dt: datetime) -> str:
    if dt.tzinfo is None: raise ContractError('NAIVE_TIMESTAMP')
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

def frame(*parts: bytes) -> bytes:
    out=bytearray()
    for p in parts:
        if len(p)>0xffffffff: raise ContractError('FRAME_TOO_LARGE')
        out += struct.pack('>I',len(p))+p
    return bytes(out)

def hexraw(x: str) -> bytes:
    if not re.fullmatch(r'[0-9a-f]{64}',x): raise ContractError('INVALID_HEX')
    return bytes.fromhex(x)

def metadata_obj(**kw):
    fixed=['transaction_date','amount_minor','currency','counterparty','counterparty_normalized','document_type','direction','slip_number']
    return {k:kw.get(k) for k in fixed}

def metadata_digest(obj):
    txt=canonical_json_text(obj); return txt,lower_sha256(txt.encode())

def content_metadata_snapshot(document_id,metadata_version_id,metadata_sha256,record_kind):
    return lower_sha256(canonical_json_bytes({'profile':'PDFAPP-METADATA-SNAPSHOT-1','document_id':document_id,'metadata_version_id':metadata_version_id,'metadata_sha256':metadata_sha256,'record_kind':record_kind}))

def change_before_snapshot(**kw):
    o={'profile':'PDFAPP-CHANGE-BEFORE-1',**kw}; return lower_sha256(canonical_json_bytes(o))
def change_proposed_snapshot(request_type,**kw):
    o={'profile':'PDFAPP-CHANGE-PROPOSED-1','request_type':request_type,**kw}; return lower_sha256(canonical_json_bytes(o))
def change_result_snapshot(**kw):
    o={'profile':'PDFAPP-CHANGE-RESULT-1',**kw}; return lower_sha256(canonical_json_bytes(o))

def normalize_counterparty(s):
    if s is None:return None
    s=unicodedata.normalize('NFKC',s).casefold().replace('\u200b','').replace('\ufeff','')
    s=' '.join(s.split()); s=unicodedata.normalize('NFC',s)
    return s or None

def normalize_reviewer_name(s):
    s=unicodedata.normalize('NFKC',s).replace('\u200b','').replace('\ufeff','')
    s=' '.join(s.split()).casefold(); s=unicodedata.normalize('NFC',s)
    if not 1<=len(s)<=100: raise ContractError('REVIEWER_NAME_INVALID')
    return s

def query_snapshot(req):
    states=sorted(set(req.get('states') or []))
    o={'profile':'PDFAPP-QUERY-SNAPSHOT-1','transaction_date_from':req.get('transaction_date_from'),'transaction_date_to':req.get('transaction_date_to'),'amount_min':req.get('amount_min'),'amount_max':req.get('amount_max'),'counterparty':normalize_counterparty(req.get('counterparty')),'states':states,'record_kind':req.get('record_kind'),'include_superseded':bool(req.get('include_superseded',False)),'include_logically_deleted':bool(req.get('include_logically_deleted',False)),'export_kind':req['export_kind'],'sort':req.get('sort','created_at_desc')}
    return canonical_json_text(o)

def audit_payload(event_type,data):
    forbidden=re.compile(r'(password|passphrase|access.?code|raw.?token|cookie|csrf|hmac.?key|pkcs12)',re.I)
    def keys(x):
        if isinstance(x,dict):
            for k,v in x.items():
                if forbidden.search(k): raise ContractError('AUDIT_SECRET_FORBIDDEN')
                keys(v)
        elif isinstance(x,list):
            for v in x:keys(v)
    keys(data); txt=canonical_json_text({'profile':'PDFAPP-AUDIT-PAYLOAD-1','event_type':event_type,'data':data})
    return txt,lower_sha256(txt.encode())

def event_hmac(key:bytes,e:dict)->str:
    if len(key)!=32: raise ContractError('AUDIT_KEY_SIZE')
    seq=struct.pack('>Q',e['event_sequence'])
    parts=[b'PDFAPP-AUDIT-EVENT-HMAC-v1',e['segment_id'].encode(),seq,e['id'].encode(),e['event_type'].encode(),(e.get('actor_type') or '').encode(),(e.get('actor_id') or '').encode(),(e.get('document_id') or '').encode(),(e.get('content_version_id') or '').encode(),e['occurred_at'].encode(),hexraw(e['payload_sha256']),hexraw(e['previous_hmac'])]
    return hmac.new(key,frame(*parts),hashlib.sha256).hexdigest()

def build_audit_segment(segment_id,key_id,key,previous_segment_hmac,events):
    out=[]; prev=previous_segment_hmac
    for i,src in enumerate(events,1):
        payload,payload_sha=audit_payload(src['event_type'],src.get('data',{}))
        e={'id':src.get('id',f'evt_{i:03d}'),'segment_id':segment_id,'event_sequence':i,'event_type':src['event_type'],'actor_type':src.get('actor_type','system'),'actor_id':src.get('actor_id'),'document_id':src.get('document_id'),'content_version_id':src.get('content_version_id'),'payload_json':payload,'payload_sha256':payload_sha,'previous_hmac':prev,'occurred_at':src.get('occurred_at',f'2026-06-25T00:00:{i:02d}.000000Z')}
        e['event_hmac']=event_hmac(key,e); out.append(e); prev=e['event_hmac']
    return {'id':segment_id,'key_id':key_id,'previous_segment_hmac':previous_segment_hmac,'event_count':len(out),'first_event_id':out[0]['id'] if out else None,'last_event_id':out[-1]['id'] if out else None,'chain_head_hmac':prev if out else None,'events':out}

def verify_audit(segments,keyring):
    prior='0'*64
    for seg_index,seg in enumerate(segments):
        if seg['previous_segment_hmac']!=prior: raise ContractError('AUDIT_CROSS_SEGMENT_BREAK')
        key=keyring.get(seg['key_id'])
        if key is None: raise ContractError('AUDIT_HISTORICAL_KEY_MISSING')
        prev=seg['previous_segment_hmac']
        evs=seg['events']
        if len(evs)!=seg['event_count'] or not evs: raise ContractError('AUDIT_SEQUENCE_GAP')
        for n,e in enumerate(evs,1):
            if e['event_sequence']!=n: raise ContractError('AUDIT_SEQUENCE_GAP')
            if e['previous_hmac']!=prev: raise ContractError('AUDIT_LINK_MISMATCH')
            try: parsed=json.loads(e['payload_json'])
            except Exception: raise ContractError('AUDIT_PAYLOAD_INVALID')
            pbytes=canonical_json_bytes(parsed)
            if lower_sha256(pbytes)!=e['payload_sha256']: raise ContractError('AUDIT_PAYLOAD_HASH_MISMATCH')
            calc=event_hmac(key,e)
            if not hmac.compare_digest(calc,e['event_hmac']): raise ContractError('AUDIT_HMAC_MISMATCH')
            prev=e['event_hmac']
        if seg['first_event_id']!=evs[0]['id'] or seg['last_event_id']!=evs[-1]['id'] or seg['chain_head_hmac']!=prev: raise ContractError('AUDIT_SEGMENT_POINTER_MISMATCH')
        prior=seg['chain_head_hmac']
    return {'status':'ok','segments':len(segments),'events':sum(len(s['events']) for s in segments),'head':prior}

def integrity_file(path:Path,expected:str):
    if not path.exists(): return {'expected':expected,'actual':None,'outcome':'missing','error_code':'FILE_MISSING'}
    try: actual=file_sha256(path)
    except Exception:return {'expected':expected,'actual':None,'outcome':'error','error_code':'READ_ERROR'}
    return {'expected':expected,'actual':actual,'outcome':'match' if hmac.compare_digest(expected,actual) else 'mismatch','error_code':None}

def token_digest(token,pepper): return hmac.new(pepper,b'PDFAPP-REVIEWER-TOKEN-v1\0'+token.encode(),hashlib.sha256).hexdigest()
def public_share_token_digest(token,pepper): return hmac.new(pepper,b'PDFAPP-PUBLIC-SHARE-TOKEN-v1\0'+token.encode(),hashlib.sha256).hexdigest()
def session_digest(token,key,domain='SESSION'):
    return hmac.new(key,(f'PDFAPP-{domain}-v1\0').encode()+token.encode(),hashlib.sha256).hexdigest()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def b64ud(s): return base64.urlsafe_b64decode(s+'='*((4-len(s)%4)%4))

def csrf_token_for_session(raw_session:str,key:bytes,context:str)->str:
    if len(key)!=32: raise ContractError('SESSION_KEY_SIZE')
    if context not in {'internal','reviewer'}: raise ContractError('CSRF_CONTEXT_INVALID')
    message=b'PDFAPP-CSRF-RECOVERY-v1\0'+context.encode('ascii')+b'\0'+raw_session.encode('utf-8')
    return b64u(hmac.new(key,message,hashlib.sha256).digest())

def public_share_status(revoked_at:str|None,expires_at:str,now:str)->str:
    if revoked_at is not None: return 'revoked'
    return 'expired' if expires_at<=now else 'active'

def safe_artifact_path(root:Path,relative:str):
    if any(p in ('','.','..') for p in Path(relative).parts): raise ContractError('PATH_TRAVERSAL')
    cand=(root/relative).resolve(); rr=root.resolve()
    if os.path.commonpath([cand,rr])!=str(rr): raise ContractError('PATH_TRAVERSAL')
    return cand

def deterministic_zip(path:Path,entries:dict[str,bytes]):
    info=[]
    for name,data in sorted(entries.items(),key=lambda x:x[0].encode()): info.append({'path':name,'sha256':lower_sha256(data),'bytes':len(data)})
    all_entries=dict(entries); all_entries['manifest.json']=canonical_json_bytes({'profile':'PDFAPP-EVIDENCE-MANIFEST-1','entries':info})
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_STORED) as z:
        for name,data in sorted(all_entries.items(),key=lambda x:x[0].encode()):
            zi=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0)); zi.create_system=3; zi.external_attr=(0o100644<<16); zi.compress_type=zipfile.ZIP_STORED; zi.extra=b''; zi.comment=b''
            z.writestr(zi,data)
    return file_sha256(path)

def uuid7_from(ms:int,rand74:int)->uuid.UUID:
    if not 0<=ms<2**48 or not 0<=rand74<2**74: raise ContractError('UUID7_RANGE')
    rand_a=(rand74>>62)&0xfff; rand_b=rand74&((1<<62)-1)
    val=(ms<<80)|(0x7<<76)|(rand_a<<64)|(0x2<<62)|rand_b
    return uuid.UUID(int=val)

def cursor_encode(payload,key):
    b=canonical_json_bytes(payload); sig=hmac.new(key,b'PDFAPP-CURSOR-v1\0'+b,hashlib.sha256).digest(); return b64u(b)+'.'+b64u(sig)
def cursor_decode(token,key,filters_sha,sort,now):
    try:a,b=token.split('.',1); raw=b64ud(a); sig=b64ud(b)
    except Exception: raise ContractError('INVALID_CURSOR')
    calc=hmac.new(key,b'PDFAPP-CURSOR-v1\0'+raw,hashlib.sha256).digest()
    if not hmac.compare_digest(sig,calc): raise ContractError('INVALID_CURSOR')
    obj=json.loads(raw)
    if obj.get('profile')!='PDFAPP-CURSOR-1' or obj.get('filters_sha256')!=filters_sha or obj.get('sort')!=sort: raise ContractError('INVALID_CURSOR')
    exp=datetime.strptime(obj['expires_at'],'%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc)
    if now>exp: raise ContractError('CURSOR_EXPIRED')
    return obj
