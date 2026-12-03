from app.engine import failed_login_severity, create_event, run_workflow, decide_approval
from app.security import hash_password, verify_password, canonical_hash
from app.db import SessionLocal
from app.models import Approval, Incident, SecurityEvent, AgentTrace, AuditRecord
from datetime import datetime,timezone,timedelta
import uuid

def test_failed_login_thresholds():
    assert [failed_login_severity(x) for x in [0,2,3,4,5,9,10,100]]==['LOW','LOW','MEDIUM','MEDIUM','HIGH','HIGH','CRITICAL','CRITICAL']

def test_password_hashing():
    h=hash_password('TestPassword!123'); assert verify_password('TestPassword!123',h); assert not verify_password('wrong',h); assert 'TestPassword' not in h

def test_event_creation_and_workflow(client):
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json(); headers={'X-CSRF-Token':me['csrf']}
    r=client.post('/api/events',headers=headers,json={'event_type':'failed_login','source':'test-host','description':'Repeated failed login attempts','failed_count':10})
    assert r.status_code==200 and r.json()['severity']=='CRITICAL' and r.json()['incident_status']=='AWAITING_APPROVAL'
    assert len(client.get('/api/agents').json())>=5

def test_personal_url_is_not_verified_safe(client):
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    r=client.post('/api/personal/analyze-url',json={'text':'https://example.com'})
    assert r.status_code==200 and r.json()['verified_safe'] is False and r.json()['external_reputation_checked'] is False

def test_approval_reject_requires_reason(client):
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json(); h={'X-CSRF-Token':me['csrf']}
    r=client.post('/api/events',headers=h,json={'event_type':'suspicious_process','source':'host-9','description':'Unsigned process persistence attempt'})
    a=client.get('/api/approvals').json()[0]
    bad=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'REJECT','reason':'','idempotency_key':'test-key-0001'})
    assert bad.status_code==409
    good=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'REJECT','reason':'False positive confirmed','idempotency_key':'test-key-0002'})
    assert good.status_code==200 and good.json()['approval']['state']=='REJECTED'

def test_approval_approve_simulated_once(client):
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json(); h={'X-CSRF-Token':me['csrf']}
    client.post('/api/events',headers=h,json={'event_type':'privilege_change','source':'server-1','description':'Unexpected admin role assignment'})
    a=client.get('/api/approvals').json()[0]
    r=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'APPROVE','reason':'Reviewed synthetic incident','idempotency_key':'approve-key-001'})
    assert r.status_code==200 and r.json()['simulated'] is True and r.json()['approval']['state']=='EXECUTED'
    again=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'APPROVE','reason':'repeat','idempotency_key':'approve-key-001'})
    assert again.status_code==200

def test_event_validation_and_auth(client):
    assert client.get('/api/dashboard').status_code==401
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json()
    bad=client.post('/api/events',headers={'X-CSRF-Token':me['csrf']},json={'event_type':'made_up','source':'x','description':'bad event'})
    assert bad.status_code==422

def test_approval_payload_hash_detects_tampering():
    payload={'action':'simulated','source':'host'}; original=canonical_hash(payload); payload['source']='other'
    assert canonical_hash(payload)!=original

def test_approval_payload_tampering_rejected(client):
    import app.main as main
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json(); h={'X-CSRF-Token':me['csrf']}
    client.post('/api/events',headers=h,json={'event_type':'suspicious_ip','source':'198.51.100.9','description':'Synthetic watchlisted address'})
    a=client.get('/api/approvals').json()[0]
    with main.SessionLocal() as db:
        row=db.get(main.Approval,a['id']); row.action_payload={**row.action_payload,'source':'tampered.example'}; db.commit()
    r=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'APPROVE','reason':'test','idempotency_key':'tamper-key-0001'})
    assert r.status_code==409 and 'tampering' in r.json()['detail'].lower()

def test_approval_expiration(client):
    import app.main as main
    from datetime import datetime,timezone,timedelta
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    me=client.get('/api/me').json(); h={'X-CSRF-Token':me['csrf']}
    client.post('/api/events',headers=h,json={'event_type':'privilege_change','source':'server-exp','description':'Unexpected privilege assignment'})
    a=client.get('/api/approvals').json()[0]
    with main.SessionLocal() as db:
        row=db.get(main.Approval,a['id']); row.expires_at=datetime.now(timezone.utc)-timedelta(minutes=1); db.commit()
    expired=next(x for x in client.get('/api/approvals').json() if x['id']==a['id'])
    assert expired['state']=='EXPIRED'
    r=client.post(f"/api/approvals/{a['id']}/decision",headers=h,json={'decision':'APPROVE','reason':'late','idempotency_key':'expire-key-0001'})
    assert r.status_code==409


def test_logout_requires_csrf_token(client):
    client.post('/api/login',json={'username':'demo-admin','password':'NeuroDemo!2026'})
    assert client.post('/api/logout').status_code == 403
    me=client.get('/api/me').json()
    assert client.post('/api/logout',headers={'X-CSRF-Token':me['csrf']}).status_code == 200

def test_registration_cannot_create_admin(client):
    r=client.post('/api/register',json={'username':'new-user','password':'StrongPass!123','role':'admin'})
    assert r.status_code == 200
    client.post('/api/login',json={'username':'new-user','password':'StrongPass!123'})
    assert client.get('/api/me').json()['user']['role'] == 'analyst'
