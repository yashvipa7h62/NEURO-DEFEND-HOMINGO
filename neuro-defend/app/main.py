import os, time, secrets
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = ROOT.parent
try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / '.env')
except ImportError:
    pass
from uuid import uuid4
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import func
from .db import Base, engine, get_db, SessionLocal
from .models import User, SecurityEvent, Incident, AgentTrace, Approval, AuditRecord, IdempotencyRecord
from .security import hash_password, verify_password, current_user, require_role
from .engine import create_event, run_workflow, decide_approval, add_audit, EVENT_TYPES

app=FastAPI(title="NEURO-DEFEND",version="1.0.0",description="Homingo Hack Days Edition 01 — B3: AI On-Call Engineer")
SESSION_SECRET = os.getenv("APP_SECRET") or secrets.token_urlsafe(48)
if not os.getenv("APP_SECRET"):
    print("WARNING: APP_SECRET is not set; a temporary session secret is being used. Run install.bat to generate .env.")
app.add_middleware(SessionMiddleware,secret_key=SESSION_SECRET,https_only=os.getenv("SESSION_HTTPS_ONLY","false").lower()=="true",same_site="lax",max_age=60*60*8)
app.add_middleware(CORSMiddleware,allow_origins=["http://127.0.0.1:8000","http://localhost:8000"],allow_credentials=True,allow_methods=["GET","POST"],allow_headers=["Content-Type","X-CSRF-Token"])
class BasicRateLimit(BaseHTTPMiddleware):
    def __init__(self,app): super().__init__(app); self.hits={}
    async def dispatch(self,request,call_next):
        if request.url.path in ("/api/login","/api/register"):
            key=request.client.host if request.client else "unknown"; now=time.time(); vals=[t for t in self.hits.get(key,[]) if now-t<60]
            if len(vals)>=12: return JSONResponse({"detail":"Too many attempts. Try again later."},status_code=429)
            vals.append(now); self.hits[key]=vals
        return await call_next(request)
app.add_middleware(BasicRateLimit)
app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")

class LoginIn(BaseModel): username:str=Field(min_length=3,max_length=80); password:str=Field(min_length=8,max_length=200)
class RegisterIn(LoginIn): role:str="analyst"
class EventIn(BaseModel): event_type:str; source:str=Field(min_length=1,max_length=120); description:str=Field(min_length=3,max_length=2000); failed_count:int=Field(default=1,ge=0,le=10000); metadata:dict={}
class DecisionIn(BaseModel): decision:str; reason:str=Field(default="",max_length=1000); idempotency_key:str=Field(min_length=8,max_length=80)
class AnalyzeIn(BaseModel): text:str=Field(min_length=1,max_length=5000)

@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        if not db.query(User).filter_by(username="demo-admin").first():
            db.add(User(username="demo-admin",password_hash=hash_password("NeuroDemo!2026"),role="admin"))
        if not db.query(User).filter_by(username="demo-analyst").first():
            db.add(User(username="demo-analyst",password_hash=hash_password("AnalystDemo!2026"),role="analyst"))
        db.commit()
        if db.query(SecurityEvent).count()==0:
            samples=[("failed_login","203.0.113.24","Repeated failed logins against finance account",6),("suspicious_ip","198.51.100.77","Connection from synthetic watchlisted address",1),("privilege_change","workstation-07","Unexpected administrator privilege assignment",1),("network_anomaly","10.0.4.22","Unusual outbound traffic volume",1),("suspicious_process","endpoint-12","Unsigned process attempted persistence",1),("unusual_access","employee-vpn","Access outside normal working pattern",1)]
            for typ,src,desc,count in samples:
                ev,inc=create_event(db,{"event_type":typ,"source":src,"description":desc,"failed_count":count})
                run_workflow(db,inc,ev)
        db.commit()

@app.get("/")
def home(): return FileResponse(ROOT/"static"/"index.html")
@app.get("/manifest.webmanifest")
def manifest(): return FileResponse(ROOT/"static"/"manifest.webmanifest",media_type="application/manifest+json")
@app.get("/service-worker.js")
def sw(): return FileResponse(ROOT/"static"/"service-worker.js",media_type="application/javascript")

@app.post("/api/register")
def register(data:RegisterIn,request:Request,db:Session=Depends(get_db)):
    if db.query(User).filter_by(username=data.username).first(): raise HTTPException(409,"Username already exists")
    if data.role not in ("admin","analyst"): raise HTTPException(400,"Invalid role")
    user=User(username=data.username,password_hash=hash_password(data.password),role="analyst")
    db.add(user); db.commit(); return {"created":True,"role":"analyst"}
@app.post("/api/login")
def login(data:LoginIn,request:Request,db:Session=Depends(get_db)):
    user=db.query(User).filter_by(username=data.username).first()
    if not user or not verify_password(data.password,user.password_hash): raise HTTPException(401,"Invalid username or password")
    request.session.clear(); request.session["user"]={"id":user.id,"username":user.username,"role":user.role}; request.session["csrf"]=secrets.token_urlsafe(24)
    return {"user":request.session["user"],"csrf":request.session["csrf"]}
@app.post("/api/logout")
def logout(request:Request,user=Depends(current_user)):
    csrf_check(request)
    request.session.clear()
    return {"logged_out":True}
@app.get("/api/me")
def me(request:Request,user=Depends(current_user)): return {"user":user,"csrf":request.session.get("csrf")}
def csrf_check(request:Request):
    token=request.headers.get("X-CSRF-Token")
    if not token or not secrets.compare_digest(token,request.session.get("csrf","")): raise HTTPException(403,"CSRF token missing or invalid")

@app.get("/api/dashboard")
def dashboard(user=Depends(current_user),db:Session=Depends(get_db)):
    counts={s:db.query(Incident).filter_by(severity=s).count() for s in ["LOW","MEDIUM","HIGH","CRITICAL"]}
    return {"events":db.query(SecurityEvent).count(),"incidents":db.query(Incident).count(),"pending_approvals":db.query(Approval).filter_by(state="PENDING").count(),"severity":counts,
            "open_incidents":db.query(Incident).filter(Incident.status.in_(["OPEN","AWAITING_APPROVAL"])).count(),"mode":"SYNTHETIC DEMO DATA"}
@app.get("/api/events")
def events(q:str="",severity:str="",user=Depends(current_user),db:Session=Depends(get_db)):
    query=db.query(SecurityEvent)
    if severity: query=query.filter_by(severity=severity.upper())
    if q: query=query.filter((SecurityEvent.source.contains(q))|(SecurityEvent.description.contains(q))|(SecurityEvent.event_type.contains(q)))
    return [{"id":e.id,"timestamp":e.timestamp.isoformat(),"event_type":e.event_type,"severity":e.severity,"source":e.source,"description":e.description,"investigation_status":e.investigation_status} for e in query.order_by(SecurityEvent.timestamp.desc()).limit(100)]
@app.post("/api/events")
def new_event(data:EventIn,request:Request,user=Depends(require_role("admin","analyst")),db:Session=Depends(get_db)):
    csrf_check(request)
    if data.event_type not in EVENT_TYPES: raise HTTPException(422,"Unsupported event type")
    try:
        ev,inc=create_event(db,data.model_dump(),user["username"]); run_workflow(db,inc,ev,user["username"]); db.commit()
        return {"event_id":ev.id,"incident_id":inc.id,"severity":ev.severity,"incident_status":inc.status}
    except ValueError as e: db.rollback(); raise HTTPException(422,str(e))
@app.get("/api/incidents")
def incidents(user=Depends(current_user),db:Session=Depends(get_db)):
    return [{"id":i.id,"event_id":i.event_id,"title":i.title,"severity":i.severity,"status":i.status,"summary":i.summary,"created_at":i.created_at.isoformat()} for i in db.query(Incident).order_by(Incident.created_at.desc()).limit(100)]
@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id:str,user=Depends(current_user),db:Session=Depends(get_db)):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    e=db.get(SecurityEvent,i.event_id)
    traces=db.query(AgentTrace).filter_by(incident_id=i.id).order_by(AgentTrace.id).all()
    approvals=db.query(Approval).filter_by(incident_id=i.id).all()
    return {"incident":{"id":i.id,"title":i.title,"severity":i.severity,"status":i.status,"summary":i.summary,"created_at":i.created_at.isoformat()},"event":{"id":e.id,"event_type":e.event_type,"source":e.source,"description":e.description,"timestamp":e.timestamp.isoformat()},"agents":[{"agent":t.agent,"status":t.status,"provider":t.provider,"input":t.input_json,"output":t.output_json,"attempts":t.attempts} for t in traces],"approvals":[approval_json(a) for a in approvals]}
def approval_json(a): return {"id":a.id,"incident_id":a.incident_id,"action_payload":a.action_payload,"payload_hash":a.payload_hash,"state":a.state,"expires_at":a.expires_at.isoformat(),"decision_reason":a.decision_reason,"decision_by":a.decision_by}
@app.get("/api/approvals")
def approvals(user=Depends(current_user),db:Session=Depends(get_db)):
    now=datetime.now(timezone.utc)
    for a in db.query(Approval).filter_by(state="PENDING").all():
        exp=a.expires_at if a.expires_at.tzinfo else a.expires_at.replace(tzinfo=timezone.utc)
        if now>=exp: a.state="EXPIRED"; add_audit(db,"system","APPROVAL_EXPIRED",a.id,{})
    db.commit()
    return [approval_json(a) for a in db.query(Approval).order_by(Approval.expires_at.desc()).limit(100)]
@app.post("/api/approvals/{approval_id}/decision")
def approval_decision(approval_id:str,data:DecisionIn,request:Request,user=Depends(require_role("admin","analyst")),db:Session=Depends(get_db)):
    csrf_check(request)
    old=db.get(IdempotencyRecord,data.idempotency_key)
    if old:
        if old.approval_id!=approval_id: raise HTTPException(409,"Idempotency key already used for another approval")
        return old.result
    approval=db.get(Approval,approval_id)
    if not approval: raise HTTPException(404,"Approval not found")
    try:
        decided=decide_approval(db,approval,data.decision.upper(),user["username"],data.reason)
        result={"approval":approval_json(decided),"simulated":decided.state=="EXECUTED","message":"Simulated action recorded; no external system was changed." if decided.state=="EXECUTED" else "Decision recorded."}
        db.add(IdempotencyRecord(key=data.idempotency_key,approval_id=approval_id,result=result)); db.commit(); return result
    except ValueError as e: db.commit(); raise HTTPException(409,str(e))
@app.get("/api/agents")
def agent_activity(user=Depends(current_user),db:Session=Depends(get_db)):
    return [{"id":t.id,"incident_id":t.incident_id,"agent":t.agent,"status":t.status,"provider":t.provider,"output":t.output_json,"created_at":t.created_at.isoformat()} for t in db.query(AgentTrace).order_by(AgentTrace.id.desc()).limit(100)]
@app.get("/api/audit")
def audit(user=Depends(require_role("admin","analyst")),db:Session=Depends(get_db)):
    return [{"id":a.id,"actor":a.actor,"action":a.action,"target_id":a.target_id,"details":a.details,"previous_hash":a.previous_hash,"hash":a.record_hash,"created_at":a.created_at.isoformat()} for a in db.query(AuditRecord).order_by(AuditRecord.id.desc()).limit(200)]
@app.post("/api/personal/analyze-url")
def analyze_url(data:AnalyzeIn,user=Depends(current_user)):
    text=data.text.strip(); reasons=[]
    import re
    if not re.match(r"^https?://",text,re.I): reasons.append("URL does not use an explicit HTTP or HTTPS scheme")
    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}",text,re.I): reasons.append("Uses a raw IP address instead of a recognizable domain")
    if "@" in text.split("/",3)[2] if text.lower().startswith(("http://","https://")) and len(text.split("/",3))>2 else False: reasons.append("Contains @ in the authority, which can disguise the actual destination")
    if any(x in text.lower() for x in ["login-verify","account-secure","password-reset-now","gift-card"]): reasons.append("Contains wording commonly used in deceptive links")
    if text.count("-")>=3: reasons.append("Many hyphens in the address can be a warning sign")
    risk="HIGH" if len(reasons)>=2 else "MEDIUM" if reasons else "LOW"
    return {"risk":risk,"method":"RULE_BASED_LOCAL_ANALYSIS","external_reputation_checked":False,"verified_safe":False,"reasons":reasons or ["No obvious rule matched. This does not prove the URL is safe."],"advice":["Do not enter passwords or payment details from an unsolicited link","Open the official site by typing its known address","Check the sender through a separate trusted channel"]}
@app.post("/api/personal/analyze-message")
def analyze_message(data:AnalyzeIn,user=Depends(current_user)):
    t=data.text.lower(); rules={"urgent language":any(x in t for x in ["urgent","immediately","within 24 hours","act now"]),"credential request":any(x in t for x in ["password","otp","one-time code","verify your account"]),"payment pressure":any(x in t for x in ["payment","gift card","bank transfer","refund fee"]),"impersonation wording":any(x in t for x in ["your account will be suspended","we detected unusual activity","you have won"])}
    hits=[k for k,v in rules.items() if v]; risk="HIGH" if len(hits)>=2 else "MEDIUM" if hits else "LOW"
    return {"risk":risk,"method":"RULE_BASED_LOCAL_ANALYSIS","signals":hits,"advice":["Do not reply with passwords, OTPs, or recovery codes","Verify the organization using its official app or phone number","Report and delete messages confirmed as fraudulent"]}

@app.post("/api/personal/ask")
def awareness_assistant(data:AnalyzeIn,user=Depends(current_user)):
    q=data.text.lower()
    if any(x in q for x in ["otp","one-time","verification code"]):
        answer="Never share an OTP or recovery code with anyone, including someone claiming to be support. Legitimate support staff should not ask you to read out a one-time code."
    elif any(x in q for x in ["phishing","link","url"]):
        answer="Treat unexpected links cautiously. Check the real destination, avoid signing in from message links, and visit the official website or app directly. A rule-based LOW result is not proof of safety."
    elif any(x in q for x in ["password","passphrase"]):
        answer="Use a long, unique password for every account, store it in a reputable password manager, and enable MFA or passkeys. Never reuse your email password."
    elif any(x in q for x in ["privacy","tracking","permission"]):
        answer="Review app permissions, disable access that is not needed, limit public profile information, and periodically review active sessions and connected apps."
    elif any(x in q for x in ["scam","money","payment","bank"]):
        answer="Pause before paying. Verify the request through a known official phone number or app, never use contact details supplied in the suspicious message, and do not pay with gift cards or share banking codes."
    else:
        answer="Use unique passwords, enable MFA/passkeys, keep devices updated, verify urgent requests through a separate trusted channel, and report suspicious messages. Share the message or scenario (without passwords or codes) for more specific guidance."
    return {"answer":answer,"method":"DETERMINISTIC_SECURITY_AWARENESS_GUIDANCE","llm_used":False}

@app.get("/api/personal/checklist")
def checklist(user=Depends(current_user)):
    return {"items":["Use a unique password for every important account","Enable MFA or passkeys","Keep your phone, browser, and computer updated","Review account recovery email and phone numbers","Remove unknown apps and browser extensions","Check active sessions and sign out unknown devices","Back up important files","Review privacy and app permissions"]}
@app.post("/api/personal/password-check")
def password_check(data:AnalyzeIn,user=Depends(current_user)):
    # Password is processed in memory only and never logged or persisted.
    p=data.text; score=sum([len(p)>=12,len(p)>=16,any(c.islower() for c in p),any(c.isupper() for c in p),any(c.isdigit() for c in p),any(not c.isalnum() for c in p)])
    level="STRONG" if score>=5 else "MEDIUM" if score>=3 else "WEAK"
    return {"strength":level,"score":score,"stored":False,"advice":"Use a long, unique passphrase and a password manager. Never reuse passwords."}
@app.get("/api/health")
def health(): return {"status":"ok","database":"sqlite","ai_provider":"deterministic-fallback","demo_mode":True}
