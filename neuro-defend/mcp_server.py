"""Official MCP SDK server. Run: python mcp_server.py (stdio transport)."""
from mcp.server.fastmcp import FastMCP
from app.db import Base, engine, SessionLocal
from app.models import SecurityEvent, Incident, Approval, AuditRecord
from app.engine import create_event, run_workflow
from app.security import canonical_hash

mcp=FastMCP("neuro-defend-security-tools")
Base.metadata.create_all(bind=engine)

@mcp.tool()
def list_security_events(limit:int=20, severity:str="") -> list[dict]:
    """List recent security events. Limit is bounded to 1..100."""
    if not 1<=limit<=100: raise ValueError("limit must be between 1 and 100")
    if severity and severity not in {"LOW","MEDIUM","HIGH","CRITICAL"}: raise ValueError("invalid severity")
    with SessionLocal() as db:
        q=db.query(SecurityEvent)
        if severity: q=q.filter_by(severity=severity)
        return [{"id":e.id,"timestamp":e.timestamp.isoformat(),"event_type":e.event_type,"severity":e.severity,"source":e.source,"description":e.description,"investigation_status":e.investigation_status} for e in q.order_by(SecurityEvent.timestamp.desc()).limit(limit)]

@mcp.tool()
def get_incident_details(incident_id:str) -> dict:
    """Retrieve one incident and its event evidence."""
    if not incident_id or len(incident_id)>36: raise ValueError("invalid incident_id")
    with SessionLocal() as db:
        i=db.get(Incident,incident_id)
        if not i: return {"error":"not found"}
        e=db.get(SecurityEvent,i.event_id)
        return {"incident":{"id":i.id,"title":i.title,"severity":i.severity,"status":i.status,"summary":i.summary},"event":{"id":e.id,"event_type":e.event_type,"source":e.source,"description":e.description}}

@mcp.tool()
def analyze_security_event(event_type:str, source:str, description:str, failed_count:int=1) -> dict:
    """Create a synthetic event and run deterministic five-agent workflow."""
    if event_type not in {"failed_login","suspicious_ip","privilege_change","network_anomaly","suspicious_process","unusual_access"}: raise ValueError("unsupported event_type")
    if not source or len(source)>120 or len(description)<3 or len(description)>2000: raise ValueError("invalid source or description")
    if not 1<=failed_count<=10000: raise ValueError("failed_count out of range")
    with SessionLocal() as db:
        e,i=create_event(db,{"event_type":event_type,"source":source,"description":description,"failed_count":failed_count},"mcp-tool")
        run_workflow(db,i,e,"mcp-tool"); db.commit()
        return {"event_id":e.id,"incident_id":i.id,"severity":e.severity,"status":i.status,"provider":"deterministic-fallback"}

@mcp.tool()
def get_approval_status(approval_id:str) -> dict:
    """Read approval state; does not approve or execute an action."""
    if not approval_id or len(approval_id)>36: raise ValueError("invalid approval_id")
    with SessionLocal() as db:
        a=db.get(Approval,approval_id)
        if not a: return {"error":"not found"}
        return {"id":a.id,"state":a.state,"payload_hash":a.payload_hash,"expires_at":a.expires_at.isoformat()}

@mcp.tool()
def request_response_approval(incident_id:str) -> dict:
    """Create a pending approval for a safe demo recommendation. Never executes it."""
    if not incident_id or len(incident_id)>36: raise ValueError("invalid incident_id")
    with SessionLocal() as db:
        i=db.get(Incident,incident_id)
        if not i: return {"error":"incident not found"}
        existing=db.query(Approval).filter_by(incident_id=incident_id,state="PENDING").first()
        if existing: return {"approval_id":existing.id,"state":existing.state,"payload_hash":existing.payload_hash}
        from datetime import datetime,timezone,timedelta
        import uuid
        payload={"mode":"DEMO_SIMULATION","action":"mark_source_for_manual_review","incident_id":i.id,"source":db.get(SecurityEvent,i.event_id).source}
        a=Approval(id=str(uuid.uuid4()),incident_id=i.id,action_payload=payload,payload_hash=canonical_hash(payload),state="PENDING",expires_at=datetime.now(timezone.utc)+timedelta(minutes=30),idempotency_key="mcp:"+i.id)
        db.add(a); db.commit()
        return {"approval_id":a.id,"state":a.state,"payload_hash":a.payload_hash,"note":"Human approval required; no action executed."}

@mcp.tool()
def get_audit_history(limit:int=50) -> list[dict]:
    """Read recent audit history. Limit is bounded to 1..200."""
    if not 1<=limit<=200: raise ValueError("limit must be between 1 and 200")
    with SessionLocal() as db:
        return [{"id":a.id,"actor":a.actor,"action":a.action,"target_id":a.target_id,"details":a.details,"previous_hash":a.previous_hash,"hash":a.record_hash,"created_at":a.created_at.isoformat()} for a in db.query(AuditRecord).order_by(AuditRecord.id.desc()).limit(limit)]

if __name__=="__main__": mcp.run()
