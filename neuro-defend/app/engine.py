from datetime import datetime, timezone, timedelta
from uuid import uuid4
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
import os, json, urllib.request
from .models import SecurityEvent, Incident, AgentTrace, Approval, AuditRecord
from .security import canonical_hash, audit_hash

EVENT_TYPES = {"failed_login","suspicious_ip","privilege_change","network_anomaly","suspicious_process","unusual_access"}
SEVERITIES = ["LOW","MEDIUM","HIGH","CRITICAL"]

def failed_login_severity(count: int) -> str:
    if count <= 2: return "LOW"
    if count <= 4: return "MEDIUM"
    if count <= 9: return "HIGH"
    return "CRITICAL"

def event_severity(kind: str, count: int = 1) -> str:
    if kind == "failed_login": return failed_login_severity(count)
    return {"suspicious_ip":"HIGH","privilege_change":"HIGH","network_anomaly":"MEDIUM","suspicious_process":"CRITICAL","unusual_access":"MEDIUM"}.get(kind,"LOW")

def add_audit(db, actor, action, target, details):
    previous = db.query(AuditRecord).order_by(AuditRecord.id.desc()).first()
    prev_hash = previous.record_hash if previous else "GENESIS"
    row = AuditRecord(actor=actor, action=action, target_id=target, details=details, previous_hash=prev_hash,
                      record_hash=audit_hash(actor, action, target, details, prev_hash))
    db.add(row); db.flush(); return row

def create_event(db, data: dict, actor="system"):
    kind = data["event_type"]
    if kind not in EVENT_TYPES: raise ValueError("Unsupported event type")
    count = int(data.get("failed_count", 1)) if kind == "failed_login" else 1
    if kind == "failed_login":
        since = datetime.now(timezone.utc) - timedelta(minutes=15)
        prior = db.query(SecurityEvent).filter(SecurityEvent.event_type==kind, SecurityEvent.source==data["source"], SecurityEvent.timestamp>=since).count()
        count = max(count, prior + (1 if count > 0 else 0))
    severity = event_severity(kind, count)
    event = SecurityEvent(id=str(uuid4()), event_type=kind, severity=severity, source=data["source"],
        description=data["description"], investigation_status="NEW", metadata_json={"failed_count":count} if kind=="failed_login" else data.get("metadata",{}))
    db.add(event); db.flush()
    title = f"{kind.replace('_',' ').title()} from {data['source']}"
    status = "AWAITING_APPROVAL" if severity in ("HIGH","CRITICAL") else "OPEN"
    incident = Incident(id=str(uuid4()), event_id=event.id, title=title, severity=severity, status=status,
                        summary=data["description"])
    db.add(incident); db.flush()
    add_audit(db, actor, "EVENT_CREATED", event.id, {"severity":severity,"incident_id":incident.id})
    return event, incident

def _ollama_explanation(evidence: dict) -> str | None:
    """Optional local-only Ollama call. Returns None on any bounded failure."""
    if os.getenv("OLLAMA_ENABLED", "false").lower() != "true":
        return None
    url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/") + "/api/generate"
    model = os.getenv("OLLAMA_MODEL", "llama3.2")
    prompt = ("Explain this synthetic cybersecurity event in plain language. "
              "Do not claim external verification or recommend real-world automated actions. "
              "Return at most 3 concise sentences. Evidence: " + json.dumps(evidence))
    req = urllib.request.Request(url, data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=4) as response:
        body = json.loads(response.read(65536).decode())
    text = body.get("response", "").strip()
    return text[:1200] if text else None

def _bounded_agent(handler, fallback, timeout_seconds=2, max_attempts=2):
    """Bound each agent call; retry once, then return an explicit safe fallback."""
    last_error = "unknown error"
    for attempt in range(1, max_attempts + 1):
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(handler)
        try:
            return future.result(timeout=timeout_seconds), "COMPLETED", attempt, "deterministic-fallback"
        except FutureTimeout:
            last_error = "timeout"
            future.cancel()
        except Exception as exc:
            last_error = type(exc).__name__
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
    return {**fallback, "fallback_reason": last_error}, "FALLBACK", max_attempts, "deterministic-fallback"

def run_workflow(db, incident, event, actor="system"):
    evidence = {"event_id":event.id,"event_type":event.event_type,"source":event.source,"severity":event.severity,
                "description":event.description,"failed_count":event.metadata_json.get("failed_count",1)}
    specs = [
      ("Planner", lambda: {"plan":["Validate event fields","Correlate source activity","Assess severity","Recommend a reversible response"],"tools":["event_lookup","source_correlation"]}, {"plan":[],"safe_fallback":True}),
      ("Investigator", lambda: {"findings":[f"Observed {event.event_type} event from {event.source}",f"Severity assigned by deterministic rules: {event.severity}"],"evidence":evidence,"uncertainty":"Synthetic telemetry only; external reputation was not checked."}, {"findings":[],"evidence":evidence,"safe_fallback":True}),
      ("Reviewer", lambda: {"decision":"ACCEPT_WITH_LIMITATIONS","severity_check":"PASS","unsupported_claims":["No external threat-intelligence verification"],"safety":"No real-world action permitted"}, {"decision":"REQUIRES_HUMAN_REVIEW","safety":"No action permitted"}),
      ("Response", lambda: {"proposed_action":"SIMULATED_CONTAINMENT_RECOMMENDATION","reason":"Reduce potential exposure while an analyst investigates.","execution":"BLOCKED_PENDING_HUMAN_APPROVAL"}, {"proposed_action":"NONE","execution":"BLOCKED"}),
      ("Explanation", lambda: {"plain_language":f"A {event.severity.lower()} risk {event.event_type.replace('_',' ')} was detected from {event.source}. Review the evidence and approve or reject the simulated recommendation.","next_steps":["Review related activity","Confirm whether the activity is expected","Record the analyst decision"]}, {"plain_language":"Automated explanation unavailable. Review the raw event evidence with an analyst.","next_steps":["Review event evidence","Escalate to an analyst"]})]
    for name, handler, fallback in specs:
        output, status, attempts, provider = _bounded_agent(handler, fallback)
        # Ollama is an optional local model; any failure leaves the safe deterministic result intact.
        if name == "Explanation" and status == "COMPLETED" and os.getenv("OLLAMA_ENABLED", "false").lower() == "true":
            try:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    generated = executor.submit(_ollama_explanation, evidence).result(timeout=5)
                if generated:
                    output["plain_language"] = generated
                    provider = "ollama-local"
            except Exception:
                output["ollama_fallback"] = "Local Ollama unavailable or timed out; deterministic explanation retained."
        db.add(AgentTrace(incident_id=incident.id,agent=name,status=status,input_json=evidence,output_json=output,provider=provider,attempts=attempts,duration_ms=1))
    action = {"mode":"DEMO_SIMULATION","action":"mark_source_for_manual_review","source":event.source,"incident_id":incident.id,"reason":"Analyst-approved simulated response only"}
    if event.severity in ("HIGH","CRITICAL"):
        approval = Approval(id=str(uuid4()),incident_id=incident.id,action_payload=action,payload_hash=canonical_hash(action),
            state="PENDING",expires_at=datetime.now(timezone.utc)+timedelta(minutes=30),idempotency_key="approval:"+incident.id)
        db.add(approval)
        add_audit(db,actor,"APPROVAL_REQUESTED",approval.id,{"payload_hash":approval.payload_hash,"expires_at":approval.expires_at.isoformat()})
    add_audit(db,actor,"AGENT_WORKFLOW_COMPLETED",incident.id,{"agents":[x[0] for x in specs],"provider":"deterministic-fallback-or-optional-ollama"})
    return specs

def decide_approval(db, approval, decision, actor, reason=""):
    now = datetime.now(timezone.utc)
    expiry = approval.expires_at
    if expiry.tzinfo is None: expiry = expiry.replace(tzinfo=timezone.utc)
    if approval.state != "PENDING": raise ValueError(f"Approval is {approval.state.lower()} and cannot be decided again")
    if now >= expiry:
        approval.state="EXPIRED"; add_audit(db,actor,"APPROVAL_EXPIRED",approval.id,{})
        raise ValueError("Approval has expired")
    if canonical_hash(approval.action_payload) != approval.payload_hash:
        approval.state="TAMPERED"; add_audit(db,actor,"APPROVAL_TAMPER_DETECTED",approval.id,{})
        raise ValueError("Approval payload tampering detected")
    if decision == "REJECT" and not reason.strip(): raise ValueError("A rejection reason is required")
    if decision not in ("APPROVE","REJECT"): raise ValueError("Decision must be APPROVE or REJECT")
    approval.state="APPROVED" if decision=="APPROVE" else "REJECTED"
    approval.decision_by=actor; approval.decision_reason=reason.strip() or "Approved by authorized analyst"; approval.decision_at=now
    add_audit(db,actor,"APPROVAL_"+decision,approval.id,{"reason":approval.decision_reason,"payload_hash":approval.payload_hash})
    incident = db.get(Incident, approval.incident_id)
    if decision == "APPROVE":
        if incident: incident.status = "SIMULATED_RESPONSE_COMPLETE"
        # Explicitly simulated, idempotent, and bound to the exact hashed payload.
        approval.state="EXECUTED"; approval.executed_at=now
        add_audit(db,actor,"SIMULATED_ACTION_EXECUTED",approval.id,{"payload_hash":approval.payload_hash,"mode":"DEMO_SIMULATION"})
    else:
        if incident: incident.status = "OPEN_REJECTED"
        add_audit(db,actor,"AI_REJECTION_FEEDBACK",approval.incident_id,{"reason":approval.decision_reason})
        trace = db.query(AgentTrace).filter_by(incident_id=approval.incident_id, agent="Response").order_by(AgentTrace.id.desc()).first()
        if trace:
            updated = dict(trace.output_json)
            updated["human_feedback"] = {"decision":"REJECTED","reason":approval.decision_reason}
            trace.output_json = updated
    return approval
