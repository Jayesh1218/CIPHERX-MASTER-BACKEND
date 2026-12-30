"""CIPHERX OMNISHIELD enterprise control-plane API.

This module deliberately provides governance, inventory, planning and evidence
workflows only. It does not run scans, exploit targets, execute shell commands,
or take action on third-party accounts/devices.
"""
import json
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text

from main import engine, authorize, audit, now

router = APIRouter(prefix="/v1/omni", tags=["OMNISHIELD"])

AGENT_ROLES = [
    "Master Orchestrator", "Asset Inventory", "Security Posture",
    "Web Application Review", "API Security Review", "Cloud Configuration",
    "Identity & Access Review", "Network Exposure Review", "Fraud Triage",
    "Incident Response", "Evidence Verification", "Remediation Advisor",
    "Compliance Review", "Android Security", "Windows Security",
    "Linux Security", "Application Builder", "Quality Assurance",
    "Threat Intelligence", "Report Writer",
]

with engine.begin() as conn:
    conn.execute(text("""
      CREATE TABLE IF NOT EXISTS omni_assets (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, asset_type TEXT NOT NULL,
        identifier TEXT NOT NULL, owner TEXT NOT NULL, engagement_id TEXT,
        status TEXT NOT NULL, created_at TEXT NOT NULL
      )
    """))
    conn.execute(text("""
      CREATE TABLE IF NOT EXISTS omni_tasks (
        id TEXT PRIMARY KEY, task_type TEXT NOT NULL, objective TEXT NOT NULL,
        asset_id TEXT, engagement_id TEXT, status TEXT NOT NULL,
        plan TEXT NOT NULL, created_at TEXT NOT NULL
      )
    """))
    conn.execute(text("""
      CREATE TABLE IF NOT EXISTS omni_lessons (
        id TEXT PRIMARY KEY, source_task_id TEXT, lesson TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL
      )
    """))
    conn.execute(text("""
      CREATE TABLE IF NOT EXISTS omni_agents (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL
      )
    """))
    existing = conn.execute(text("SELECT COUNT(*) FROM omni_agents")).scalar_one()
    if existing == 0:
        for role in AGENT_ROLES:
            conn.execute(
                text("INSERT INTO omni_agents VALUES (:id,:name,:role,'standby',:created)"),
                {"id": str(uuid4()), "name": role, "role": role, "created": now()},
            )


def _authorize(authorization: Optional[str]) -> None:
    authorize(authorization)


def _approved_engagement(conn, engagement_id: str):
    row = conn.execute(
        text("SELECT id,approved,expires_at FROM engagements WHERE id=:id"),
        {"id": engagement_id},
    ).mappings().first()
    if not row:
        raise HTTPException(404, "Engagement not found")
    if row["approved"] != 1:
        raise HTTPException(403, "An approved engagement is required")
    try:
        expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(422, "Engagement expiry is invalid")
    if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
        raise HTTPException(403, "Engagement authorization is invalid or expired")
    return row


class AssetIn(BaseModel):
    label: str = Field(min_length=2, max_length=120)
    asset_type: str = Field(pattern="^(android|windows|linux|macos|server|web_app|api|cloud|network|iot|business_account)$")
    identifier: str = Field(min_length=3, max_length=500)
    owner: str = Field(min_length=2, max_length=160)
    engagement_id: Optional[str] = None


class TaskIn(BaseModel):
    task_type: str = Field(pattern="^(asset_inventory|security_review|fraud_triage|device_posture|incident_response|app_build_plan|compliance_review)$")
    objective: str = Field(min_length=5, max_length=1000)
    asset_id: Optional[str] = None
    engagement_id: Optional[str] = None


class LessonIn(BaseModel):
    source_task_id: Optional[str] = None
    lesson: str = Field(min_length=10, max_length=3000)


class AgentIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    role: str = Field(min_length=3, max_length=120)


@router.get("/status")
def omni_status(authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    with engine.connect() as conn:
        assets = conn.execute(text("SELECT COUNT(*) FROM omni_assets")).scalar_one()
        tasks = conn.execute(text("SELECT COUNT(*) FROM omni_tasks")).scalar_one()
        agents = conn.execute(text("SELECT COUNT(*) FROM omni_agents")).scalar_one()
        lessons = conn.execute(text("SELECT COUNT(*) FROM omni_lessons")).scalar_one()
        pending = conn.execute(text("SELECT COUNT(*) FROM omni_tasks WHERE status='queued_review'")).scalar_one()
    return {
        "product": "CIPHERX OMNISHIELD",
        "mode": "enterprise",
        "autonomy": "autonomous_planning_with_policy_gates",
        "assets": assets, "tasks": tasks, "agents": agents,
        "lessons_pending_review": lessons, "tasks_queued_for_review": pending,
        "execution_mode": "plan_only",
    }


@router.get("/assets")
def list_assets(authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id,label,asset_type,identifier,owner,engagement_id,status,created_at "
            "FROM omni_assets ORDER BY created_at DESC"
        )).mappings().all()
    return [dict(row) for row in rows]


@router.post("/assets")
def register_asset(data: AssetIn, authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    ident = str(uuid4())
    with engine.begin() as conn:
        if data.engagement_id:
            _approved_engagement(conn, data.engagement_id)
        conn.execute(text("""
          INSERT INTO omni_assets
          (id,label,asset_type,identifier,owner,engagement_id,status,created_at)
          VALUES (:id,:label,:kind,:identifier,:owner,:engagement,'registered',:created)
        """), {
            "id": ident, "label": data.label, "kind": data.asset_type,
            "identifier": data.identifier, "owner": data.owner,
            "engagement": data.engagement_id, "created": now(),
        })
        audit(conn, "omni.asset.registered", data.owner, ident)
    return {"id": ident, "status": "registered"}


@router.get("/agents")
def list_omni_agents(authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id,name,role,status,created_at FROM omni_agents ORDER BY name"
        )).mappings().all()
    return [dict(row) for row in rows]


@router.post("/agents")
def create_specialist(data: AgentIn, authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    ident = str(uuid4())
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO omni_agents VALUES (:id,:name,:role,'standby',:created)"),
                     {"id": ident, "name": data.name, "role": data.role, "created": now()})
        audit(conn, "omni.agent.registered", "operator", ident)
    return {"id": ident, "name": data.name, "role": data.role,
            "status": "standby", "note": "Role registered; no executable code or permissions are granted."}


@router.post("/tasks")
def create_task(data: TaskIn, authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    plan_only = {
        "asset_inventory": "Review the registered asset inventory and identify missing ownership or metadata.",
        "security_review": "Prepare a read-only security review checklist for the approved asset and engagement.",
        "fraud_triage": "Organize supplied indicators, preserve evidence, and prepare a human-review summary.",
        "device_posture": "Prepare a posture checklist for the registered device; no remote access is performed.",
        "incident_response": "Prepare a containment and evidence-preservation checklist for human approval.",
        "app_build_plan": "Draft an application implementation, test, and release plan; do not deploy changes.",
        "compliance_review": "Map supplied evidence to the requested control checklist; do not assert certification.",
    }
    ident = str(uuid4())
    with engine.begin() as conn:
        asset = None
        if data.asset_id:
            asset = conn.execute(
                text("SELECT id,engagement_id FROM omni_assets WHERE id=:id"),
                {"id": data.asset_id},
            ).mappings().first()
            if not asset:
                raise HTTPException(404, "Registered asset not found")
        if data.task_type == "security_review":
            if not data.engagement_id:
                raise HTTPException(400, "Security review requires an approved engagement")
            _approved_engagement(conn, data.engagement_id)
            if not asset or asset["engagement_id"] != data.engagement_id:
                raise HTTPException(403, "Asset must be registered under the same approved engagement")
        if data.task_type in ("device_posture", "fraud_triage", "incident_response") and not asset:
            raise HTTPException(400, "This task requires a registered asset or evidence source")
        plan = {
            "objective": data.objective,
            "recommended_steps": [plan_only[data.task_type]],
            "execution": "disabled",
            "approval_required_before_external_action": True,
        }
        conn.execute(text("""
          INSERT INTO omni_tasks
          (id,task_type,objective,asset_id,engagement_id,status,plan,created_at)
          VALUES (:id,:kind,:objective,:asset,:engagement,'queued_review',:plan,:created)
        """), {
            "id": ident, "kind": data.task_type, "objective": data.objective,
            "asset": data.asset_id, "engagement": data.engagement_id,
            "plan": json.dumps(plan), "created": now(),
        })
        audit(conn, "omni.task.planned", "master_orchestrator", ident)
    return {"id": ident, "status": "queued_review", "plan": plan,
            "execution_enabled": False}


@router.get("/tasks")
def list_tasks(authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id,task_type,objective,asset_id,engagement_id,status,plan,created_at "
            "FROM omni_tasks ORDER BY created_at DESC"
        )).mappings().all()
    result = []
    for row in rows:
        item = dict(row)
        item["plan"] = json.loads(item["plan"])
        result.append(item)
    return result


@router.post("/lessons")
def submit_lesson(data: LessonIn, authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    ident = str(uuid4())
    with engine.begin() as conn:
        if data.source_task_id:
            task = conn.execute(text("SELECT id FROM omni_tasks WHERE id=:id"),
                                {"id": data.source_task_id}).first()
            if not task:
                raise HTTPException(404, "Source task not found")
        conn.execute(text("INSERT INTO omni_lessons VALUES (:id,:task,:lesson,'pending_review',:created)"),
                     {"id": ident, "task": data.source_task_id,
                      "lesson": data.lesson, "created": now()})
        audit(conn, "omni.lesson.submitted", "operator", ident)
    return {"id": ident, "status": "pending_review",
            "note": "Lessons are stored for review and are not automatically applied to policies or models."}


@router.get("/lessons")
def list_lessons(authorization: Optional[str] = Header(default=None)):
    _authorize(authorization)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id,source_task_id,lesson,status,created_at FROM omni_lessons ORDER BY created_at DESC"
        )).mappings().all()
    return [dict(row) for row in rows]
