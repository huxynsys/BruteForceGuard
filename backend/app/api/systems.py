"""Admin-only management of protected systems (``/api/v1/systems``).

An admin registers a domain or system, receives its ingest token once, and
can rotate or revoke it.  Every change is appended to the security audit log
without the token.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import Principal, require_admin
from app.db.database import get_db
from app.models.audit_log import AuditAction, AuditResult
from app.schemas.protected_system import (
    ProtectedSystemCreate,
    ProtectedSystemResponse,
    ProtectedSystemWithToken,
)
from app.services import protected_system_service as svc
from app.services.audit_service import AuditService, client_ip

router = APIRouter(prefix="/api/v1/systems", tags=["systems"])


def _audit(db, request, principal, action, system, result=AuditResult.SUCCESS, **extra):
    AuditService(db).record(
        action=action,
        result=result,
        actor=principal.user,
        target_type="protected_system",
        target_id=str(system.id) if system is not None else None,
        source_ip=client_ip(request),
        detail={
            "name": getattr(system, "name", None),
            "domain": getattr(system, "domain", None),
            **extra,
        },
    )


def _get_or_404(db: Session, system_id: int):
    system = svc.get_system(db, system_id)
    if system is None:
        raise HTTPException(status_code=404, detail="System not found")
    return system


@router.get("/", response_model=list[ProtectedSystemResponse])
def list_systems(
    db: Session = Depends(get_db), _: Principal = Depends(require_admin)
):
    return svc.list_systems(db)


@router.post("/", response_model=ProtectedSystemWithToken, status_code=201)
def create_system(
    payload: ProtectedSystemCreate,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
):
    try:
        system, token = svc.create_system(
            db,
            name=payload.name,
            domain=payload.domain,
            service=payload.service,
            created_by=principal.user,
        )
    except svc.DomainNotAllowed as exc:
        AuditService(db).record(
            action=AuditAction.SYSTEM_CREATE,
            result=AuditResult.FAILURE,
            actor=principal.user,
            target_type="protected_system",
            source_ip=client_ip(request),
            detail={"domain": payload.domain, "reason": "domain not allowed"},
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except svc.DuplicateSystem as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    _audit(db, request, principal, AuditAction.SYSTEM_CREATE, system)
    return ProtectedSystemWithToken.model_validate(
        {**ProtectedSystemResponse.model_validate(system).model_dump(), "token": token}
    )


@router.post("/{system_id}/rotate", response_model=ProtectedSystemWithToken)
def rotate_system_token(
    system_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
):
    system = _get_or_404(db, system_id)
    token = svc.rotate_token(db, system)
    _audit(db, request, principal, AuditAction.SYSTEM_ROTATE, system)
    return ProtectedSystemWithToken.model_validate(
        {**ProtectedSystemResponse.model_validate(system).model_dump(), "token": token}
    )


@router.post("/{system_id}/revoke", response_model=ProtectedSystemResponse)
def revoke_system(
    system_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
):
    system = _get_or_404(db, system_id)
    svc.revoke(db, system)
    _audit(db, request, principal, AuditAction.SYSTEM_REVOKE, system)
    return system
