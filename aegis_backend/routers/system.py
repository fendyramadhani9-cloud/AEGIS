"""
System Status Endpoint for AEGIS Backend.
Retrieves backend components status from system_status table.
"""

from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, status
from aegis_backend.schemas import (
    SystemStatusResponse,
    ErrorResponse,
    DatabaseStorageStatsResponse,
    PurgeDataRequest,
    PurgeDataResponse,
)
from aegis_backend.repository import BaseAegisRepository, get_repository
from aegis_backend.tenancy import AuthUser, get_request_user, get_scoped_repository
from aegis_backend.incident_service import op_store

router = APIRouter(prefix="/api/system", tags=["System"])


@router.get(
    "/status",
    response_model=SystemStatusResponse,
    responses={500: {"model": ErrorResponse}},
    summary="Get System Component Health Status",
)
def get_system_status(repo: BaseAegisRepository = Depends(get_scoped_repository)):
    """Retrieves operational status for Collector, Rules Engine, and AI Provider."""
    try:
        row = repo.get_system_status()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="System status record not found in database.",
            )
        return SystemStatusResponse.model_validate(row)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to query system status: {type(e).__name__}",
        )


@router.get(
    "/storage-stats",
    response_model=DatabaseStorageStatsResponse,
    summary="Get Database Storage Footprint and Retention Statistics",
)
def get_storage_stats(repo: BaseAegisRepository = Depends(get_scoped_repository)):
    """Returns database size, record counts, and age ranges."""
    stats = repo.get_database_storage_stats()
    stats["total_audit_logs"] = len(op_store.audit_logs)
    return DatabaseStorageStatsResponse.model_validate(stats)


@router.post(
    "/retention/purge",
    response_model=PurgeDataResponse,
    summary="Purge Historical Data (S3-style Lifecycle / Data Retention)",
)
def purge_historical_data(
    payload: PurgeDataRequest,
    repo: BaseAegisRepository = Depends(get_scoped_repository),
    user: AuthUser = Depends(get_request_user),
):
    """
    Purges historical incidents and security findings older than the requested retention window.
    Supported policies: '7d', '30d', '90d', '365d', or 'custom' with custom_cutoff_date.
    """
    now = datetime.now(timezone.utc)
    if payload.policy == "7d":
        cutoff = now - timedelta(days=7)
    elif payload.policy == "30d":
        cutoff = now - timedelta(days=30)
    elif payload.policy == "90d":
        cutoff = now - timedelta(days=90)
    elif payload.policy == "365d":
        cutoff = now - timedelta(days=365)
    elif payload.policy == "custom":
        if not payload.custom_cutoff_date:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Policy 'custom' requires 'custom_cutoff_date' (ISO format).",
            )
        try:
            cutoff = datetime.fromisoformat(payload.custom_cutoff_date.replace("Z", "+00:00"))
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid ISO format for custom_cutoff_date: {payload.custom_cutoff_date}",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown retention policy '{payload.policy}'. Allowed: 7d, 30d, 90d, 365d, custom.",
        )

    cutoff_iso = cutoff.isoformat()
    result = repo.purge_retained_data(
        cutoff_iso=cutoff_iso,
        target_scope=payload.target_scope,
        dry_run=payload.dry_run,
    )

    # In-memory audit log purge if applicable
    purged_audits = 0
    if not payload.dry_run and payload.target_scope in ("all", "audit_logs"):
        initial_audits = len(op_store.audit_logs)
        op_store.audit_logs = [a for a in op_store.audit_logs if a.ts >= cutoff_iso]
        purged_audits = initial_audits - len(op_store.audit_logs)

    # Record audit log entry for this lifecycle retention purge action
    if not payload.dry_run:
        op_store.record_audit(
            actor=user.username if user and user.username else "ops-admin",
            action="retention_purge",
            target_type="system",
            target_id="storage",
            summary=f"Executed data retention purge ({payload.policy}, scope={payload.target_scope}): deleted {result['purged_incidents']} incidents, {result['purged_findings']} findings",
            details={
                "policy": payload.policy,
                "cutoff_date": cutoff_iso,
                "target_scope": payload.target_scope,
                "purged_incidents": result["purged_incidents"],
                "purged_findings": result["purged_findings"],
                "vacuumed": result["vacuumed"],
            },
        )

    return PurgeDataResponse(
        policy=payload.policy,
        cutoff_date=cutoff_iso,
        target_scope=payload.target_scope,
        dry_run=payload.dry_run,
        purged_incidents=result["purged_incidents"],
        purged_alerts=result["purged_alerts"],
        purged_findings=result["purged_findings"],
        purged_runs=result["purged_runs"],
        purged_audit_logs=purged_audits,
        vacuumed=result["vacuumed"],
        database_size_bytes_before=result["database_size_bytes_before"],
        database_size_bytes_after=result["database_size_bytes_after"],
    )

