import pytest
from fastapi.testclient import TestClient
from aegis_backend.main import app

client = TestClient(app)

def test_storage_stats_endpoint():
    res = client.get("/api/system/storage-stats")
    assert res.status_code == 200
    data = res.json()
    assert "database_size_bytes" in data
    assert "total_incidents" in data
    assert "total_security_findings" in data

def test_retention_purge_dry_run():
    res = client.post("/api/system/retention/purge", json={
        "policy": "30d",
        "dry_run": True,
        "target_scope": "all"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["policy"] == "30d"
    assert data["dry_run"] is True
    assert "purged_incidents" in data
    assert "purged_findings" in data

def test_retention_purge_invalid_policy():
    res = client.post("/api/system/retention/purge", json={
        "policy": "invalid_policy",
        "dry_run": True
    })
    assert res.status_code == 400

def test_patch_finding_status():
    # Fetch a finding first
    f_res = client.get("/api/findings")
    assert f_res.status_code == 200
    findings = f_res.json()
    if findings:
        fid = findings[0]["id"]
        patch_res = client.patch(f"/api/findings/{fid}/status", json={
            "status": "resolved",
            "note": "Manually verified and resolved by secops."
        })
        assert patch_res.status_code == 200
        updated = patch_res.json()
        assert updated["status"] == "resolved"
        assert updated["resolution_notes"] == "Manually verified and resolved by secops."
