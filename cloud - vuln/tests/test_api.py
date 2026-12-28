"""
API Tests
=========
The real FastAPI app on an in-memory SQLite database. Trivy is not started.
"""

import io
import tarfile
from pathlib import Path
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import StaticPool

from app import database
from app.database import Base
from app.main import app
from app.models import ScanAuditLog, ScanStatus, VulnerabilityScan
from app.routes import upload


@compiles(JSONB, "sqlite")
def _jsonb_on_sqlite(element, compiler, **kw):
    """SQLite has no JSONB type."""
    return "JSON"


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture(autouse=True)
async def session_factory(monkeypatch):
    """A new empty database for each test."""
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "_async_session_factory", factory)
    yield factory
    await engine.dispose()


@pytest.fixture
async def client():
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def add_scan(session_factory):
    async def _add(**values) -> VulnerabilityScan:
        scan = VulnerabilityScan(**{"image_name": "alpine", "image_tag": "3.10", **values})
        async with session_factory() as session:
            session.add(scan)
            await session.commit()
        return scan
    return _add


@pytest.fixture
def uploads(monkeypatch, tmp_path):
    """Uploads go to a test folder and the Trivy job is only recorded."""
    jobs = []

    async def fake_job(**kwargs):
        jobs.append(kwargs)

    folder = tmp_path / "uploads"
    folder.mkdir()
    monkeypatch.setattr(upload, "UPLOAD_DIR", folder)
    monkeypatch.setattr(upload, "process_uploaded_scan", fake_job)
    return folder, jobs


def tar_bytes() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("manifest.json")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"[]"))
    return buffer.getvalue()


# =============================================================================
# HEALTH AND HEADERS
# =============================================================================

async def test_health_check(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert "X-Request-ID" in response.headers


async def test_cors_allows_only_the_configured_origins(client):
    allowed = await client.get("/health", headers={"Origin": "http://localhost:3000"})
    other = await client.get("/health", headers={"Origin": "http://evil.example"})
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "access-control-allow-origin" not in other.headers


# =============================================================================
# SCAN SUBMISSION
# =============================================================================

async def test_submit_scan(client):
    response = await client.post(
        "/api/v1/scan", json={"image_name": "library/nginx", "image_tag": "1.25-alpine"}
    )
    assert response.status_code == 202
    assert response.json()["status"] == "pending"
    assert response.json()["image_name"] == "library/nginx"


async def test_same_image_can_be_scanned_twice(client):
    body = {"image_name": "nginx"}
    first = await client.post("/api/v1/scan", json=body)
    second = await client.post("/api/v1/scan", json=body)
    assert first.json()["id"] != second.json()["id"]


@pytest.mark.parametrize("body", [
    {"image_name": ""},
    {"image_name": "--input=/etc/passwd"},
    {"image_name": "-h"},
    {"image_name": "nginx --debug"},
    {"image_name": "nginx;id"},
    {"image_name": "INVALID--IMAGE"},
    {"image_name": "nginx", "image_tag": "--debug"},
    {"image_name": "nginx", "image_tag": "a b"},
    {"image_name": "nginx", "registry": "--config=/tmp"},
    {"image_name": "nginx", "registry": "a b"},
])
async def test_wrong_image_reference_is_refused(client, body):
    response = await client.post("/api/v1/scan", json=body)
    assert response.status_code == 422
    assert (await client.get("/api/v1/scans")).json()["total"] == 0


@pytest.mark.parametrize("registry", ["ghcr.io", "localhost:5000", "registry"])
async def test_registry_with_and_without_port(client, registry):
    response = await client.post(
        "/api/v1/scan", json={"image_name": "team/app", "registry": registry}
    )
    assert response.status_code == 202


# =============================================================================
# READ, FILTER, DELETE
# =============================================================================

async def test_list_scans_pages(client, add_scan):
    for i in range(5):
        await add_scan(image_name=f"image{i}")
    data = (await client.get("/api/v1/scans?page=2&page_size=3")).json()
    assert (data["total"], data["pages"], len(data["items"])) == (5, 2, 2)


async def test_list_scans_filters(client, add_scan):
    await add_scan(image_name="nginx", status=ScanStatus.completed)
    await add_scan(image_name="redis", status=ScanStatus.failed)
    by_status = (await client.get("/api/v1/scans?status=failed")).json()
    by_name = (await client.get("/api/v1/scans?image_name=ngi")).json()
    assert [s["image_name"] for s in by_status["items"]] == ["redis"]
    assert [s["image_name"] for s in by_name["items"]] == ["nginx"]


async def test_unknown_status_filter_is_refused(client):
    assert (await client.get("/api/v1/scans?status=nope")).status_code == 422


async def test_get_scan(client, add_scan):
    scan = await add_scan(raw_report={"Results": []}, risk_score=150)
    data = (await client.get(f"/api/v1/scans/{scan.id}")).json()
    assert data["risk_score"] == 150
    assert data["raw_report"] == {"Results": []}


@pytest.mark.parametrize("method", ["GET", "DELETE"])
async def test_missing_and_wrong_scan_id(client, method):
    assert (await client.request(method, f"/api/v1/scans/{uuid4()}")).status_code == 404
    assert (await client.request(method, "/api/v1/scans/not-an-id")).status_code == 422


async def test_delete_scan_and_its_audit_log(client, add_scan, session_factory):
    scan = await add_scan()
    async with session_factory() as session:
        session.add(ScanAuditLog(scan_id=scan.id, new_status=ScanStatus.pending))
        await session.commit()

    assert (await client.delete(f"/api/v1/scans/{scan.id}")).status_code == 200
    assert (await client.get(f"/api/v1/scans/{scan.id}")).status_code == 404
    async with session_factory() as session:
        assert await session.scalar(select(func.count(ScanAuditLog.id))) == 0


async def test_dashboard_stats(client, add_scan):
    done = ScanStatus.completed
    await add_scan(status=done, is_compliant=True)
    await add_scan(
        status=done, critical_count=1, total_vulnerabilities=4, fixable_count=1, risk_score=100
    )
    await add_scan(status=ScanStatus.failed)
    await add_scan(status=ScanStatus.pending)

    data = (await client.get("/api/v1/dashboard/stats")).json()
    assert data["total_scans"] == 4
    assert data["completed_scans"] == 2
    assert data["failed_scans"] == 1
    assert data["active_scans"] == 1
    assert data["compliant_count"] == 1
    assert data["non_compliant_count"] == 1
    assert data["critical_count"] == 1
    assert data["fixable_percentage"] == 25.0


# =============================================================================
# UPLOAD
# =============================================================================

async def test_upload_is_not_left_for_the_worker(client, uploads):
    folder, jobs = uploads
    response = await client.post(
        "/api/v1/scan/upload", files={"file": ("app.tar", tar_bytes())}
    )
    assert response.status_code == 202
    # The worker takes every "pending" scan and would fail to pull this one
    assert (await client.get("/api/v1/scans?status=pending")).json()["total"] == 0
    assert Path(jobs[0]["file_path"]).read_bytes() == tar_bytes()


@pytest.mark.parametrize("name", ["../../escape.tar", "/tmp/escape.tar", "..\\escape.tar", "--x.tar"])
async def test_upload_file_name_does_not_choose_the_path(client, uploads, name):
    folder, jobs = uploads
    await client.post("/api/v1/scan/upload", files={"file": (name, tar_bytes())})
    saved = Path(jobs[0]["file_path"])
    assert saved.name == "image.tar"
    assert saved.parent.parent == folder


@pytest.mark.parametrize("name, content, kind", [
    ("app.zip", b"x", "tarball"),
    ("app.tar", b"not a tar file", "tarball"),
    ("app.tar", b"", "tarball"),
    ("app.tar", b"x", "other"),
    ("notes.txt", b"FROM alpine", "dockerfile"),
])
async def test_wrong_upload_is_refused_and_removed(client, uploads, name, content, kind):
    folder, jobs = uploads
    response = await client.post(
        "/api/v1/scan/upload", files={"file": (name, content)}, data={"type": kind}
    )
    assert response.status_code == 400
    assert jobs == []
    assert list(folder.iterdir()) == []


async def test_too_large_upload_is_refused_and_removed(client, uploads, monkeypatch):
    folder, jobs = uploads
    monkeypatch.setattr(upload, "MAX_DOCKERFILE_SIZE", 10)
    response = await client.post(
        "/api/v1/scan/upload",
        files={"file": ("Dockerfile", b"FROM alpine:3.10")},
        data={"type": "dockerfile"},
    )
    assert response.status_code == 413
    assert list(folder.iterdir()) == []
