"""
Upload endpoint for Docker image tarballs and Dockerfiles
"""

import asyncio
import json
import logging
import os
import shutil
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, UploadFile, File, Form, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.database import get_db_session
from app.models import VulnerabilityScan, ScanStatus
from app.worker import WorkerConfig, calculate_risk_metrics

logger = logging.getLogger(__name__)

router = APIRouter()

# Max file sizes
MAX_TARBALL_SIZE = 2 * 1024 * 1024 * 1024  # 2GB
MAX_DOCKERFILE_SIZE = 1 * 1024 * 1024  # 1MB

# Upload directory
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "/tmp/vulnscan_uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


@router.post("/scan/upload")
async def upload_and_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    type: str = Form("tarball"),  # 'tarball' or 'dockerfile'
):
    """
    Upload a Docker image tarball or Dockerfile for scanning.
    
    - **tarball**: A .tar or .tar.gz file created with `docker save`
    - **dockerfile**: A Dockerfile to check for misconfigurations (it is not built)
    """
    
    # Validate file type
    filename = file.filename.lower() if file.filename else ""
    
    if type == "tarball":
        if not any(filename.endswith(ext) for ext in ['.tar', '.tar.gz', '.tgz']):
            raise HTTPException(
                status_code=400, 
                detail="Invalid file type. Expected .tar, .tar.gz, or .tgz"
            )
        max_size = MAX_TARBALL_SIZE
    elif type == "dockerfile":
        if not (filename == "dockerfile" or filename.endswith(".dockerfile")):
            raise HTTPException(
                status_code=400,
                detail="Invalid file type. Expected Dockerfile or .dockerfile"
            )
        max_size = MAX_DOCKERFILE_SIZE
    else:
        raise HTTPException(status_code=400, detail="Invalid upload type")
    
    # Create unique upload directory
    upload_id = str(uuid.uuid4())
    upload_path = UPLOAD_DIR / upload_id
    upload_path.mkdir(parents=True, exist_ok=True)
    
    try:
        # Save uploaded file
        # The name on disk is fixed: a client file name such as "../../x.tar"
        # must not decide where the file is written
        file_path = upload_path / ("Dockerfile" if type == "dockerfile" else "image.tar")
        
        # Stream file to disk with size check
        total_size = 0
        with open(file_path, "wb") as f:
            while chunk := await file.read(1024 * 1024):  # 1MB chunks
                total_size += len(chunk)
                if total_size > max_size:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File too large. Maximum size: {max_size // (1024*1024)}MB"
                    )
                f.write(chunk)
        
        if total_size == 0:
            raise HTTPException(status_code=400, detail="The file is empty")
        if type == "tarball" and not tarfile.is_tarfile(file_path):
            raise HTTPException(status_code=400, detail="The file is not a valid tar archive")
        
        # Generate image name from upload
        if type == "tarball":
            image_name = f"upload-{upload_id[:8]}"
            image_tag = "latest"
        else:
            image_name = f"dockerfile-{upload_id[:8]}"
            image_tag = "build"
        
        # Create scan record
        async with get_db_session() as session:
            scan = VulnerabilityScan(
                image_name=image_name,
                image_tag=image_tag,
                registry="local",
                # Not "pending": the worker polls pending scans and would try
                # to pull this image from a registry
                status=ScanStatus.scanning,
                started_at=datetime.now(timezone.utc),
            )
            session.add(scan)
            await session.commit()
            await session.refresh(scan)
            scan_id = scan.id
        
        # Queue background scan
        background_tasks.add_task(
            process_uploaded_scan,
            scan_id=str(scan_id),
            upload_path=str(upload_path),
            file_path=str(file_path),
            upload_type=type,
        )
        
        return JSONResponse(
            status_code=202,
            content={
                "id": str(scan_id),
                "image_name": image_name,
                "image_tag": image_tag,
                "status": "scanning",
                "message": "Upload received. Scan started.",
            }
        )
        
    except Exception:
        # Clean up on error
        shutil.rmtree(upload_path, ignore_errors=True)
        raise


async def process_uploaded_scan(
    scan_id: str,
    upload_path: str,
    file_path: str,
    upload_type: str,
):
    """Background task to process uploaded image scan."""
    config = WorkerConfig()
    scan_id = uuid.UUID(scan_id)
    upload_path = Path(upload_path)
    file_path = Path(file_path)
    
    try:
        output_file = upload_path / "trivy_result.json"
        
        if upload_type == "tarball":
            # Scan tarball directly
            cmd = [
                config.trivy_binary, "image",
                "--quiet",
                "--input", str(file_path),
                "--format", "json",
                "--output", str(output_file),
                "--timeout", f"{config.trivy_timeout}s",
                "--scanners", "vuln",
                "--cache-dir", config.trivy_cache_dir,
            ]
        else:
            # A Dockerfile is checked as configuration, it is never built
            cmd = [
                config.trivy_binary, "config",
                "--quiet",
                str(file_path),
                "--format", "json",
                "--output", str(output_file),
                "--timeout", f"{config.trivy_timeout}s",
                "--cache-dir", config.trivy_cache_dir,
            ]
        
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        
        stdout, stderr = await process.communicate()
        
        # Parse results
        async with get_db_session() as session:
            result = await session.execute(
                select(VulnerabilityScan).where(VulnerabilityScan.id == scan_id)
            )
            scan = result.scalar_one_or_none()
            if not scan:
                return
            
            if process.returncode == 0 and output_file.exists():
                with open(output_file) as f:
                    raw_report = json.load(f)
                
                scan.raw_report = raw_report
                scan.status = ScanStatus.parsing
                await session.commit()
                
                # Same counting and rules as the worker
                metrics = calculate_risk_metrics(raw_report, config)
                scan.critical_count = metrics.critical_count
                scan.high_count = metrics.high_count
                scan.medium_count = metrics.medium_count
                scan.low_count = metrics.low_count
                scan.unknown_count = metrics.unknown_count
                scan.total_vulnerabilities = metrics.total_vulnerabilities
                scan.fixable_count = metrics.fixable_count
                scan.unfixable_count = metrics.unfixable_count
                scan.risk_score = metrics.risk_score
                scan.max_cvss_score = metrics.max_cvss_score
                scan.avg_cvss_score = metrics.avg_cvss_score
                scan.is_compliant = metrics.is_compliant
                scan.compliance_status = metrics.compliance_status
                scan.trivy_version = raw_report.get("Trivy", {}).get("Version")
                scan.status = ScanStatus.completed
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_duration = (scan.completed_at - scan.started_at).total_seconds()
                
                await session.commit()
            else:
                scan.status = ScanStatus.failed
                scan.error_code = "TRIVY_ERROR"
                scan.error_message = (
                    stderr.decode(errors="replace").strip() or "Scan failed - no output"
                )
                scan.completed_at = datetime.now(timezone.utc)
                await session.commit()
                
    except Exception as e:
        logger.exception(f"Upload scan {scan_id} failed")
        async with get_db_session() as session:
            result = await session.execute(
                select(VulnerabilityScan).where(VulnerabilityScan.id == scan_id)
            )
            scan = result.scalar_one_or_none()
            if scan:
                scan.status = ScanStatus.failed
                scan.error_message = str(e)
                await session.commit()
    
    finally:
        # Clean up upload directory
        shutil.rmtree(upload_path, ignore_errors=True)
