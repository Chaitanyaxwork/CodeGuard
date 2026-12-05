from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from ..dependencies import get_services
from ..schemas import ErrorResponse, FindingDetail, FindingPage
from ..services import ScanService, Services

router = APIRouter()
_ERRORS = {404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 422: {"model": ErrorResponse}}


@router.get("/scans/{scan_id}/findings", response_model=FindingPage, tags=["findings"], responses=_ERRORS)
def list_findings(scan_id: str,
                  severity: Optional[List[str]] = Query(None), category: Optional[List[str]] = Query(None),
                  source: Optional[List[str]] = Query(None), file: Optional[str] = Query(None, max_length=500),
                  min_confidence: Optional[float] = Query(None, ge=0, le=1), max_confidence: Optional[float] = Query(None, ge=0, le=1),
                  q: Optional[str] = Query(None, max_length=200, description="Search title, explanation, file and rule id"),
                  language: Optional[str] = Query(None, max_length=50), sort: str = Query("severity"),
                  page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                  svc: Services = Depends(get_services)):
    filters = ScanService.parse_filters(severity or [], category or [], source or [], file, min_confidence, max_confidence, q, page, page_size, language, sort)
    return svc.scans.findings(scan_id, filters)


@router.get("/findings/{finding_id}", response_model=FindingDetail, tags=["findings"], responses=_ERRORS)
def get_finding(finding_id: str, svc: Services = Depends(get_services)):
    return svc.scans.finding(finding_id)
