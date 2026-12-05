from fastapi import APIRouter, Depends, Query, Response

from ..dependencies import get_services
from ..schemas import ErrorResponse
from ..services import Services

router = APIRouter()


@router.get("/scans/{scan_id}/report", tags=["reports"], responses={200: {"content": {"application/json": {}, "text/markdown": {}, "application/sarif+json": {}}},
                                                                    404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 422: {"model": ErrorResponse}})
def download_report(scan_id: str, fmt: str = Query("json", alias="format", description="json | markdown | sarif"),
                    svc: Services = Depends(get_services)):
    """A downloadable report (secrets redacted, paths relative to the scan root)."""
    body, content_type, filename = svc.reports.render(scan_id, fmt)
    return Response(content=body, media_type=content_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})
