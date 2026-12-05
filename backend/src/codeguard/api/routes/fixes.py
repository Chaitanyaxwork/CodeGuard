from fastapi import APIRouter, Depends

from ..dependencies import get_services
from ..schemas import ErrorResponse, FixApplied, FixApplyRequest, FixPreview, FixPreviewRequest
from ..services import Services

router = APIRouter()
_ERRORS = {403: {"model": ErrorResponse}, 404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 422: {"model": ErrorResponse}}


@router.post("/fixes/preview", response_model=FixPreview, tags=["fixes"], responses=_ERRORS)
def preview_fix(body: FixPreviewRequest, svc: Services = Depends(get_services)):
    """Validate a suggested patch and return a diff. NEVER modifies any file."""
    return svc.fixes.preview(body.scan_id, body.finding_id)


@router.post("/fixes/apply", response_model=FixApplied, tags=["fixes"], responses=_ERRORS)
def apply_fix(body: FixApplyRequest, svc: Services = Depends(get_services)):
    """Apply a previously previewed plan. Requires ``"confirm": true``; plans are single-use and expire."""
    return svc.fixes.apply(body.plan_id, body.confirm)
