from typing import Any, Dict

from fastapi import APIRouter, Body, Depends

from ..dependencies import get_services
from ..schemas import ErrorResponse, SettingsOut
from ..services import Services

router = APIRouter()


@router.get("/settings", response_model=SettingsOut, tags=["settings"])
def get_settings(svc: Services = Depends(get_services)):
    """Safe application settings. Bind address, authorised roots, model endpoint and CORS origins are fixed at launch."""
    return svc.app_settings.get()


@router.patch("/settings", response_model=SettingsOut, tags=["settings"], responses={422: {"model": ErrorResponse}})
def update_settings(values: Dict[str, Any] = Body(...), svc: Services = Depends(get_services)):
    """Update supported settings only (see ``supported_updates``); anything else is rejected with 422."""
    return svc.app_settings.update(values)
