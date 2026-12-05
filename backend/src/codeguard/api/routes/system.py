from fastapi import APIRouter, Depends

from ..dependencies import get_services
from ..schemas import SystemStatus
from ..services import Services

router = APIRouter()


@router.get("/system/status", response_model=SystemStatus, tags=["system"])
def system_status(svc: Services = Depends(get_services)):
    return svc.system.status()
