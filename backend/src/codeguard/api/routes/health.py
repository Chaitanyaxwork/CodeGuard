from fastapi import APIRouter, Depends

from ..dependencies import get_services
from ..schemas import ErrorResponse, HealthResponse, SessionResponse
from ..services import Services

router = APIRouter()


@router.get("/health", response_model=HealthResponse, tags=["health"])
def health(svc: Services = Depends(get_services)):
    """Liveness and readiness. No authentication needed (read-only)."""
    return svc.health()


@router.post("/session/bootstrap", response_model=SessionResponse, tags=["session"],
             responses={403: {"model": ErrorResponse}})
def bootstrap_session(svc: Services = Depends(get_services)):
    """Issue a short-lived per-launch token for mutating calls. Needs the X-CodeGuard-Client header (middleware)."""
    return svc.bootstrap_session()
