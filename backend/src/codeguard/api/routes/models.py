from fastapi import APIRouter, Depends

from ..dependencies import get_services
from ..schemas import ModelsResponse
from ..services import Services

router = APIRouter()


@router.get("/models", response_model=ModelsResponse, tags=["models"])
def list_models(svc: Services = Depends(get_services)):
    """Locally installed models. CodeGuard never downloads a model."""
    return svc.models.list()
