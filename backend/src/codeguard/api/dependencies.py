from fastapi import Request

from .services import Services


def get_services(request: Request) -> Services:
    """The single Services instance created by create_app()."""
    return request.app.state.services
