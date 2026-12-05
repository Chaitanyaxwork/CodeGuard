from typing import Optional

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse

from ..contract import API_PREFIX
from ..dependencies import get_services
from ..schemas import (ErrorResponse, EventsPoll, HistoryCleared, ScanCreateRequest, ScanCreated, ScanList, ScanOut)
from ..services import Services

router = APIRouter()
_ERRORS = {404: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 422: {"model": ErrorResponse}}


@router.post("/scans", status_code=202, response_model=ScanCreated, tags=["scans"], responses=_ERRORS)
def create_scan(body: ScanCreateRequest, response: Response, svc: Services = Depends(get_services)):
    created = svc.scans.create(body.model_dump(exclude_unset=True))
    response.headers["Location"] = f"{API_PREFIX}/scans/{created['scan_id']}"
    return created


@router.get("/scans", response_model=ScanList, tags=["scans"])
def list_scans(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), svc: Services = Depends(get_services)):
    return svc.scans.list(limit, offset)


@router.delete("/scans", response_model=HistoryCleared, tags=["scans"])
def clear_history(svc: Services = Depends(get_services)):
    """Delete all FINISHED scans from local history (running scans are kept)."""
    return svc.scans.clear_history()


@router.get("/scans/{scan_id}", response_model=ScanOut, tags=["scans"], responses=_ERRORS)
def get_scan(scan_id: str, svc: Services = Depends(get_services)):
    return svc.scans.get(scan_id)


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut, tags=["scans"], responses=_ERRORS)
def cancel_scan(scan_id: str, svc: Services = Depends(get_services)):
    """Cooperative cancellation: takes effect at the next file/chunk boundary."""
    return svc.scans.cancel(scan_id)


@router.delete("/scans/{scan_id}", status_code=204, tags=["scans"], responses=_ERRORS)
def delete_scan(scan_id: str, svc: Services = Depends(get_services)):
    svc.scans.delete(scan_id)
    return Response(status_code=204)


@router.get("/scans/{scan_id}/events", tags=["scans"], responses={200: {"content": {"text/event-stream": {}}}, 404: {"model": ErrorResponse}})
def scan_events(scan_id: str, request: Request, after: int = Query(0, ge=0),
                last_event_id: Optional[str] = Header(None, alias="Last-Event-ID"), svc: Services = Depends(get_services)):
    """Server-Sent Events. Resume with the Last-Event-ID header (or ?after=<seq>)."""
    seq = after
    if last_event_id and last_event_id.strip().isdigit():
        seq = max(seq, int(last_event_id.strip()))
    svc.scans.get(scan_id)  # 404 as a normal JSON error before the stream starts
    return StreamingResponse(svc.scans.stream_events(scan_id, seq, heartbeat=10.0), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.get("/scans/{scan_id}/events/poll", response_model=EventsPoll, tags=["scans"], responses=_ERRORS)
def poll_events(scan_id: str, after: int = Query(0, ge=0), svc: Services = Depends(get_services)):
    """Polling fallback for clients that cannot use SSE."""
    return svc.scans.poll_events(scan_id, after)
