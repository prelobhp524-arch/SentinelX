from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.api.pagination import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    TOTAL_COUNT_HEADER,
)
from app.core.database import get_db
from app.models.alert import Alert
from app.services.websocket_events import emit_event, serialize_alert


router = APIRouter(prefix="/api/alerts", tags=["Security Alerts"])


class AlertStatusUpdate(BaseModel):
    status: str


@router.get("/")
def get_all_alerts(
    response: Response,
    skip: int = Query(
        default=0,
        ge=0,
        description="Number of alerts to skip."
    ),
    limit: int = Query(
        default=DEFAULT_PAGE_LIMIT,
        ge=1,
        le=MAX_PAGE_LIMIT,
        description="Maximum number of alerts to return."
    ),
    db: Session = Depends(get_db)
):
    base_query = db.query(Alert)

    response.headers[TOTAL_COUNT_HEADER] = str(base_query.count())

    return base_query.order_by(
        Alert.id.desc()
    ).offset(skip).limit(limit).all()


@router.get("/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found"
        )

    return alert


@router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    update: AlertStatusUpdate,
    db: Session = Depends(get_db)
):
    allowed_statuses = ["NEW", "ACKNOWLEDGED", "RESOLVED"]

    if update.status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Choose from: {allowed_statuses}"
        )

    alert = db.query(Alert).filter(Alert.id == alert_id).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found"
        )

    previous_status = alert.status

    alert.status = update.status

    db.commit()
    db.refresh(alert)

    if previous_status != alert.status:
        emit_event(
            "alert.updated",
            serialize_alert(alert),
            previous_status=previous_status
        )

    return {
        "message": "Alert status updated successfully",
        "data": alert
    }