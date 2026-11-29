from datetime import datetime

import pytest

from fastapi import Response
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.middleware.cors import CORSMiddleware

from app.api.alerts import get_all_alerts
from app.api.pagination import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    TOTAL_COUNT_HEADER,
)
from app.api.traffic import get_all_traffic
from app.core.database import Base
from app.main import app
from app.models.alert import Alert
from app.models.traffic import Traffic


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    session = TestingSession()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def add_traffic_records(db, count, timestamp=None):
    records = []

    for index in range(count):
        record = Traffic(
            source_ip=f"10.0.0.{index % 250 + 1}",
            destination_ip="192.168.1.1",
            protocol="TCP",
            source_port=50000,
            destination_port=443,
            packet_size=1200,
            status="normal",
            direction="INBOUND",
        )

        if timestamp is not None:
            record.timestamp = timestamp

        records.append(record)

    db.add_all(records)
    db.commit()

    return records


def add_alert_records(db, count):
    records = []

    for index in range(count):
        record = Alert(
            source_ip=f"10.0.0.{index % 250 + 1}",
            alert_type="port_scan",
            severity="HIGH",
            description="Suspicious activity detected.",
            status="NEW",
        )

        records.append(record)

    db.add_all(records)
    db.commit()

    return records


def test_traffic_default_pagination_and_total_header(db):
    add_traffic_records(db, 150)

    response = Response()
    items = get_all_traffic(
        response=response,
        skip=0,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert isinstance(items, list)
    assert len(items) == DEFAULT_PAGE_LIMIT
    assert response.headers[TOTAL_COUNT_HEADER] == "150"
    assert [item.id for item in items] == list(range(150, 50, -1))


def test_traffic_custom_skip_and_limit(db):
    add_traffic_records(db, 150)

    response = Response()
    items = get_all_traffic(
        response=response,
        skip=100,
        limit=20,
        db=db
    )

    assert len(items) == 20
    assert response.headers[TOTAL_COUNT_HEADER] == "150"
    assert [item.id for item in items] == list(range(50, 30, -1))


def test_traffic_empty_and_skip_beyond_total(db):
    response = Response()
    items = get_all_traffic(
        response=response,
        skip=0,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert items == []
    assert response.headers[TOTAL_COUNT_HEADER] == "0"

    add_traffic_records(db, 5)

    response = Response()
    items = get_all_traffic(
        response=response,
        skip=10,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert items == []
    assert response.headers[TOTAL_COUNT_HEADER] == "5"


def test_traffic_ordering_is_stable_for_equal_timestamps(db):
    add_traffic_records(db, 3, timestamp=datetime(2026, 1, 1))

    response = Response()
    items = get_all_traffic(
        response=response,
        skip=0,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert [item.id for item in items] == [3, 2, 1]


def test_alerts_default_pagination_and_total_header(db):
    add_alert_records(db, 250)

    response = Response()
    items = get_all_alerts(
        response=response,
        skip=0,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert isinstance(items, list)
    assert len(items) == DEFAULT_PAGE_LIMIT
    assert response.headers[TOTAL_COUNT_HEADER] == "250"
    assert [item.id for item in items] == list(range(250, 150, -1))


def test_alerts_custom_skip_and_limit(db):
    add_alert_records(db, 250)

    response = Response()
    items = get_all_alerts(
        response=response,
        skip=200,
        limit=20,
        db=db
    )

    assert len(items) == 20
    assert response.headers[TOTAL_COUNT_HEADER] == "250"
    assert [item.id for item in items] == list(range(50, 30, -1))


def test_alerts_empty_and_skip_beyond_total(db):
    response = Response()
    items = get_all_alerts(
        response=response,
        skip=0,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert items == []
    assert response.headers[TOTAL_COUNT_HEADER] == "0"

    add_alert_records(db, 5)

    response = Response()
    items = get_all_alerts(
        response=response,
        skip=10,
        limit=DEFAULT_PAGE_LIMIT,
        db=db
    )

    assert items == []
    assert response.headers[TOTAL_COUNT_HEADER] == "5"


@pytest.mark.parametrize(
    "path",
    ["/api/traffic/", "/api/alerts/"]
)
def test_pagination_query_constraints(path):
    schema = app.openapi()
    parameters = {
        parameter["name"]: parameter
        for parameter in schema["paths"][path]["get"]["parameters"]
    }

    skip_schema = parameters["skip"]["schema"]
    limit_schema = parameters["limit"]["schema"]

    assert parameters["skip"]["in"] == "query"
    assert parameters["limit"]["in"] == "query"

    assert skip_schema["default"] == 0
    assert skip_schema["minimum"] == 0

    assert limit_schema["default"] == DEFAULT_PAGE_LIMIT
    assert limit_schema["minimum"] == 1
    assert limit_schema["maximum"] == MAX_PAGE_LIMIT


def test_cors_exposes_total_count_header():
    cors_middleware = next(
        middleware
        for middleware in app.user_middleware
        if middleware.cls is CORSMiddleware
    )

    assert TOTAL_COUNT_HEADER in cors_middleware.kwargs["expose_headers"]
