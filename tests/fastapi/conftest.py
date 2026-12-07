from typing import Generator

import pytest
from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.testclient import TestClient

from cross_auth._context import AccountsStorage, SecondaryStorage
from cross_auth._storage import SessionStorage
from cross_auth.router import AuthRouter

from ..conftest import LEGACY_PASSWORD_SERVER


@pytest.fixture
def test_app(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: SessionStorage,
) -> FastAPI:
    app = FastAPI()

    router = AuthRouter(
        providers=[],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        get_user_from_request=lambda _: None,
        # The token endpoint tests cover the deprecated password grant too.
        oauth_server=LEGACY_PASSWORD_SERVER,
    )

    app.include_router(router)

    def custom_openapi():
        openapi_schema = get_openapi(
            title="FastAPI",
            version="1.0.0",
            routes=app.routes,
        )
        new_schemas = openapi_schema["components"]["schemas"]
        new_schemas.update(router.extra_schemas)

        openapi_schema["components"]["schemas"] = new_schemas

        return openapi_schema

    app.openapi = custom_openapi  # ty: ignore[invalid-assignment]  # FastAPI types openapi as a method; the test swaps in a schema builder

    return app


@pytest.fixture
def client(test_app: FastAPI) -> Generator[TestClient, None, None]:
    with TestClient(test_app) as c:
        yield c
