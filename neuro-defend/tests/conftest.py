import os, tempfile, pytest
from fastapi.testclient import TestClient

@pytest.fixture
def client(tmp_path,monkeypatch):
    dbfile=tmp_path/'test.db'; monkeypatch.setenv('DATABASE_URL',f'sqlite:///{dbfile}')
    # Reload database-dependent modules for isolated test database.
    import importlib, app.db, app.models, app.engine, app.main
    importlib.reload(app.db); importlib.reload(app.models); importlib.reload(app.engine); importlib.reload(app.main)
    with TestClient(app.main.app) as c: yield c
