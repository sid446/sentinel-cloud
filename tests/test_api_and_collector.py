import json
import threading
import urllib.error
import urllib.request

import pytest

from cloudsentinel import engine
from cloudsentinel.api import Service, create_server
from cloudsentinel.collectors.aws import collect

from .conftest import SAMPLES

TOKEN = "unit-test-token"


@pytest.fixture
def base_url(tmp_path):
    service = Service(SAMPLES / "environment.json", SAMPLES / "events.jsonl", tmp_path / "t.db")
    server = create_server(service, TOKEN, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def call(url, token=TOKEN, method="GET", headers=None):
    request = urllib.request.Request(url, method=method, headers=headers or {})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    # Ignore any system proxy: these requests must stay on loopback.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers


def test_api_requires_the_token(base_url):
    assert call(f"{base_url}/api/findings", token=None)[0] == 401
    assert call(f"{base_url}/api/findings", token="wrong")[0] == 401
    assert call(f"{base_url}/api/rescan", token=None, method="POST")[0] == 401


def test_api_serves_results(base_url):
    status, body, _ = call(f"{base_url}/api/findings")
    assert status == 200 and json.loads(body)
    status, body, _ = call(f"{base_url}/api/rescan", method="POST")
    assert status == 200 and json.loads(body)["drift"]["first_scan"] is False


def test_foreign_host_header_is_refused(base_url):
    status, _, _ = call(f"{base_url}/api/findings", headers={"Host": "attacker.example"})
    assert status == 403


def test_static_files_have_security_headers_and_no_traversal(base_url):
    status, _, headers = call(f"{base_url}/", token=None)
    assert status == 200 and "default-src 'self'" in headers["Content-Security-Policy"]
    assert call(f"{base_url}/../api.py", token=None)[0] == 404


# -- Collector, against a fake AWS session ------------------------------------
class Denied(Exception):
    response = {"Error": {"Code": "AccessDenied"}}


class FakePaginator:
    def __init__(self, page):
        self.page = page

    def paginate(self, **_):
        return [self.page]


class FakeClient:
    def __init__(self, calls, pages):
        self.calls, self.pages = calls, pages

    def get_paginator(self, name):
        return FakePaginator(self.pages.get(name, {}))

    def __getattr__(self, name):
        def invoke(**_):
            result = self.calls.get(name, {})
            if isinstance(result, Exception):
                raise result
            return result

        return invoke


class FakeSession:
    def __init__(self):
        self.clients = {
            "sts": FakeClient({"get_caller_identity": {"Account": "111122223333"}}, {}),
            "s3": FakeClient(
                {
                    "list_buckets": {"Buckets": [{"Name": "demo"}]},
                    "get_public_access_block": Denied(),
                    "get_bucket_policy": {"Policy": '{"Statement": []}'},
                    "get_bucket_acl": {"Grants": []},
                    "get_bucket_versioning": {},
                },
                {},
            ),
        }

    def client(self, service, **_):
        return self.clients.get(service, FakeClient({}, {}))


def test_collector_leaves_unreadable_keys_out():
    snapshot, errors = collect(session=FakeSession())
    bucket = next(r for r in snapshot["resources"] if r["name"] == "demo")
    assert "public_access_block" not in bucket["config"]
    assert bucket["config"]["versioning"] is False
    assert any("AccessDenied" in e for e in errors)
    report = engine.analyze(snapshot)
    assert any(g["rule_id"] == "CS-S3-001" for g in report["coverage_gaps"])
