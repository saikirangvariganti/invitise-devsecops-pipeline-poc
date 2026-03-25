"""Tests for the vulnerability aggregation REST API."""
import os
import sys
import json
import threading
import urllib.request
import pytest


@pytest.fixture(scope="module")
def api_server(project_root):
    """Start the API server in a background thread for testing."""
    sys.path.insert(0, project_root)
    import app
    from http.server import HTTPServer
    server = HTTPServer(("127.0.0.1", 18081), app.SecurityHandler)
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()
    yield "http://127.0.0.1:18081"
    server.shutdown()


class TestSecurityAPI:
    def test_health_endpoint(self, api_server):
        with urllib.request.urlopen(f"{api_server}/health") as resp:
            data = json.loads(resp.read())
        assert data["status"] == "healthy"

    def test_metrics_summary_endpoint(self, api_server):
        with urllib.request.urlopen(f"{api_server}/metrics/summary") as resp:
            data = json.loads(resp.read())
        assert data["service"] == "devsecops-vulnerability-aggregator"
        assert "uptime_seconds" in data

    def test_metrics_sast_endpoint(self, api_server):
        with urllib.request.urlopen(f"{api_server}/metrics/sast") as resp:
            data = json.loads(resp.read())
        assert data["tool"] == "semgrep"

    def test_metrics_container_endpoint(self, api_server):
        with urllib.request.urlopen(f"{api_server}/metrics/container") as resp:
            data = json.loads(resp.read())
        assert data["tool"] == "trivy"
        assert "critical" in data

    def test_unknown_path_returns_404(self, api_server):
        try:
            urllib.request.urlopen(f"{api_server}/unknown")
            assert False, "Should have raised HTTPError"
        except urllib.error.HTTPError as e:
            assert e.code == 404
