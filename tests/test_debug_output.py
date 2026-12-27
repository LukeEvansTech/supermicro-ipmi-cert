"""Runs the tool with and without --debug against a local stub BMC and checks what it prints."""

import json
import re
import ssl
import subprocess
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import supermicro_ipmi_cert as smic
from tests.conftest import make_cert_pair

# Joined at run time so that the file holds no credential-like literal.
PASSWORD = "-".join(["stub", "bmc", "login"])
TOKEN = "-".join(["stub", "session", "value"])

LOGIN_PATH = "/redfish/v1/SessionService/Sessions"
CERT_PATH = "/redfish/v1/UpdateService/Oem/Supermicro/SSLCert"
UPLOAD_PATH = f"{CERT_PATH}/Actions/SmcSSLCert.Upload"
RESET_PATH = "/redfish/v1/Managers/1/Actions/Manager.Reset"

UPLOAD_OK_TEXT = "SSL certificate and private key were successfully uploaded"


class StubBMC:
    """
    HTTPS server that replays canned (status, body) replies per path and records what it
    received. The body of a redirect is also its target.
    """

    def __init__(self, replies, tls_cert, tls_key):
        self.replies = replies
        self.received = b""
        self.paths = []
        self.extra_line = None
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                stub.paths.append(self.path)
                stub.received += bytes(self.headers)
                stub.received += self.rfile.read(int(self.headers.get("Content-Length", 0)))
                status, body = stub.replies[self.path].pop(0)
                self.send_response(status)
                self.send_header("X-Auth-Token", TOKEN)
                if 300 <= status < 400:
                    self.send_header("Location", body)
                self.send_header("Content-Length", str(len(body)))
                if stub.extra_line:
                    self.flush_headers()
                    self.wfile.write(stub.extra_line + b"\r\n")
                self.end_headers()
                self.wfile.write(body.encode("utf8"))

            do_POST = do_GET

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls_cert, tls_key)
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever)

    @property
    def url(self):
        return f"https://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


@pytest.fixture
def cert_files(tmp_path):
    pem_cert, pem_key = make_cert_pair()
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(pem_cert)
    key_file.write_bytes(pem_key)
    return cert_file, key_file


def cert_info_body(valid_until):
    vendor_format = "%b %d %H:%M:%S %Y GMT"
    return json.dumps(
        {
            "VaildFrom": (valid_until - timedelta(days=90)).strftime(vendor_format),
            "GoodTHRU": valid_until.strftime(vendor_format),
        }
    )


def run_tool(stub, cert_file, key_file, debug):
    """Run the tool in its own process; return its exit code and everything it printed."""
    result = subprocess.run(
        [
            sys.executable,
            smic.__file__,
            "--ipmi-url",
            stub.url,
            "--model",
            "H13",
            "--key-file",
            str(key_file),
            "--cert-file",
            str(cert_file),
            "--username",
            "admin",
            "--password",
            PASSWORD,
            "--insecure",
            *(["--debug"] if debug else []),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=60,
        check=False,
    )
    return result.returncode, result.stdout


def assert_sent_but_not_printed(stub, key_file, output):
    key_lines = key_file.read_text().splitlines()
    for value in [PASSWORD, TOKEN, *key_lines]:
        # The stub must have received it, or its absence below proves nothing.
        assert value.encode("utf8") in stub.received
        # Compare outside the assert so that a failure does not print the value.
        printed = value in output
        assert not printed


def assert_request_logged(output, method, path, status, size):
    assert re.search(rf'"{method} {re.escape(path)} HTTP/\S+" {status} {size}\b', output)


def test_debug_omits_unparsed_header_data(cert_files):
    cert_file, key_file = cert_files
    with StubBMC({LOGIN_PATH: [(401, "{}")]}, cert_file, key_file) as stub:
        stub.extra_line = b"unparsed-test-marker"
        code, output = run_tool(stub, cert_file, key_file, debug=True)
    assert code == 2
    assert_request_logged(output, "POST", LOGIN_PATH, 401, 2)
    assert "unparsed-test-marker" not in output


def test_request_error_prints_only_category(monkeypatch, capsys):
    def reject(*_args, **_kwargs):
        raise ValueError("request-test-marker")

    session = smic.requests.Session()
    monkeypatch.setattr(session, "get", reject)
    updater = smic.RedfishIPMIUpdater(session, "")
    assert updater.get_ipmi_cert_info(TOKEN) is False
    output = capsys.readouterr().out
    assert "ValueError" in output
    assert "request-test-marker" not in output


@pytest.mark.parametrize("debug", [False, True])
def test_successful_upload_uses_reply_internally(cert_files, debug):
    cert_file, key_file = cert_files
    new_valid_until = smic.parse_valid_until(str(cert_file))
    old_info = cert_info_body(new_valid_until - timedelta(days=60))
    new_info = cert_info_body(new_valid_until)
    reply = f"{UPLOAD_OK_TEXT} {TOKEN}"
    replies = {
        LOGIN_PATH: [(201, "{}")],
        CERT_PATH: [(200, old_info), (200, new_info)],
        UPLOAD_PATH: [(200, reply)],
        # A refused reset ends the run before the TLS probe, which the stub cannot answer.
        RESET_PATH: [(503, "busy")],
    }

    with StubBMC(replies, cert_file, key_file) as stub:
        code, output = run_tool(stub, cert_file, key_file, debug)

    assert code == 2
    assert "ERROR: Reboot failed: 503" in output
    assert UPLOAD_OK_TEXT not in output
    if debug:
        assert_request_logged(output, "POST", LOGIN_PATH, 201, 2)
        assert_request_logged(output, "GET", CERT_PATH, 200, len(old_info))
        assert_request_logged(output, "POST", UPLOAD_PATH, 200, len(reply))
        assert_request_logged(output, "POST", RESET_PATH, 503, 4)
    assert_sent_but_not_printed(stub, key_file, output)


@pytest.mark.parametrize("debug", [False, True])
def test_failed_login_reports_status_only(cert_files, debug):
    cert_file, key_file = cert_files
    reply = f"login-detail {PASSWORD}"
    with StubBMC({LOGIN_PATH: [(401, reply)]}, cert_file, key_file) as stub:
        code, output = run_tool(stub, cert_file, key_file, debug)

    assert code == 2
    assert "ERROR: Login failed with status code: 401" in output
    assert "login-detail" not in output
    assert PASSWORD not in output
    if debug:
        assert_request_logged(output, "POST", LOGIN_PATH, 401, len(reply))


@pytest.mark.parametrize("debug", [False, True])
def test_failed_upload_reports_status_only(cert_files, debug):
    cert_file, key_file = cert_files
    new_valid_until = smic.parse_valid_until(str(cert_file))
    reply = f"GeneralError {TOKEN}"
    replies = {
        LOGIN_PATH: [(201, "{}")],
        CERT_PATH: [(200, cert_info_body(new_valid_until - timedelta(days=60)))],
        UPLOAD_PATH: [(400, reply)],
    }

    with StubBMC(replies, cert_file, key_file) as stub:
        code, output = run_tool(stub, cert_file, key_file, debug)

    assert code == 2
    assert "ERROR: Upload failed. Status: 400" in output
    assert "GeneralError" not in output
    if debug:
        assert_request_logged(output, "POST", UPLOAD_PATH, 400, len(reply))
    assert_sent_but_not_printed(stub, key_file, output)
