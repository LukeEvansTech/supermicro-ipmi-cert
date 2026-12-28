"""Tests of --ca-file, --pin-sha256 and --insecure against a local HTTPS stub BMC."""

import argparse
import datetime
import ipaddress
from types import SimpleNamespace

import pytest
import requests
import supermicro_ipmi_cert as smic
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from tests.conftest import FakeResponse, FakeSession, make_cert_pair
from tests.test_debug_output import (
    CERT_PATH,
    LOGIN_PATH,
    PASSWORD,
    RESET_PATH,
    TOKEN,
    UPLOAD_OK_TEXT,
    UPLOAD_PATH,
    StubBMC,
    cert_info_body,
)

# Upload run: the certificate information is read before and after the upload.
ALL_PATHS = [LOGIN_PATH, CERT_PATH, UPLOAD_PATH, CERT_PATH, RESET_PATH]


def issue(name, issuer=None, san=None):
    """Issue a certificate that a strict check accepts; without an issuer it is a root CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_name = issuer.cert.subject if issuer else subject
    issuer_key = issuer.key if issuer else key
    is_ca = san is None
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not is_ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=is_ca,
                crl_sign=is_ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([san]), critical=False)
    cert = builder.sign(issuer_key, hashes.SHA256())
    return SimpleNamespace(cert=cert, key=key, pem=cert.public_bytes(serialization.Encoding.PEM))


@pytest.fixture
def bmc(tmp_path):
    """
    Files of a BMC that serves only its leaf certificate, and of the certificate to deploy.
    `start` returns a stub that answers a whole upload run; the refused reset ends the run
    before the post-reboot TLS probe.
    """
    root = issue("root.test")
    intermediate = issue("intermediate.test", root)
    leaf = issue("bmc.test", intermediate, x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    other_name = issue("other.test", intermediate, x509.DNSName("other.test"))
    new_cert, new_key = make_cert_pair()

    contents = {
        "ca.pem": intermediate.pem + root.pem,
        "root-only.pem": root.pem,
        "new-cert.pem": new_cert,
        "new-key.pem": new_key,
    }
    for name, served in (("leaf", leaf), ("other-name", other_name)):
        contents[f"{name}.pem"] = served.pem
        contents[f"{name}-key.pem"] = served.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    for name, content in contents.items():
        (tmp_path / name).write_bytes(content)

    new_valid_until = smic.parse_valid_until(str(tmp_path / "new-cert.pem"))
    old_info = cert_info_body(new_valid_until - datetime.timedelta(days=60))

    def start(served="leaf", replies=None):
        all_replies = {
            LOGIN_PATH: [(201, "{}")],
            CERT_PATH: [(200, old_info), (200, cert_info_body(new_valid_until))],
            UPLOAD_PATH: [(200, UPLOAD_OK_TEXT)],
            RESET_PATH: [(503, "busy")],
        }
        all_replies.update(replies or {})
        return StubBMC(all_replies, tmp_path / f"{served}.pem", tmp_path / f"{served}-key.pem")

    return SimpleNamespace(
        start=start,
        path=lambda name: str(tmp_path / name),
        fingerprint=smic.cert_fingerprint(leaf.pem),
    )


def run_main(monkeypatch, bmc, url, *options):
    """Run main() with the given options and return its exit code."""
    argv = [
        "supermicro_ipmi_cert.py",
        "--ipmi-url",
        url,
        "--model",
        "H13",
        "--key-file",
        bmc.path("new-key.pem"),
        "--cert-file",
        bmc.path("new-cert.pem"),
        "--username",
        "admin",
        "--password",
        PASSWORD,
        "--quiet",
        *options,
    ]
    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit) as exc:
        smic.main()
    return exc.value.code


@pytest.fixture
def warnings_disabled(monkeypatch):
    """Records the calls of urllib3's disable_warnings()."""
    calls = []
    monkeypatch.setattr(requests.packages.urllib3, "disable_warnings", calls.append)
    return calls


def call_all_four(updater, bmc):
    """Send each of the four requests once and return the results."""
    return [
        updater.login("admin", PASSWORD),
        updater.get_ipmi_cert_info(TOKEN),
        updater.upload_cert(bmc.path("new-key.pem"), bmc.path("new-cert.pem"), TOKEN),
        updater.reboot_ipmi(TOKEN),
    ]


# ── the options on the four requests ──────────────────────────────────────


@pytest.mark.parametrize("verify", [False, "ca.pem"])
def test_all_four_requests_get_the_ca_file_and_follow_no_redirect(bmc, verify):
    session = FakeSession([FakeResponse(ok=False, status_code=500) for _ in range(4)])
    updater = smic.RedfishIPMIUpdater(session, "https://bmc.test", verify=verify)

    call_all_four(updater, bmc)

    assert len(session.calls) == 4
    for _method, _url, kwargs in session.calls:
        assert kwargs["verify"] == verify
        assert kwargs["allow_redirects"] is False


def test_pin_mismatch_stops_all_four_requests(bmc):
    with bmc.start() as stub:
        session = requests.session()
        session.mount("https://", smic.PinnedCertAdapter("0" * 64))
        updater = smic.RedfishIPMIUpdater(session, stub.url)
        results = call_all_four(updater, bmc)

    assert results == [False] * 4
    assert not stub.paths


def test_pin_also_applies_through_a_proxy():
    adapter = smic.PinnedCertAdapter("0" * 64)
    manager = adapter.proxy_manager_for("http://proxy.test:3128")

    assert adapter.poolmanager.connection_pool_kw["assert_fingerprint"] == "0" * 64
    assert manager.connection_pool_kw["assert_fingerprint"] == "0" * 64


# ── whole runs ────────────────────────────────────────────────────────────


def test_ca_file_run(monkeypatch, capsys, bmc, warnings_disabled):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--ca-file", bmc.path("ca.pem"))

    assert code == 2
    assert stub.paths == ALL_PATHS
    assert smic.NO_CHECK_NOTICE not in capsys.readouterr().err
    assert not warnings_disabled


@pytest.mark.parametrize(
    "served, ca_file",
    [
        ("leaf", "root-only.pem"),  # the intermediate is missing, and the BMC does not serve it
        ("leaf", "new-cert.pem"),  # another issuer
        ("other-name", "ca.pem"),  # right issuer, another host name
    ],
)
def test_ca_file_mismatch_stops_before_the_login(monkeypatch, capsys, bmc, served, ca_file):
    with bmc.start(served) as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--ca-file", bmc.path(ca_file))

    assert code == 2
    assert not stub.paths
    assert "ERROR: Connection error during login" in capsys.readouterr().out


@pytest.mark.parametrize(
    "written_as",
    [
        lambda pin: pin,
        lambda pin: pin.lower(),
        lambda pin: pin.replace(":", ""),
        lambda pin: pin.replace(":", "").lower(),
    ],
)
def test_pin_run(monkeypatch, capsys, bmc, warnings_disabled, written_as):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--pin-sha256", written_as(bmc.fingerprint))

    assert code == 2
    assert stub.paths == ALL_PATHS
    assert smic.NO_CHECK_NOTICE not in capsys.readouterr().err
    assert not warnings_disabled


def test_pin_mismatch_stops_before_the_login(monkeypatch, capsys, bmc):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--pin-sha256", "0" * 64)

    assert code == 2
    assert not stub.paths
    assert "Connection error during login: SSLError" in capsys.readouterr().out


@pytest.mark.parametrize("options, notices", [([], 1), (["--insecure"], 0)])
def test_run_without_a_check(monkeypatch, capsys, bmc, warnings_disabled, options, notices):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, *options)

    captured = capsys.readouterr()
    assert code == 2
    assert stub.paths == ALL_PATHS
    # run_main() passes --quiet, which does not silence the notice.
    assert captured.err.splitlines().count(smic.NO_CHECK_NOTICE) == notices
    assert smic.NO_CHECK_NOTICE not in captured.out
    assert len(warnings_disabled) == 1


@pytest.mark.parametrize("status", [307, 308, 400, 503])
def test_upload_requires_success_status(monkeypatch, capsys, bmc, status):
    replies = {UPLOAD_PATH: [(status, UPLOAD_OK_TEXT)]}
    with bmc.start(replies=replies) as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--insecure")

    assert code == 2
    assert stub.paths == [LOGIN_PATH, CERT_PATH, UPLOAD_PATH]
    assert f"Upload failed. Status: {status}" in capsys.readouterr().out


def test_redirect_is_not_followed(monkeypatch, capsys, bmc):
    replies = {LOGIN_PATH: [(307, "/elsewhere")], "/elsewhere": [(201, "{}")]}
    with bmc.start(replies=replies) as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--insecure")

    assert code == 2
    assert stub.paths == [LOGIN_PATH]
    assert "ERROR: Login failed with status code: 307" in capsys.readouterr().out


# ── refused arguments ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "options, message",
    [
        (["--pin-sha256", ""], "64 hex digits"),
        (["--pin-sha256", "0" * 63], "64 hex digits"),
        (["--pin-sha256", "0" * 40], "64 hex digits"),
        (["--pin-sha256", "g" * 64], "64 hex digits"),
        (["--insecure", "--ca-file", "ca.pem"], "not allowed with argument"),
        (["--insecure", "--pin-sha256", "0" * 64], "not allowed with argument"),
        (["--ca-file", "ca.pem", "--pin-sha256", "0" * 64], "not allowed with argument"),
    ],
)
def test_refused_options(monkeypatch, capsys, bmc, options, message):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, *options)

    assert code == 2
    assert not stub.paths
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("ca_file", ["", "missing.pem", "new-key.pem"])
def test_unusable_ca_file_is_refused(monkeypatch, capsys, bmc, ca_file):
    path = bmc.path(ca_file) if ca_file else ""
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--ca-file", path)

    assert code == 2
    assert not stub.paths
    assert "ERROR: --ca-file" in capsys.readouterr().out


@pytest.mark.parametrize("url", ["http://bmc.test", "bmc.test", "ftp://bmc.test"])
def test_url_without_https_is_refused(monkeypatch, capsys, bmc, url):
    assert run_main(monkeypatch, bmc, url, "--insecure") == 2
    assert "must start with https://" in capsys.readouterr().err


@pytest.mark.parametrize("extra", ["?flag", "#section"])
def test_base_url_excludes_query_and_fragment(extra):
    with pytest.raises(argparse.ArgumentTypeError):
        smic.https_url("https://unit.test" + extra)


@pytest.mark.parametrize("port", ["", "0", "65536", "invalid"])
def test_base_url_rejects_invalid_port(port):
    with pytest.raises(argparse.ArgumentTypeError):
        smic.https_url(f"https://unit.test:{port}")


def test_base_url_excludes_user_info():
    with pytest.raises(argparse.ArgumentTypeError):
        smic.https_url("https://@unit.test")


def test_quiet_output_omits_base_url(monkeypatch, capsys, bmc):
    with bmc.start() as stub:
        code = run_main(monkeypatch, bmc, stub.url, "--insecure")
    assert code == 2
    assert UPLOAD_PATH in stub.paths
    captured = capsys.readouterr()
    assert stub.url not in captured.out + captured.err
