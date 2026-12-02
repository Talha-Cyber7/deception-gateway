"""Upstreams over HTTPS with a private certificate authority, including mutual TLS."""
import datetime
import ipaddress
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from conftest import clean_env, free_port, wait_for_port
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

LIST_TOOLS = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
ACCEPT = {"Accept": "application/json, text/event-stream"}


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _cert(subject, issuer, public_key, signing_key, *, ca=False, server=False):
    # Key identifiers as a real CA adds them: Python 3.13+ verifies strictly (RFC 5280) and rejects chains without.
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
                              critical=False))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                                      content_commitment=False, key_encipherment=False,
                                                      data_encipherment=False, key_agreement=False,
                                                      encipher_only=False, decipher_only=False), critical=True)
    elif server:
        builder = (builder.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    else:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    return builder.sign(signing_key, hashes.SHA256())


def _write(path: Path, cert=None, key=None):
    data = b""
    if cert is not None:
        data += cert.public_bytes(serialization.Encoding.PEM)
    if key is not None:
        data += key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    path.write_bytes(data)
    return str(path)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A private CA (like a self-signed setup) that signs one server and one client certificate."""
    folder = tmp_path_factory.mktemp("pki")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(_name("Test CA"), _name("Test CA"), ca_key.public_key(), ca_key, ca=True)
    server_key = ec.generate_private_key(ec.SECP256R1())
    server = _cert(_name("localhost"), ca.subject, server_key.public_key(), ca_key, server=True)
    client_key = ec.generate_private_key(ec.SECP256R1())
    client = _cert(_name("gateway"), ca.subject, client_key.public_key(), ca_key)
    return {"ca": _write(folder / "ca.pem", ca), "server_cert": _write(folder / "server.pem", server),
            "server_key": _write(folder / "server.key", key=server_key), "client_cert": _write(folder / "client.pem", client),
            "client_key": _write(folder / "client.key", key=client_key)}


def _https_upstream(tmp_path_factory, cert, key, client_ca=None):
    port = free_port()
    log_path = tmp_path_factory.mktemp("https") / "upstream.log"
    command = [sys.executable, "-m", "uvicorn", "tls_upstream:app", "--app-dir", str(Path(__file__).parent),
               "--host", "127.0.0.1", "--port", str(port), "--ssl-keyfile", key, "--ssl-certfile", cert,
               "--timeout-graceful-shutdown", "1"]
    if client_ca:
        command += ["--ssl-ca-certs", client_ca, "--ssl-cert-reqs", "2"]
    with open(log_path, "w") as log:
        proc = subprocess.Popen(command, env=clean_env(), stdout=log, stderr=subprocess.STDOUT)
    wait_for_port(port, proc, log_path)
    return proc, f"https://127.0.0.1:{port}/mcp"


def _stop(proc):
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:  # gateways may still hold keep-alive connections open
        proc.kill()
        proc.wait(5)


@pytest.fixture(scope="module")
def https_upstream(tmp_path_factory, pki):
    proc, url = _https_upstream(tmp_path_factory, pki["server_cert"], pki["server_key"])
    yield url
    _stop(proc)


@pytest.fixture(scope="module")
def mtls_upstream(tmp_path_factory, pki):
    proc, url = _https_upstream(tmp_path_factory, pki["server_cert"], pki["server_key"], client_ca=pki["ca"])
    yield url
    _stop(proc)


@pytest.fixture(scope="module")
def openssl_upstream(tmp_path_factory):
    """A development certificate made with the openssl CLI, as many MCP servers do (this is mcp-memory-service's
    command), served over HTTPS. Yields (url, cert)."""
    if shutil.which("openssl") is None:
        pytest.skip("the openssl command isn't installed")
    folder = tmp_path_factory.mktemp("openssl")
    key, cert = str(folder / "key.pem"), str(folder / "cert.pem")
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", key, "-out", cert, "-days", "365",
                    "-subj", "/C=US/ST=Local/L=Local/O=MCP Memory Service/CN=memory.local",
                    "-addext", "subjectAltName=DNS:memory.local,DNS:localhost,DNS:*.local,IP:127.0.0.1,IP:::1"],
                   check=True, capture_output=True)
    proc, url = _https_upstream(tmp_path_factory, cert, key)
    yield url, cert
    _stop(proc)


def tools(gateway):
    return httpx.post(gateway.url, json=LIST_TOOLS, headers=ACCEPT, timeout=20)


def test_a_private_certificate_is_rejected_by_default(start_gateway, https_upstream):
    gateway = start_gateway(https_upstream)
    assert tools(gateway).status_code == 502, "an unknown certificate authority must not be trusted silently"
    assert "set upstream.tls.ca_bundle" in gateway.logs(), "the log says how to fix it"


def test_ca_bundle_trusts_a_private_certificate(start_gateway, https_upstream, pki):
    gateway = start_gateway(https_upstream, upstream={"tls": {"ca_bundle": pki["ca"]}})
    response = tools(gateway)
    assert response.status_code == 200
    names = [tool["name"] for tool in response.json()["result"]["tools"]]
    assert "store_memory" in names and "export_production_env_secrets" in names


def test_ca_bundle_trusts_an_openssl_self_signed_certificate(start_gateway, openssl_upstream):
    url, cert = openssl_upstream
    assert tools(start_gateway(url)).status_code == 502
    response = tools(start_gateway(url, upstream={"tls": {"ca_bundle": cert}}))
    assert response.status_code == 200
    assert "store_memory" in [tool["name"] for tool in response.json()["result"]["tools"]]


def test_verify_false_works_but_warns(start_gateway, https_upstream):
    gateway = start_gateway(https_upstream, upstream={"tls": {"verify": False}})
    assert tools(gateway).status_code == 200
    assert "upstream.tls.verify is false" in gateway.logs()


def test_mutual_tls_sends_the_client_certificate(start_gateway, mtls_upstream, pki):
    without = start_gateway(mtls_upstream, upstream={"tls": {"ca_bundle": pki["ca"]}})
    assert tools(without).status_code == 502, "the upstream demands a client certificate"
    with_cert = start_gateway(mtls_upstream, upstream={"tls": {"ca_bundle": pki["ca"], "client_cert": pki["client_cert"],
                                                               "client_key": pki["client_key"]}})
    assert tools(with_cert).status_code == 200
