"""Guards against the copy-paste damage found in v0.2 (chopped URLs) and leaked example keys."""
import re

import pytest
from conftest import ROOT

DOCS = ["README.md", "config.yaml", "SECURITY.md", "CHANGELOG.md", "docker-compose.yml"]


@pytest.mark.parametrize("name", DOCS)
def test_no_truncated_urls(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert not re.search(r"(?<![A-Za-z])://", text), f"{name}: a URL lost its scheme"
    for host in re.findall(r"https?://(\d+(?:\.\d+)*)(?![\d.])", text):
        assert host.count(".") == 3, f"{name}: truncated IP address URL {host!r}"
    for url in re.findall(r"https?://github\.com[^\s)\"'`>]*", text):
        assert len([part for part in url.split("github.com", 1)[1].split("/") if part]) >= 2, f"{name}: {url}"
    for target in re.findall(r"git clone (\S+)", text):
        assert target.endswith(".git"), f"{name}: clone URL {target!r} looks truncated"


def test_secrets_and_runtime_data_are_gitignored():
    ignored = (ROOT / ".gitignore").read_text().split()
    assert ".env" in ignored and "data/" in ignored


def test_the_project_is_licensed():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text and "Version 2.0, January 2004" in license_text


def test_aws_documentation_example_keys_are_gone():
    shipped = [ROOT / "config.yaml", ROOT / "README.md", *sorted((ROOT / "gateway").rglob("*.py"))]
    for path in shipped:
        text = path.read_text(encoding="utf-8")
        assert "AKIAIOSFODNN7" not in text and "wJalrXUtnFEMI" not in text, path
