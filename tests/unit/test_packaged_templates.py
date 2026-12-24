"""The HTML pages ship with the package, and a missing one is a clean 404."""

import re
from pathlib import Path

import pytest
from aiohttp import web

import navigator_auth
from navigator_auth import auth as auth_module
from navigator_auth.templates import TEMPLATES_DIR, TemplateParser

PACKAGE = Path(navigator_auth.__file__).parent


def _pages() -> set[str]:
    """Every template name the package renders with ``_parser.view``."""
    found = set()
    for source in (PACKAGE / "backends" / "oauth2" / "backend.py", PACKAGE / "handlers" / "user_identities.py"):
        found.update(re.findall(r'"((?:oauth|identity)/\w+\.html)"', source.read_text(encoding="utf-8")))
    return found


@pytest.fixture
def handler(monkeypatch, tmp_path):
    """An AuthHandler of a host project that has no ``templates`` directory."""
    monkeypatch.setattr(auth_module, "BASE_DIR", tmp_path)
    return auth_module.AuthHandler(backends=[], authz_backends=[])


def test_every_page_resolves_from_the_package(handler):
    pages = _pages()
    assert {"identity/manage.html", "oauth/login.html", "oauth/consent.html"} <= pages
    for page in pages:
        assert Path(handler._parser.get_template(page).filename).is_relative_to(TEMPLATES_DIR)


@pytest.mark.asyncio
async def test_project_template_wins_and_still_extends_the_packaged_base(monkeypatch, tmp_path):
    override = tmp_path / "templates" / "oauth"
    override.mkdir(parents=True)
    (override / "login.html").write_text(
        '{% extends "oauth/base.html" %}{% block content %}MINE{% endblock %}', encoding="utf-8"
    )
    monkeypatch.setattr(auth_module, "BASE_DIR", tmp_path)
    parser = auth_module.AuthHandler(backends=[], authz_backends=[])._parser

    response = await parser.view("oauth/login.html")

    assert "MINE" in response.text and "<main>" in response.text


@pytest.mark.asyncio
async def test_missing_template_is_404_without_server_paths(tmp_path):
    parser = TemplateParser(tmp_path)
    with pytest.raises(web.HTTPNotFound) as info:
        await parser.view("oauth/nope.html")
    assert str(tmp_path) not in f"{info.value.reason} {info.value.text} {dict(info.value.headers)}"


@pytest.mark.asyncio
async def test_render_error_is_400_without_detail(tmp_path):
    (tmp_path / "bad.html").write_text("{{ boom() }}", encoding="utf-8")

    def boom():
        raise RuntimeError("SECRET\ndetail")

    with pytest.raises(web.HTTPBadRequest) as info:
        await TemplateParser(tmp_path).view("bad.html", {"boom": boom})
    assert "SECRET" not in f"{info.value.reason} {info.value.text} {dict(info.value.headers)}"
