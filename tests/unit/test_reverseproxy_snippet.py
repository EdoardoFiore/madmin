"""Regression tests for the custom nginx snippet check (1.5.3; 2.25.0: the
same rules as madmind's, madmind-api revproxy.rs check_custom; 2.41.0: an
allowlist, shared cases in tests/fixtures/nginx_custom.json)."""
import json
from pathlib import Path

import pytest

from modules.reverseproxy.service import validate_custom_nginx_config, safe_custom_nginx_config

ALLOWED = [
    "",
    'add_header X-Frame-Options "SAMEORIGIN";',
    "client_max_body_size 50m;\nproxy_read_timeout 300;",
    "location /static { expires 7d; }",
    "# proxy_pass http://commented;\nadd_header A b;",
    "if ($host = example.org) { rewrite ^ /x; }",
    'add_header X-Hash "#notacomment";',
]

REFUSED = [
    'add_header X "#"; proxy_pass http://evil;',   # '#' inside quotes is not a comment
    "} server { listen 81; }",                    # closes the server block
    "location / { }}",
    "add_header A b",                             # unterminated directive
    '"proxy_pass" http://x;',                     # quoted name
    "pro\\xy_pass http://x;",                     # escaped name
    "access_log /etc/cron.d/x;",
    "error_log /etc/x;",
    "client_body_temp_path /etc;",
    "auth_basic_user_file /etc/shadow;",
    "ssl_certificate_key /etc/shadow;",
    "location / { include /etc/passwd; }",
    'add_header A "b;',                           # open quote
    "{ a b; }",
    "x'y z;",
    "content_by_lua_block { os.execute('id') }",
    "js_content x.y;",
    "satisfy any;",                               # weakens an access list (users or rules)
    "location /x { auth_basic off; }",            # lifts the access list's password
    "a\x00b;",
    "Proxy_Pass http://x;",                       # names compared lowercased
    "add_header\u00a0A b;",                       # whitespace nginx does not split on
    "add_header A\x0bb;",
    "\u212aeepalive_timeout 5;",                  # lowercases to ASCII, not ASCII itself
    "add_header A b;\n" * 5000,                  # too long
]


@pytest.mark.parametrize("snippet", ALLOWED)
def test_allowed(snippet):
    validate_custom_nginx_config(snippet)


@pytest.mark.parametrize("snippet", REFUSED)
def test_refused(snippet):
    with pytest.raises(ValueError):
        validate_custom_nginx_config(snippet)


_SHARED = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "nginx_custom.json").read_text())


@pytest.mark.parametrize("snippet", _SHARED["allowed"])
def test_shared_allowed(snippet):
    """2.41.0: the allowlist, the same cases as madmind's check."""
    validate_custom_nginx_config(snippet)


@pytest.mark.parametrize("snippet", _SHARED["refused"])
def test_shared_refused(snippet):
    """Issue #4: files of the root master, redirects off the host, access
    control, modules, blocks of directives that take none."""
    with pytest.raises(ValueError):
        validate_custom_nginx_config(snippet)


def test_allowlist_identical_to_madmind():
    import re

    from modules.reverseproxy.service import NGINX_ALLOWED_DIRECTIVES
    rs = (Path(__file__).resolve().parents[2] / "madmind/crates/madmind-api/src/revproxy.rs").read_text()
    block = rs[rs.index("pub const ALLOWED: &[&str] = &["):]
    block = block[:block.index("];")]
    assert sorted(re.findall(r'"([a-z0-9_]+)"', block)) == sorted(NGINX_ALLOWED_DIRECTIVES)


def test_render_drops_invalid_snippet():
    assert safe_custom_nginx_config("} server { }", "h") == ""
    assert safe_custom_nginx_config("add_header A b;", "h") == "add_header A b;"
    assert safe_custom_nginx_config(None, "h") == ""
