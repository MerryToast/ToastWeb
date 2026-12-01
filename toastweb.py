#!/usr/bin/env python3
"""ToastWeb: an isolated Nginx static site with HTTP-01 certificate management."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from typing import Any, Literal

VERSION = "0.3.2"
OWNER = "ToastWeb"
MARKER = "# Managed by ToastWeb; do not remove this ownership marker."
SERVICE = "toastweb-nginx.service"
RENEW_TIMER = "toastweb-renew.timer"
PACKAGE_SERVICE = "toastweb-package-refresh.service"
HEALTH_SERVICE = "toastweb-health.service"
HEALTH_TIMER = "toastweb-health.timer"
SUPPORTED = {("debian", "13"), ("ubuntu", "24.04")}
BUNDLE = Path(__file__).resolve().parent
RELEASE_ID = re.compile(r"\d{8}T\d{6}-[0-9a-f]{8}")
THEMES = {
    "docs": ("Site Docs", "Clear guides for a small, well-kept corner of the web."),
    "status": ("Service Status", "Service information, maintenance notices, and published updates."),
    "api": ("Site API", "A small, read-only interface with clear examples and no hidden dependencies."),
    "notes": ("Site Notes", "A small place for notes, ideas, and useful things."),
}


class ToastError(RuntimeError):
    """An actionable error that does not contain credentials."""


class OperationBusy(ToastError):
    """Another ToastWeb operation currently holds the project lock."""


@dataclass(frozen=True)
class Paths:
    """Production defaults; alternate roots are only used by isolated tests."""

    root: Path = Path("/")

    def at(self, value: str) -> Path:
        return self.root / value.lstrip("/")

    @property
    def config(self) -> Path:
        return self.at("/etc/toastweb/nginx.conf")

    @property
    def state(self) -> Path:
        return self.at("/etc/toastweb/site.json")

    @property
    def unit(self) -> Path:
        return self.at("/etc/systemd/system/" + SERVICE)

    @property
    def renew_unit(self) -> Path:
        return self.at("/etc/systemd/system/toastweb-renew.service")

    @property
    def renew_timer(self) -> Path:
        return self.at("/etc/systemd/system/" + RENEW_TIMER)

    @property
    def app(self) -> Path:
        return self.at("/usr/local/lib/toastweb")

    @property
    def executable(self) -> Path:
        return self.at("/usr/local/bin/toastweb")

    @property
    def hook(self) -> Path:
        return self.at("/etc/letsencrypt/renewal-hooks/deploy/toastweb.sh")

    @property
    def current(self) -> Path:
        return self.at("/srv/toastweb/current")

    @property
    def releases(self) -> Path:
        return self.at("/srv/toastweb/releases")

    @property
    def backups(self) -> Path:
        return self.at("/var/lib/toastweb/backups")

    @property
    def release_records(self) -> Path:
        return self.at("/var/lib/toastweb/release-records")

    @property
    def acme(self) -> Path:
        return self.at("/var/lib/toastweb/acme")

    @property
    def logs(self) -> Path:
        return self.at("/var/log/toastweb")

    @property
    def logrotate(self) -> Path:
        return self.at("/etc/logrotate.d/toastweb")

    @property
    def package_unit(self) -> Path:
        return self.at("/etc/systemd/system/" + PACKAGE_SERVICE)

    @property
    def package_hook(self) -> Path:
        return self.at("/etc/apt/apt.conf.d/99-toastweb-package-refresh")

    @property
    def health_unit(self) -> Path:
        return self.at("/etc/systemd/system/" + HEALTH_SERVICE)

    @property
    def health_timer(self) -> Path:
        return self.at("/etc/systemd/system/" + HEALTH_TIMER)

    @property
    def health_state(self) -> Path:
        return self.at("/var/lib/toastweb/health-state.json")

    def lineage(self, domain: str) -> Path:
        return self.at("/etc/letsencrypt/live/toastweb-" + domain)

    def managed_files(self) -> list[Path]:
        return [
            self.config,
            self.state,
            self.unit,
            self.renew_unit,
            self.renew_timer,
            self.executable,
            self.hook,
            self.logrotate,
            self.package_unit,
            self.package_hook,
            self.health_unit,
            self.health_timer,
        ]


def run(
    args: list[str], *, check: bool = True, timeout: int = 120, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Never invoke a shell or print subprocess output containing arbitrary config."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToastError(f"Cannot run {args[0]} ({type(exc).__name__}).") from exc
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip()[-1600:]
        raise ToastError(f"{args[0]} failed (exit {result.returncode}):\n{detail}")
    return result


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".")
    try:
        domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ToastError("Invalid domain name.") from exc
    if len(domain) > 253 or "." not in domain:
        raise ToastError("Use a full domain such as notes.example.org, not a URL or wildcard.")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split(".")):
        raise ToastError("Invalid domain labels; URLs, ports and wildcards are not accepted.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ToastError("An IP address is not a website domain.")


def validate_email(value: str) -> str:
    if len(value) > 254 or not re.fullmatch(r"[^\s@\x00-\x1f]+@[^\s@\x00-\x1f]+\.[^\s@\x00-\x1f]+", value):
        raise ToastError("Enter a valid certificate contact email.")
    return value


def validate_port(value: int) -> int:
    if not 1024 <= value <= 65535:
        raise ToastError("The loopback HTTPS port must be between 1024 and 65535.")
    return value


def validate_connections(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 64 <= value <= 8192:
        raise ToastError("worker_connections must be an integer between 64 and 8192.")
    return value


def file_limit(connections: int) -> int:
    return max(4096, validate_connections(connections) * 4)


def validate_keep(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 50:
        raise ToastError("Retention counts must be integers between 1 and 50.")
    return value


def validate_text(value: str, maximum: int = 180) -> str:
    if not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ToastError(f"Site text must contain 1–{maximum} printable characters.")
    return value.strip()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ToastError(f"Cannot read JSON: {path}") from exc
    if not isinstance(value, dict):
        raise ToastError(f"Expected a JSON object: {path}")
    return value


def write_atomic(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ToastError(f"Refusing to overwrite a symlink: {path}")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def nginx_quote(path: Path) -> str:
    value = str(path)
    if any(c in value for c in ("\n", "\r", "\x00", "$")):
        raise ToastError("Unsafe path for Nginx configuration.")
    return '"' + value.replace("\\", "/").replace('"', '\\"') + '"'


def render_nginx(
    paths: Paths,
    domain: str,
    port: int,
    *,
    tls: bool,
    modern_http2: bool,
    ipv6: bool,
    http_redirect: bool = False,
    worker_connections: int = 512,
) -> str:
    domain = normalize_domain(domain)
    validate_port(port)
    validate_connections(worker_connections)
    http_action = f"return 301 https://{domain}$request_uri;" if tls and http_redirect else "return 404;"
    ipv6_listen = "\n        listen [::]:80;" if ipv6 else ""
    text = f"""{MARKER}
user www-data;
worker_processes 1;
worker_rlimit_nofile {file_limit(worker_connections)};
pid /run/toastweb-nginx/nginx.pid;
error_log {nginx_quote(paths.logs / "error.log")} warn;
events {{ worker_connections {worker_connections}; }}
http {{
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    server_tokens off;
    sendfile on;
    keepalive_timeout 30;
    client_max_body_size 32k;
    access_log {nginx_quote(paths.logs / "access.log")};
    server {{
        listen 80 default_server;{ipv6_listen.replace("[::]:80;", "[::]:80 default_server;")}
        server_name _;
        return 444;
    }}
    server {{
        listen 80;{ipv6_listen}
        server_name {domain};
        location ^~ /.well-known/acme-challenge/ {{
            root {nginx_quote(paths.acme)};
            default_type text/plain;
            try_files $uri =404;
            limit_except GET HEAD {{ deny all; }}
        }}
        location / {{ {http_action} }}
    }}
"""
    if tls:
        listen = f"listen 127.0.0.1:{port} ssl" + (";" if modern_http2 else " http2;")
        http2 = "\n        http2 on;" if modern_http2 else ""
        lineage = paths.lineage(domain)
        text += f"""    server {{
        listen 127.0.0.1:{port} ssl default_server;
        ssl_reject_handshake on;
        ssl_protocols TLSv1.2 TLSv1.3;
        return 444;
    }}
    server {{
        {listen}{http2}
        server_name {domain};
        ssl_certificate {nginx_quote(lineage / "fullchain.pem")};
        ssl_certificate_key {nginx_quote(lineage / "privkey.pem")};
        ssl_protocols TLSv1.2 TLSv1.3;
        # Keep OpenSSL default groups; do not accidentally remove MLKEM support.
        ssl_session_cache shared:ToastWebTLS:1m;
        ssl_session_timeout 1h;
        ssl_session_tickets off;
        root {nginx_quote(paths.current)};
        index index.html;
        autoindex off;
        absolute_redirect off;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        location / {{
            try_files $uri $uri/ =404;
            limit_except GET HEAD {{ deny all; }}
        }}
        location ~ /\\. {{ deny all; }}
    }}
"""
    return text + "}\n"


def render_unit(worker_connections: int = 512) -> str:
    return f"""{MARKER}
[Unit]
Description=ToastWeb isolated Nginx website
After=network.target
StartLimitIntervalSec=60s
StartLimitBurst=5

[Service]
Type=forking
Restart=on-failure
RestartSec=2s
TimeoutStartSec=30s
PIDFile=/run/toastweb-nginx/nginx.pid
RuntimeDirectory=toastweb-nginx
LimitNOFILE={file_limit(worker_connections)}
ExecStartPre=/usr/sbin/nginx -t -c /etc/toastweb/nginx.conf
ExecStart=/usr/sbin/nginx -c /etc/toastweb/nginx.conf
ExecReload=/usr/sbin/nginx -s reload -c /etc/toastweb/nginx.conf
KillSignal=SIGQUIT
TimeoutStopSec=15
PrivateTmp=true
ProtectHome=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
"""


def render_renew_unit(domain: str) -> str:
    domain = normalize_domain(domain)
    return f"""{MARKER}
[Unit]
Description=Renew only the ToastWeb certificate
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --cert-name toastweb-{domain} --quiet --non-interactive
TimeoutStartSec=15min
PrivateTmp=true
"""


def render_renew_timer() -> str:
    return f"""{MARKER}
[Unit]
Description=Check ToastWeb certificate renewal twice daily

[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=1h
Persistent=true
Unit=toastweb-renew.service

[Install]
WantedBy=timers.target
"""


def render_hook(domain: str) -> str:
    domain = normalize_domain(domain)
    return f"""#!/bin/sh
{MARKER}
set -eu
# Certbot runs deploy hooks for all lineages: only reload our own site.
[ "${{RENEWED_LINEAGE:-}}" = "/etc/letsencrypt/live/toastweb-{domain}" ] || exit 0
/usr/sbin/nginx -t -c /etc/toastweb/nginx.conf
/bin/systemctl reload {SERVICE}
"""


def render_package_unit() -> str:
    return f"""{MARKER}
[Unit]
Description=Apply pending runtime package updates to ToastWeb only
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/toastweb package-refresh
TimeoutStartSec=25min
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
"""


def render_package_hook() -> str:
    # Asynchronous: never wait for a service while APT holds dpkg/frontend locks.
    # A scheduling failure is visible in syslog but must not fail package installation.
    return f"""// {MARKER}
DPkg::Post-Invoke {{
    "if [ -x /usr/local/bin/toastweb ]; then /bin/systemctl --no-block start {PACKAGE_SERVICE} >/dev/null 2>&1 || /usr/bin/logger -t toastweb 'Could not schedule package refresh'; fi; true";
}};
"""


def configure_package_refresh(paths: Paths, enabled: bool) -> None:
    # Call only inside an ownership-checked installation transaction.
    if enabled:
        write_atomic(paths.package_unit, render_package_unit())
        write_atomic(paths.package_hook, render_package_hook())
    else:
        paths.package_hook.unlink(missing_ok=True)
        paths.package_unit.unlink(missing_ok=True)


def render_logrotate() -> str:
    return f"""{MARKER}
/var/log/toastweb/*.log {{
    daily
    maxsize 10M
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /bin/systemctl kill --kill-who=main --signal=USR1 {SERVICE} >/dev/null 2>&1 || true
    endscript
}}
"""


def load_state(paths: Paths) -> dict[str, Any] | None:
    try:
        state = read_json(paths.state)
    except ToastError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return None
        raise
    if state.get("managed_by") != OWNER:
        raise ToastError("Existing site.json is not owned by ToastWeb.")
    state["domain"] = normalize_domain(str(state.get("domain", "")))
    port = state.get("port", 0)
    if isinstance(port, bool) or not isinstance(port, int):
        raise ToastError("Invalid backend port in installation state.")
    validate_port(port)
    state["worker_connections"] = validate_connections(state.get("worker_connections", 512))
    state["keep_releases"] = validate_keep(state.get("keep_releases", 5))
    state["keep_backups"] = validate_keep(state.get("keep_backups", 5))
    if not isinstance(state.get("http_redirect", False), bool):
        raise ToastError("Invalid HTTP redirect policy in installation state.")
    state.setdefault("http_redirect", False)
    if not isinstance(state.get("package_upgrade_restart", False), bool):
        raise ToastError("Invalid package-upgrade restart policy in installation state.")
    state.setdefault("package_upgrade_restart", False)
    state["monitor"] = import_module("toastweb_monitor").normalize_monitor(state.get("monitor", {}))
    for key in ("active_release", "previous_release"):
        value = state.get(key)
        if value and not re.fullmatch(r"[A-Za-z0-9_-]+", str(value)):
            raise ToastError("Invalid release identifier in site state.")
    state["theme"] = state_theme(state)
    if state.get("previous_release"):
        state["previous_content_type"] = state.get("previous_content_type") or state.get("content_type", "builtin")
        state["previous_theme"] = state_theme(state, previous=True)
    return state


def state_theme(state: dict[str, Any], *, previous: bool = False) -> str | None:
    prefix = "previous_" if previous else ""
    if state.get(prefix + "content_type", "builtin") != "builtin":
        return None
    theme = state.get(prefix + "theme") or "notes"  # v0.1 installations had the notes template only.
    if not isinstance(theme, str) or theme not in THEMES:
        raise ToastError("Unknown template in installation state; no files changed.")
    return str(theme)


def choose_theme(domain: str, requested: str = "auto", state: dict[str, Any] | None = None) -> str:
    if requested != "auto":
        if requested not in THEMES:
            raise ToastError("Unknown theme. Choose docs, status, api, or legacy notes.")
        return requested
    if state and state.get("content_type", "builtin") == "builtin":
        return state_theme(state) or "notes"
    prefix = normalize_domain(domain).split(".", 1)[0]
    return prefix if prefix in {"docs", "status", "api"} else "docs"


def select_content(
    domain: str,
    requested: str,
    content_dir: str | None,
    state: dict[str, Any] | None = None,
) -> tuple[Path, str | None]:
    if content_dir:
        if requested != "auto":
            raise ToastError("--theme and --content-dir are mutually exclusive.")
        return Path(content_dir).resolve(), None
    if state and state.get("content_type") == "custom" and requested == "auto":
        raise ToastError("This site uses custom content. Supply --content-dir or explicitly choose --theme.")
    theme = choose_theme(domain, requested, state)
    source = BUNDLE / "site" if theme == "notes" else BUNDLE / "themes" / theme
    if not (source / "index.html").is_file():
        raise ToastError("Template bundle is incomplete; run from a complete ToastWeb checkout.")
    return source, theme


def site_metadata(
    title: str | None,
    description: str | None,
    theme: str | None,
    state: dict[str, Any] | None = None,
) -> tuple[str, str]:
    defaults = THEMES[theme or "docs"]
    old = state or {}
    return (
        validate_text(title if title is not None else old.get("title", defaults[0])),
        validate_text(description if description is not None else old.get("description", defaults[1])),
    )


def assert_owned(paths: Paths) -> None:
    for directory in (
        paths.config.parent,
        paths.app,
        paths.current.parent,
        paths.releases,
        paths.acme.parent,
        paths.acme,
        paths.logs,
        paths.backups,
        paths.release_records,
    ):
        if directory.is_symlink():
            raise ToastError(f"Refusing a symlink at a managed directory: {directory}")
    for path in paths.managed_files():
        if path.is_symlink():
            raise ToastError(f"Refusing a symlink at a managed file: {path}")
        if not path.exists():
            continue
        if path == paths.state:
            load_state(paths)
        elif MARKER not in path.read_text(encoding="utf-8")[:500]:
            raise ToastError(f"Refusing to replace a file not owned by ToastWeb: {path}")
    if paths.health_state.is_symlink():
        raise ToastError(f"Refusing a symlink at a managed file: {paths.health_state}")
    if paths.current.exists() and not paths.current.is_symlink():
        raise ToastError("The current site path already exists and is not a ToastWeb release symlink.")
    if paths.current.is_symlink() and not paths.current.resolve().is_relative_to(paths.releases.resolve()):
        raise ToastError("Current site symlink points outside ToastWeb releases.")
    owner_file = paths.app / ".toastweb-managed"
    if paths.app.exists() and (not owner_file.is_file() or owner_file.read_text(encoding="utf-8").strip() != OWNER):
        raise ToastError("Existing application directory is not a ToastWeb installation.")


def prepare_public_paths(paths: Paths) -> None:
    # Static files must remain traversable by Nginx workers even with root umask 077.
    # Backups/state/private keys are not included and keep restrictive permissions.
    directories = [
        paths.current.parent,
        paths.releases,
        paths.acme.parent,
        paths.acme,
        paths.acme / ".well-known",
        paths.acme / ".well-known/acme-challenge",
    ]
    for directory in directories:
        if directory.is_symlink():
            raise ToastError(f"Refusing a symlink in public data directories: {directory}")
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)


def _unused_release_paths(paths: Paths) -> tuple[str, Path, Path]:
    # Install and update hold the operation lock across ID selection and publication.
    for _ in range(10):
        release = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
        destination = paths.releases / release
        record = paths.release_records / (release + ".json")
        if not any(path.exists() or path.is_symlink() for path in (destination, record)):
            return release, destination, record
    raise ToastError("Could not allocate an unused release identifier; existing releases were not changed.")


def create_release(paths: Paths, source: Path, title: str, description: str, domain: str, *, builtin: bool) -> str:
    source = source.resolve()
    if not (source / "index.html").is_file():
        raise ToastError("Site content must contain index.html.")
    entries = list(source.rglob("*"))
    if any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in entries):
        raise ToastError("Site content cannot contain symlinks or special files.")
    if len(entries) > 20000 or sum(p.stat().st_size for p in entries if p.is_file()) > 100 * 1024 * 1024:
        raise ToastError("Site content exceeds the 20,000-entry / 100 MiB safety limit.")
    if any(part.startswith(".") for p in entries for part in p.relative_to(source).parts):
        raise ToastError("Hidden files/directories are not accepted in public site content.")
    prepare_public_paths(paths)
    if paths.release_records.is_symlink():
        raise ToastError("Release registry must not be a symlink.")
    release, destination, record = _unused_release_paths(paths)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=paths.releases))
    published = False
    try:
        shutil.copytree(source, staging, dirs_exist_ok=True)
        substitutions = {
            "{{SITE_TITLE}}": html.escape(title, quote=True),
            "{{SITE_DESCRIPTION}}": html.escape(description, quote=True),
            "{{DOMAIN}}": html.escape(domain, quote=True),
            "{{YEAR}}": str(dt.datetime.now(dt.timezone.utc).year),
            "{{BUILD_DATE}}": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "{{VERSION}}": VERSION,
        }
        for path in staging.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
            if builtin and path.suffix in {".html", ".xml", ".txt"}:
                text = path.read_text(encoding="utf-8")
                for key, value in substitutions.items():
                    text = text.replace(key, value)
                path.write_text(text, encoding="utf-8", newline="\n")
        staging.chmod(0o755)
        created_ns = time.time_ns()
        os.utime(staging, None)
        paths.release_records.mkdir(parents=True, exist_ok=True)
        paths.release_records.chmod(0o700)
        os.replace(staging, destination)
        published = True
        write_atomic(
            record,
            json.dumps({"managed_by": OWNER, "release": release, "created_at_ns": created_ns}) + "\n",
            0o600,
        )
    except BaseException:
        shutil.rmtree(destination if published else staging, ignore_errors=True)
        raise
    return release


def activate_release(paths: Paths, release: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", release):
        raise ToastError("Invalid release identifier.")
    target = paths.releases / release
    if target.is_symlink() or not (target / "index.html").is_file():
        raise ToastError("Release is missing or unsafe.")
    temporary = paths.current.with_name(".current-" + uuid.uuid4().hex[:8])
    try:
        temporary.symlink_to(target, target_is_directory=True)
        os.replace(temporary, paths.current)
    finally:
        if temporary.is_symlink():
            temporary.unlink()


class Transaction:
    """Recover project-owned config/content pointers, not APT or CA side effects."""

    def __init__(self, paths: Paths, *, manage_website: bool = True) -> None:
        self.paths = paths
        self.manage_website = manage_website
        self.backup = paths.backups / (
            dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
        )
        self.files: list[tuple[Path, Path | None]] = []
        self.old_link = os.readlink(paths.current) if manage_website and paths.current.is_symlink() else None
        self.had_app = manage_website and paths.app.exists()
        self.was_active = False
        self.was_enabled = False
        self.timer_was_active = False
        self.timer_was_enabled = False
        self.health_timer_was_active = False
        self.health_timer_was_enabled = False
        self.health_was_active = False

    def __enter__(self) -> Transaction:
        if self.paths.backups.is_symlink():
            raise ToastError("Backup root must not be a symlink.")
        if self.backup.exists() or self.backup.is_symlink():
            raise ToastError("Backup destination already exists.")
        self.paths.backups.mkdir(parents=True, exist_ok=True)
        self.paths.backups.chmod(0o700)
        if self.manage_website:
            self.was_active = run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0
            self.was_enabled = run(["systemctl", "is-enabled", "--quiet", SERVICE], check=False).returncode == 0
            self.timer_was_active = run(["systemctl", "is-active", "--quiet", RENEW_TIMER], check=False).returncode == 0
            self.timer_was_enabled = (
                run(["systemctl", "is-enabled", "--quiet", RENEW_TIMER], check=False).returncode == 0
            )
        self.health_timer_was_active = (
            run(["systemctl", "is-active", "--quiet", HEALTH_TIMER], check=False).returncode == 0
        )
        self.health_timer_was_enabled = (
            run(["systemctl", "is-enabled", "--quiet", HEALTH_TIMER], check=False).returncode == 0
        )
        self.health_was_active = run(["systemctl", "is-active", "--quiet", HEALTH_SERVICE], check=False).returncode == 0
        managed = (
            self.paths.managed_files()
            if self.manage_website
            else [
                self.paths.state,
                self.paths.health_unit,
                self.paths.health_timer,
                self.paths.health_state,
            ]
        )
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.paths.backups))
        staged_names: list[tuple[Path, str | None]] = []
        try:
            staging.chmod(0o700)
            for number, path in enumerate(managed):
                if path.is_symlink():
                    raise ToastError(f"Refusing a symlink at a managed file: {path}")
                name = str(number) if path.exists() else None
                if name is not None:
                    shutil.copy2(path, staging / name)
                staged_names.append((path, name))
            if self.had_app:
                if self.paths.app.is_symlink():
                    raise ToastError(f"Refusing a symlink at a managed directory: {self.paths.app}")
                shutil.copytree(self.paths.app, staging / "app")
            refs = release_references(read_json(self.paths.state)) if self.paths.state.exists() else set()
            if self.old_link is not None:
                refs.add(self.paths.current.resolve().name)
            created_ns = time.time_ns()
            scope = "website" if self.manage_website else "monitor"
            write_atomic(
                staging / "manifest.json",
                json.dumps(
                    {
                        "managed_by": OWNER,
                        "scope": scope,
                        "created_at_ns": created_ns,
                        "release_refs": sorted(refs),
                    }
                )
                + "\n",
                0o600,
            )
            os.utime(staging, None)
            staging.chmod(0o700)
            os.replace(staging, self.backup)
            self.backup.chmod(0o700)
            self.files = [(path, (self.backup / name) if name else None) for path, name in staged_names]
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> Literal[False]:
        if exc_type is None:
            print(f"Configuration backup: {self.backup}")
            return False
        print(f"Operation failed; restoring ToastWeb-owned files from {self.backup}", file=sys.stderr)
        try:
            if not self.health_timer_was_active:
                run(["systemctl", "stop", HEALTH_TIMER], check=False)
            if not self.health_timer_was_enabled:
                run(["systemctl", "disable", HEALTH_TIMER], check=False)
            if not self.health_was_active:
                run(["systemctl", "stop", HEALTH_SERVICE], check=False)
            if self.manage_website:
                if not self.timer_was_active:
                    run(["systemctl", "stop", RENEW_TIMER], check=False)
                if not self.timer_was_enabled:
                    run(["systemctl", "disable", RENEW_TIMER], check=False)
                if not self.was_active:
                    run(["systemctl", "stop", SERVICE], check=False)
                if not self.was_enabled:
                    run(["systemctl", "disable", SERVICE], check=False)
            for path, saved in self.files:
                if saved:
                    shutil.copy2(saved, path)
                elif path.exists():
                    path.unlink()
            if self.manage_website:
                if self.paths.current.is_symlink():
                    self.paths.current.unlink()
                if self.old_link is not None:
                    self.paths.current.symlink_to(self.old_link, target_is_directory=True)
                if self.paths.app.exists():
                    shutil.rmtree(self.paths.app)
                if self.had_app:
                    shutil.copytree(self.backup / "app", self.paths.app)
            run(["systemctl", "daemon-reload"], check=False)
            if self.manage_website and self.was_active:
                active = run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0
                if active:
                    run(["/usr/sbin/nginx", "-t", "-c", str(self.paths.config)])
                    run(["systemctl", "reload", SERVICE])
                else:
                    run(["systemctl", "start", SERVICE])
                    run(["/usr/sbin/nginx", "-t", "-c", str(self.paths.config)])
            if self.manage_website:
                if self.was_enabled:
                    run(["systemctl", "enable", SERVICE], check=False)
                if self.timer_was_enabled:
                    run(["systemctl", "enable", RENEW_TIMER], check=False)
                if self.timer_was_active:
                    run(["systemctl", "start", RENEW_TIMER], check=False)
            if self.health_timer_was_enabled:
                run(["systemctl", "enable", HEALTH_TIMER], check=False)
            if self.health_timer_was_active:
                run(["systemctl", "start", HEALTH_TIMER], check=False)
        except (OSError, ToastError) as rollback_error:
            print(f"Automatic recovery needs attention: {rollback_error}. Backup retained.", file=sys.stderr)
        return False


def release_references(snapshot: dict[str, Any]) -> set[str]:
    refs: set[str] = set()
    for key in ("active_release", "previous_release"):
        value = snapshot.get(key)
        if value:
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
                raise ToastError("Invalid release reference; refusing cleanup.")
            refs.add(value)
    return refs


def history_directories(root: Path) -> list[Path]:
    if root.is_symlink():
        raise ToastError(f"History root must not be a symlink: {root}")
    if not root.exists():
        return []
    return sorted(
        (p for p in root.iterdir() if RELEASE_ID.fullmatch(p.name) and not p.is_symlink() and p.is_dir()),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
        reverse=True,
    )


def checked_marker(path: Path) -> dict[str, Any] | None:
    if path.is_symlink():
        raise ToastError(f"History marker must not be a symlink: {path}")
    if not path.is_file():
        return None
    data = read_json(path)
    return data if data.get("managed_by") == OWNER else None


def safe_history_tree(root: Path, target: Path) -> None:
    if target.parent != root or target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
        raise ToastError("Unsafe cleanup path; no deletion performed.")
    for directory, dirs, files in os.walk(target, followlinks=False):
        if any((Path(directory) / name).is_symlink() for name in [*dirs, *files]):
            raise ToastError("History contains a symlink; inspect it manually before cleanup.")


def registered_releases(paths: Paths, releases: list[Path]) -> list[Path]:
    result: list[Path] = []
    for directory in releases:
        marker = checked_marker(paths.release_records / (directory.name + ".json"))
        if marker:
            if marker.get("release") != directory.name:
                raise ToastError("Release registry mismatch; refusing cleanup.")
            result.append(directory)
    return result


def backup_references(directory: Path, marker: dict[str, Any] | None) -> set[str]:
    if marker:
        refs = marker.get("release_refs")
        if not isinstance(refs, list) or any(
            not isinstance(r, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", r) for r in refs
        ):
            raise ToastError("Invalid backup references; refusing cleanup.")
        return set(refs)
    # v0.1/v0.2 used numbered snapshots: site.json was the second file.
    legacy = checked_marker(directory / "1")
    return release_references(legacy) if legacy else set()


def _record_timestamp_ns(directory: Path, marker: dict[str, Any]) -> int:
    if "created_at_ns" not in marker or marker["created_at_ns"] is None:
        return directory.stat().st_mtime_ns
    value = marker["created_at_ns"]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ToastError("Invalid history timestamp; refusing cleanup.")
    return value


def _backup_scope(marker: dict[str, Any]) -> str | None:
    # Some older releases wrote identical manifests for both backup types.
    if "scope" not in marker:
        return None
    scope = marker["scope"]
    if scope not in ("website", "monitor"):
        raise ToastError("Invalid backup scope; refusing cleanup.")
    return str(scope)


def prune_history(
    paths: Paths, keep_releases: int = 5, keep_backups: int = 5, *, apply: bool = False
) -> dict[str, Any]:
    """Called only under the operation lock. Unknown/legacy directories are retained."""
    validate_keep(keep_releases)
    validate_keep(keep_backups)
    if paths.release_records.is_symlink():
        raise ToastError("Release registry must not be a symlink.")
    state = load_state(paths)
    if not state:
        raise ToastError("No installation state; refusing cleanup.")
    releases = history_directories(paths.releases)
    backups = history_directories(paths.backups)
    release_markers: dict[str, dict[str, Any]] = {}
    for directory in releases:
        marker = checked_marker(paths.release_records / (directory.name + ".json"))
        if marker:
            if marker.get("release") != directory.name:
                raise ToastError("Release registry mismatch; refusing cleanup.")
            release_markers[directory.name] = marker
    owned_releases = sorted(
        (p for p in releases if p.name in release_markers),
        key=lambda p: (_record_timestamp_ns(p, release_markers[p.name]), p.name),
        reverse=True,
    )
    manifests: dict[str, dict[str, Any]] = {}
    for directory in backups:
        marker = checked_marker(directory / "manifest.json")
        if marker:
            manifests[directory.name] = marker
    scopes = {name: _backup_scope(marker) for name, marker in manifests.items()}
    registered_backups = sorted(
        (p for p in backups if p.name in manifests),
        key=lambda p: (_record_timestamp_ns(p, manifests[p.name]), p.name),
        reverse=True,
    )
    website_backups = [p for p in registered_backups if scopes[p.name] == "website"]
    monitor_backups = [p for p in registered_backups if scopes[p.name] == "monitor"]
    retained_backups = {p.name for p in website_backups[:keep_backups]} | {
        p.name for p in monitor_backups[:keep_backups]
    }
    unscoped_backups = {name for name, scope in scopes.items() if scope is None}
    retained_backups.update(unscoped_backups)
    retained_backups.update(p.name for p in backups if p.name not in manifests)
    protected = release_references(state)
    if paths.current.is_symlink():
        if not paths.current.resolve().is_relative_to(paths.releases.resolve()):
            raise ToastError("Current release points outside history; refusing cleanup.")
        protected.add(paths.current.resolve().name)
    for directory in backups:
        if directory.name not in retained_backups:
            continue
        protected.update(backup_references(directory, manifests.get(directory.name)))
    retained_releases = protected | {p.name for p in owned_releases[:keep_releases]}
    remove_releases = [p for p in owned_releases if p.name not in retained_releases]
    remove_backups = [p for p in registered_backups if p.name not in retained_backups]
    # Validate every deletion before changing anything; never follow nested links.
    for directory in remove_backups:
        safe_history_tree(paths.backups, directory)
    for directory in remove_releases:
        safe_history_tree(paths.releases, directory)
    report = {
        "applied": apply,
        "remove_releases": [p.name for p in remove_releases],
        "remove_backups": [p.name for p in remove_backups],
        "protected_releases": sorted(protected),
        "unregistered_releases_retained": len(releases) - len(owned_releases),
        "unregistered_backups_retained": len(backups) - len(registered_backups),
        "unscoped_backups_retained": len(unscoped_backups),
    }
    if apply:
        try:
            for directory in remove_backups:
                shutil.rmtree(directory)
            for directory in remove_releases:
                shutil.rmtree(directory)
                (paths.release_records / (directory.name + ".json")).unlink()
        except OSError as exc:
            raise ToastError(
                "History cleanup stopped after an I/O error and may be partially complete. Active content is unchanged."
            ) from exc
    return report


def post_success_cleanup(paths: Paths) -> None:
    # Publication has committed. Cleanup failure must not roll back a working site.
    try:
        state = load_state(paths)
        if state:
            prune_history(paths, state["keep_releases"], state["keep_backups"], apply=True)
    except (OSError, ToastError, ValueError) as exc:
        print(f"Warning: publication succeeded but history cleanup was skipped: {exc}", file=sys.stderr)


def set_http_redirect(args: argparse.Namespace, paths: Paths) -> None:
    require_host(paths)
    enabled = args.mode == "enable"
    if enabled and not args.confirm_public_https:
        raise ToastError(
            "First verify public HTTPS cutover, then explicitly pass --confirm-public-https. Local TLS readiness is not sufficient."
        )
    with operation_lock(paths):
        assert_owned(paths)
        state = load_state(paths)
        if not state:
            raise ToastError("ToastWeb is not installed.")
        with Transaction(paths):
            config = render_nginx(
                paths,
                state["domain"],
                state["port"],
                tls=True,
                modern_http2=modern_nginx(),
                ipv6=ipv6_available(),
                http_redirect=enabled,
                worker_connections=state["worker_connections"],
            )
            write_atomic(paths.config, config)
            run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)])
            run(["systemctl", "reload", SERVICE])
            state.update(
                http_redirect=enabled, version=VERSION, updated_at=dt.datetime.now(dt.timezone.utc).isoformat()
            )
            write_atomic(paths.state, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
        post_success_cleanup(paths)
    print(
        "HTTP redirect enabled for the configured domain."
        if enabled
        else "HTTP redirect disabled; non-ACME requests return 404."
    )


@contextlib.contextmanager
def operation_lock(paths: Paths) -> Iterator[None]:
    fcntl: Any = import_module("fcntl")  # Linux-only; rendering/tests can run elsewhere.
    path = paths.at("/run/lock/toastweb.lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OperationBusy("Another ToastWeb operation is already running.") from exc
        yield


@contextlib.contextmanager
def package_refresh_lock(paths: Paths) -> Iterator[None]:
    """Wait for both locks without holding the project lock while APT/dpkg runs."""
    deadline = time.monotonic() + 900
    while True:
        if package_manager_busy(paths):
            if time.monotonic() >= deadline:
                raise ToastError("Package manager stayed busy; no restart requested. Retry package-refresh later.")
            time.sleep(2)
            continue
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(operation_lock(paths))
            except OperationBusy:
                pass
            else:
                if not package_manager_busy(paths):
                    yield
                    return
        if time.monotonic() >= deadline:
            raise ToastError("Timed out waiting for a safe package-refresh window; no restart requested.")
        time.sleep(2)


def require_host(paths: Paths) -> None:
    if sys.platform != "linux" or getattr(os, "geteuid", lambda: 1)() != 0:
        raise ToastError("Deployment commands require root on a supported Linux VPS. Use plan for a safe preview.")
    values: dict[str, str] = {}
    for line in paths.at("/etc/os-release").read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip('"')
    if (values.get("ID"), values.get("VERSION_ID")) not in SUPPORTED:
        raise ToastError("V1 supports Debian 13 and Ubuntu 24.04 only; no changes made.")
    if not paths.at("/run/systemd/system").exists():
        raise ToastError("A running systemd host is required; containers without systemd are not supported.")


def local_addresses() -> set[str]:
    result = run(["ip", "-j", "address", "show"])
    try:
        records = json.loads(result.stdout)
        return {str(ipaddress.ip_address(info["local"])) for entry in records for info in entry.get("addr_info", [])}
    except (ValueError, KeyError, TypeError) as exc:
        raise ToastError("Cannot inspect local interface addresses.") from exc


def resolve_domain(domain: str) -> set[str]:
    try:
        return {
            str(ipaddress.ip_address(item[4][0])) for item in socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError) as exc:
        raise ToastError("Domain resolution failed; configure gray-cloud DNS before installing.") from exc


def check_dns(domain: str, expected: list[str]) -> set[str]:
    addresses = resolve_domain(domain)
    allowed = local_addresses()
    for value in expected:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ToastError("--expected-ip must be a valid IP address.") from exc
        if not address.is_global:
            raise ToastError("--expected-ip must be a public address.")
        allowed.add(str(address))
    if not addresses or any(not ipaddress.ip_address(a).is_global or a not in allowed for a in addresses):
        raise ToastError(
            "All resolved A/AAAA addresses must point to this VPS. Check DNS-only mode, stale AAAA records, or specify --expected-ip for NAT."
        )
    return addresses


def check_ports(port: int) -> None:
    main = run(["systemctl", "show", SERVICE, "--property=MainPID", "--value"], check=False).stdout.strip()
    for line in run(["ss", "-H", "-lntp"]).stdout.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            listening = int(fields[3].rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        if listening in {80, port} and not (main.isdecimal() and main != "0" and f"pid={main}," in line):
            raise ToastError(
                f"TCP {listening} is already used by another service; ToastWeb will not stop or replace it."
            )


def check_other_acme(paths: Paths, allowed: bool) -> None:
    standalone = False
    directory = paths.at("/etc/letsencrypt/renewal")
    if directory.exists():
        standalone = any(
            "authenticator = standalone" in p.read_text(encoding="utf-8")
            for p in directory.glob("*.conf")
            if not p.name.startswith("toastweb-")
        )
    cron = run(["crontab", "-l"], check=False).stdout if shutil.which("crontab") else ""
    legacy = paths.at("/root/.acme.sh/acme.sh").exists() or any(
        "acme.sh" in line for line in cron.splitlines() if not line.lstrip().startswith("#")
    )
    if (legacy or standalone) and not allowed:
        raise ToastError(
            "Existing ACME/standalone certificate automation detected. Review possible port-80 conflicts first, then explicitly pass --allow-existing-acme if safe. No existing jobs were changed."
        )


def ensure_dependencies(paths: Paths, *, package_upgrade_restart: bool = False) -> None:
    packages = ["nginx", "certbot", "openssl", "ca-certificates", "iproute2", "logrotate"]
    if package_upgrade_restart:
        packages.append("needrestart")
    missing = []
    for package in packages:
        status = run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", package], check=False)
        if status.returncode or not status.stdout.startswith("ii"):
            missing.append(package)
    if not missing:
        return
    nginx_unit = run(["systemctl", "show", "nginx.service", "--property=LoadState", "--value"], check=False)
    fresh_nginx = not paths.at("/usr/sbin/nginx").exists() and nginx_unit.stdout.strip() != "loaded"
    certbot_timer = run(["systemctl", "show", "certbot.timer", "--property=LoadState", "--value"], check=False)
    fresh_certbot = not paths.at("/usr/bin/certbot").exists() and certbot_timer.stdout.strip() != "loaded"
    policy = paths.at("/usr/sbin/policy-rc.d")
    if policy.exists() or policy.is_symlink():
        raise ToastError(
            "An existing policy-rc.d will not be replaced. Install nginx/certbot/openssl/ca-certificates/iproute2 with service auto-start controlled by your administrator, then rerun."
        )
    print("Installing required system packages; suppressing package-triggered service starts/restarts.")
    apt_env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
    run(["apt-get", "update"], timeout=600, env=apt_env)
    body = "#!/bin/sh\n# Temporary ToastWeb package-install guard\nexit 101\n"
    try:
        write_atomic(policy, body, 0o755)
        run(
            ["apt-get", "install", "-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold", *missing],
            timeout=900,
            env=apt_env,
        )
    finally:
        if policy.is_file() and policy.read_text(encoding="utf-8") == body:
            policy.unlink()
        if fresh_nginx and paths.at("/usr/sbin/nginx").exists():
            # Never disable a distribution service that existed before this operation.
            run(["systemctl", "disable", "nginx.service"])
        if fresh_certbot and paths.at("/usr/bin/certbot").exists():
            run(["systemctl", "disable", "--now", "certbot.timer"])


def package_manager_busy(paths: Paths) -> bool:
    """Observe POSIX record locks (APT does not use BSD flock); never retain them."""
    fcntl: Any = import_module("fcntl")
    for name in (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/apt/lists/lock",
        "/var/cache/apt/archives/lock",
    ):
        try:
            stream = paths.at(name).open("r+b")
        except FileNotFoundError:
            continue
        with stream:
            try:
                fcntl.lockf(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    return True
                raise
            fcntl.lockf(stream, fcntl.LOCK_UN)
    return False


def package_service_state() -> tuple[str, int, str]:
    result = run(["systemctl", "show", SERVICE, "--property=ActiveState,MainPID,UnitFileState"], timeout=10)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    try:
        return values["ActiveState"], int(values["MainPID"]), values["UnitFileState"]
    except (KeyError, ValueError) as exc:
        raise ToastError("Cannot determine ToastWeb service state; no restart requested.") from exc


def package_restart_needed() -> bool:
    # List mode cannot restart any service, regardless of the host's automatic mode.
    result = run(
        ["/usr/sbin/needrestart", "-b", "-r", "l", "-l"],
        check=False,
        timeout=120,
        env=dict(os.environ, LC_ALL="C", NEEDRESTART_MODE="l"),
    )
    lines = result.stdout.splitlines()
    if result.returncode or not any(line.startswith("NEEDRESTART-VER:") for line in lines):
        raise ToastError("needrestart list-mode detection failed; runtime update status is unknown.")
    return any(line.strip() == "NEEDRESTART-SVC: " + SERVICE for line in lines)


def verify_package_backend(state: dict[str, Any]) -> None:
    """A real, trusted loopback HTTPS HEAD, not just service-active or TCP-connect."""
    diagnostics = import_module("toastweb_diagnostics")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    try:
        with (
            socket.create_connection(("127.0.0.1", state["port"]), timeout=5) as tcp,
            context.wrap_socket(tcp, server_hostname=state["domain"]) as tls,
        ):
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {state['domain']}\r\nConnection: close\r\n\r\n".encode("ascii"))
            status = diagnostics.read_http_head_status(tls)
            if status is None:
                raise ToastError("Backend HTTPS returned invalid, incomplete or oversized HTTP response headers.")
            if status != 200:
                raise ToastError(f"Backend HTTPS returned HTTP {status}.")
    except OSError as exc:
        raise ToastError(f"Backend HTTPS verification failed ({type(exc).__name__}).") from exc


def verify_backend_ready(state: dict[str, Any], *, attempts: int = 3) -> None:
    """Retry the trusted loopback HTTPS HEAD probe across short reload/restart windows."""
    for attempt in range(attempts):
        try:
            verify_package_backend(state)
            return
        except ToastError:
            if attempt == attempts - 1:
                raise
            time.sleep(1)


def restart_package_service(paths: Paths, state: dict[str, Any], before: tuple[str, int, str]) -> None:
    if package_manager_busy(paths):
        raise ToastError(
            "Package manager became busy before restart; no restart requested. Retry package-refresh later."
        )
    run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)], timeout=15)
    if package_service_state() != before:
        print("ToastWeb service state changed during detection; no restart requested. Retry if needed.")
        return
    # try-restart does not start a service stopped concurrently by its administrator.
    run(["systemctl", "try-restart", SERVICE], timeout=60)
    after = package_service_state()
    if after[0] != "active" or after[1] <= 1 or after[1] == before[1]:
        raise ToastError("ToastWeb did not become active with a new master; inspect its journal. No forced start.")
    verify_backend_ready(state)
    if package_manager_busy(paths):
        raise ToastError("Another package operation started during refresh; retry after it finishes.")
    if package_restart_needed():
        raise ToastError("needrestart still reports a pending ToastWeb update after restart; inspect its journal.")
    print("ToastWeb restarted with a new master; trusted HTTPS HEAD passed and no pending runtime update reported.")


def package_refresh(paths: Paths) -> None:
    """Only refresh an already active, stale ToastWeb; never roll back distro packages."""
    require_host(paths)
    initial = load_state(paths)
    if not initial or not initial["package_upgrade_restart"]:
        print("Package-upgrade restarts are disabled; no service changed.")
        return
    with package_refresh_lock(paths):
        state = load_state(paths)
        if not state or not state["package_upgrade_restart"]:
            print("Package-upgrade restarts are disabled; no service changed.")
            return
        assert_owned(paths)
        before = package_service_state()
        if before[0] != "active" or before[1] <= 1 or before[2].startswith("masked"):
            print("ToastWeb is not active or is masked; it was not started or restarted.")
            return
        if not package_restart_needed():
            print("needrestart did not report a pending ToastWeb runtime update; no service changed.")
            return
        policy = paths.at("/usr/sbin/policy-rc.d")
        if policy.exists():
            allowed = run([str(policy), "toastweb-nginx", "restart"], check=False, timeout=10)
            if allowed.returncode:
                print("policy-rc.d did not allow a ToastWeb restart; no service changed.")
                return
        restart_package_service(paths, state, before)


def modern_nginx() -> bool:
    result = run(["/usr/sbin/nginx", "-v"])
    match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", result.stdout + result.stderr)
    if not match:
        raise ToastError("Cannot determine the installed Nginx version.")
    version = tuple(map(int, match.groups()))
    if version < (1, 19, 4):
        raise ToastError("Nginx 1.19.4+ is required for unknown-SNI rejection.")
    return version >= (1, 25, 1)


def ipv6_available() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::", 0))
        return True
    except OSError:
        return False


def install_bundle(paths: Paths) -> None:
    if paths.app.resolve() == BUNDLE:
        return
    try:
        paths.app.mkdir(parents=True, exist_ok=True)
        write_atomic(paths.app / ".toastweb-managed", OWNER + "\n")
        for filename in ("toastweb.py", "toastweb_diagnostics.py", "toastweb_monitor.py", "VERSION"):
            shutil.copy2(BUNDLE / filename, paths.app / filename)
        for folder in ("site", "themes"):
            destination = paths.app / folder
            if destination.exists():
                shutil.rmtree(destination)
            shutil.copytree(BUNDLE / folder, destination)
    except OSError as exc:
        raise ToastError("Cannot install the ToastWeb application bundle.") from exc


def http_probe(paths: Paths, domain: str, addresses: set[str], expected_ips: list[str] | None = None) -> None:
    relative = Path(".well-known/acme-challenge") / ("toastweb-probe-" + uuid.uuid4().hex)
    token = uuid.uuid4().hex
    challenge = paths.acme / relative
    explicit = {str(ipaddress.ip_address(value)) for value in expected_ips or []}
    local = local_addresses() if explicit else set()
    nat_only = explicit - local - {"127.0.0.1", "::1"}
    write_atomic(challenge, token)
    try:
        for address in sorted({"127.0.0.1", *addresses}):
            connection = http.client.HTTPConnection(address, 80, timeout=8)
            try:
                try:
                    connection.connect()
                except OSError as exc:
                    if address not in nat_only:
                        raise
                    print(
                        f"Warning: cannot connect to explicitly configured NAT address {address} from this host ({type(exc).__name__}); the CA must still validate it.",
                        file=sys.stderr,
                    )
                    continue
                connection.request("GET", "/" + relative.as_posix(), headers={"Host": domain})
                response = connection.getresponse()
                if response.status != 200 or response.read(128).decode("ascii") != token:
                    raise ToastError("HTTP-01 preflight returned an unexpected response.")
            except (OSError, http.client.HTTPException, UnicodeError) as exc:
                raise ToastError("HTTP-01 preflight failed; check port 80, DNS and routing.") from exc
            finally:
                connection.close()
    finally:
        challenge.unlink(missing_ok=True)


def certbot_command(paths: Paths, domain: str, email: str) -> list[str]:
    return [
        "certbot",
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--email",
        validate_email(email),
        "--webroot",
        "--webroot-path",
        str(paths.acme),
        "--preferred-challenges",
        "http",
        "--cert-name",
        "toastweb-" + normalize_domain(domain),
        "--domain",
        normalize_domain(domain),
        "--keep-until-expiring",
        "--key-type",
        "ecdsa",
    ]


def confirm(args: argparse.Namespace) -> None:
    for flag, prompt in (
        ("accept_tos", "Agree to the Let's Encrypt subscriber agreement (https://letsencrypt.org/repository/)?"),
        (
            "confirm_port_80",
            "Confirm public TCP 80 is allowed and may remain available for automatic renewal? ToastWeb will NOT change your firewall.",
        ),
    ):
        if getattr(args, flag):
            continue
        if args.non_interactive or not sys.stdin.isatty():
            raise ToastError("Explicit --accept-tos and --confirm-port-80 are required in non-interactive mode.")
        if input(prompt + " [y/N] ").strip().lower() not in {"y", "yes"}:
            raise ToastError("Cancelled before system changes.")


def install(args: argparse.Namespace, paths: Paths) -> None:
    require_host(paths)
    domain = normalize_domain(args.domain)
    email = validate_email(args.email)
    port = validate_port(args.port)
    with operation_lock(paths):
        assert_owned(paths)
        old = load_state(paths)
        if old and (old["domain"] != domain or old["port"] != port):
            raise ToastError(
                "V1 manages one site. Domain/port migration requires an explicit manual plan; existing service was not changed."
            )
        source, theme = select_content(domain, args.theme, args.content_dir, old)
        title, description = site_metadata(args.title, args.description, theme, old)
        policy = old or {}
        connections = validate_connections(
            args.worker_connections if args.worker_connections is not None else policy.get("worker_connections", 512)
        )
        keep_releases = validate_keep(
            args.keep_releases if args.keep_releases is not None else policy.get("keep_releases", 5)
        )
        keep_backups = validate_keep(
            args.keep_backups if args.keep_backups is not None else policy.get("keep_backups", 5)
        )
        redirect = policy.get("http_redirect", False)
        monitor = import_module("toastweb_monitor").normalize_monitor(policy.get("monitor", {}))
        if monitor["enabled"] and monitor["notify_command"]:
            validate_notifier(paths, monitor["notify_command"])
        package_restart = (
            args.package_upgrade_restart
            if args.package_upgrade_restart is not None
            else policy.get("package_upgrade_restart", False)
        )
        if theme is not None:
            print(
                "Warning: built-in templates are starter/self-check content with a recognizable shared layout. Use your own static content for production; removing branding does not remove fingerprints.",
                file=sys.stderr,
            )
        check_ports(port)
        addresses = check_dns(domain, args.expected_ip)
        check_other_acme(paths, args.allow_existing_acme)
        confirm(args)
        if not (source / "index.html").is_file():
            raise ToastError("Content source must contain index.html.")
        ensure_dependencies(paths, package_upgrade_restart=package_restart)
        modern = modern_nginx()
        ipv6 = ipv6_available()
        with Transaction(paths):
            install_bundle(paths)
            paths.logs.mkdir(parents=True, exist_ok=True)
            paths.acme.mkdir(parents=True, exist_ok=True)
            release = create_release(paths, source, title, description, domain, builtin=not args.content_dir)
            activate_release(paths, release)
            lineage = paths.lineage(domain)
            bootstrap_tls = bool(old and (lineage / "fullchain.pem").exists() and (lineage / "privkey.pem").exists())
            write_atomic(
                paths.config,
                render_nginx(
                    paths,
                    domain,
                    port,
                    tls=bootstrap_tls,
                    modern_http2=modern,
                    ipv6=ipv6,
                    http_redirect=redirect,
                    worker_connections=connections,
                ),
            )
            write_atomic(paths.unit, render_unit(connections))
            write_atomic(paths.renew_unit, render_renew_unit(domain))
            write_atomic(paths.renew_timer, render_renew_timer())
            write_atomic(
                paths.executable,
                f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 /usr/local/lib/toastweb/toastweb.py "$@"\n',
                0o755,
            )
            run(["systemctl", "daemon-reload"])
            # systemd creates RuntimeDirectory before ExecStartPre validates
            # a first install. An earlier manual -t cannot open its PID path.
            run(["systemctl", "enable", "--now", SERVICE])
            run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)])
            run(["systemctl", "reload", SERVICE])
            http_probe(paths, domain, addresses, args.expected_ip)
            print("HTTP preflight passed locally; only the CA can verify Internet-wide port-80 reachability.")
            run(certbot_command(paths, domain, email), timeout=600)
            if not (lineage / "fullchain.pem").is_file() or not (lineage / "privkey.pem").is_file():
                raise ToastError("Certbot did not create the expected certificate lineage.")
            write_atomic(
                paths.config,
                render_nginx(
                    paths,
                    domain,
                    port,
                    tls=True,
                    modern_http2=modern,
                    ipv6=ipv6,
                    http_redirect=redirect,
                    worker_connections=connections,
                ),
            )
            write_atomic(paths.hook, render_hook(domain), 0o755)
            write_atomic(paths.logrotate, render_logrotate())
            configure_package_refresh(paths, package_restart)
            configure_health_files(paths, monitor)
            run(["systemctl", "daemon-reload"])
            run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)])
            run(["systemctl", "reload", SERVICE])
            verify_backend_ready({"domain": domain, "port": port})
            run(["systemctl", "enable", "--now", RENEW_TIMER])
            state = {
                "managed_by": OWNER,
                "version": VERSION,
                "domain": domain,
                "email": email,
                "port": port,
                "worker_connections": connections,
                "http_redirect": redirect,
                "package_upgrade_restart": package_restart,
                "monitor": monitor,
                "keep_releases": keep_releases,
                "keep_backups": keep_backups,
                "title": title,
                "description": description,
                "content_type": "custom" if args.content_dir else "builtin",
                "theme": theme,
                "active_release": release,
                "previous_release": old.get("active_release") if old else None,
                "previous_content_type": old.get("content_type") if old else None,
                "previous_theme": state_theme(old) if old else None,
                "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            }
            write_atomic(paths.state, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
            if monitor["enabled"]:
                run(["systemctl", "enable", "--now", HEALTH_TIMER])
        post_success_cleanup(paths)
        print(f"Ready: HTTPS backend 127.0.0.1:{port}, SNI {domain}.")
        print("REALITY/DNS/firewall were NOT modified. Coordinate client SNI and Xray changes separately.")
        print("Next: sudo toastweb doctor && sudo toastweb renew-test")
    if package_restart:
        try:
            run(["systemctl", "--no-block", "start", PACKAGE_SERVICE], timeout=10)
        except ToastError:
            print("Warning: site installed, but the package refresh task could not be scheduled.", file=sys.stderr)


def update(args: argparse.Namespace, paths: Paths, *, rollback: bool = False) -> None:
    require_host(paths)
    with operation_lock(paths):
        assert_owned(paths)
        state = load_state(paths)
        if not state:
            raise ToastError("ToastWeb is not installed.")
        with Transaction(paths):
            previous = state["active_release"]
            previous_type = state.get("content_type", "builtin")
            previous_theme = state_theme(state)
            if rollback:
                release = state.get("previous_release")
                if not release:
                    raise ToastError("No previous content release is available.")
                restored_theme = state_theme(state, previous=True)
                state["content_type"] = state.get("previous_content_type") or previous_type
                state["theme"] = restored_theme
            else:
                source, theme = select_content(
                    state["domain"], getattr(args, "theme", None) or "auto", args.content_dir, state
                )
                release = create_release(
                    paths, source, state["title"], state["description"], state["domain"], builtin=not args.content_dir
                )
                state["content_type"] = "custom" if args.content_dir else "builtin"
                state["theme"] = theme
            activate_release(paths, release)
            run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)])
            run(["systemctl", "reload", SERVICE])
            state.update(
                active_release=release,
                previous_release=previous,
                previous_content_type=previous_type,
                previous_theme=previous_theme,
                version=VERSION,
                updated_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            )
            write_atomic(paths.state, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
        post_success_cleanup(paths)
        print(f"Active content release: {release}")


def status(paths: Paths) -> None:
    state = load_state(paths)
    if not state:
        raise ToastError("ToastWeb is not installed.")
    visible = {
        k: state.get(k)
        for k in (
            "version",
            "domain",
            "port",
            "worker_connections",
            "http_redirect",
            "package_upgrade_restart",
            "keep_releases",
            "keep_backups",
            "content_type",
            "theme",
            "previous_theme",
            "active_release",
            "previous_release",
            "updated_at",
        )
    }
    visible["monitor_enabled"] = state["monitor"]["enabled"]
    visible["service"] = run(["systemctl", "is-active", SERVICE], check=False).stdout.strip()
    visible["renewal_timer"] = run(["systemctl", "is-active", RENEW_TIMER], check=False).stdout.strip()
    print(json.dumps(visible, ensure_ascii=False, indent=2))


def collect_diagnostics(
    paths: Paths, state: dict[str, Any], *, warn_cert_days: int | None = None, dns_checks: bool = False
) -> dict[str, Any]:
    return import_module("toastweb_diagnostics").build_report(
        paths,
        state,
        run_command=run,
        warn_cert_days=state["monitor"]["warn_cert_days"] if warn_cert_days is None else warn_cert_days,
        dns_checks=dns_checks,
        service=SERVICE,
        renewal_timer=RENEW_TIMER,
    )


def doctor(
    paths: Paths, *, json_output: bool = False, warn_cert_days: int | None = None, dns_checks: bool = False
) -> int:
    diagnostics = import_module("toastweb_diagnostics")
    try:
        state = load_state(paths)
        if not state:
            raise ToastError("ToastWeb is not installed.")
        assert_owned(paths)
        report = collect_diagnostics(paths, state, warn_cert_days=warn_cert_days, dns_checks=dns_checks)
    except (ToastError, OSError, ValueError):
        report = {
            "schema_version": 1,
            "status": "error",
            "scope": "local_backend",
            "checks": [
                {
                    "id": "installation_state",
                    "level": "error",
                    "critical": True,
                    "message": "Installation state or ownership validation failed.",
                    "details": {},
                }
            ],
        }
    print(json.dumps(report, ensure_ascii=False, indent=2) if json_output else diagnostics.format_report(report))
    return diagnostics.report_exit_code(report)


def validate_notifier(paths: Paths, command: str) -> Path:
    """Only an explicitly configured, root-owned executable with trusted ancestors."""
    if (
        not command.startswith("/")
        or ".." in command.split("/")
        or any(ord(char) < 32 for char in command)
        or command == "/root"
        or command.startswith("/root/")
        or command == "/home"
        or command.startswith("/home/")
    ):
        raise ToastError("Notification command must be an absolute trusted path outside home directories.")
    target = paths.at(command)
    try:
        for entry in (target, *target.parents):
            if entry.is_symlink():
                raise ToastError("Notification command and its ancestors must not be symlinks.")
            metadata = entry.stat()
            if metadata.st_uid != 0 or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ToastError(
                    "Notification command and its ancestors must be root-owned and not group/world-writable."
                )
        metadata = target.stat()
    except OSError as exc:
        raise ToastError("Notification command or trusted parent could not be inspected.") from exc
    if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111 or metadata.st_mode & 0o077:
        raise ToastError("Notification command must be a private regular executable (for example root:root 0700).")
    return target


def configure_health_files(paths: Paths, settings: dict[str, Any], *, runtime_stopped: bool = False) -> None:
    monitoring = import_module("toastweb_monitor")
    if settings["enabled"]:
        write_atomic(paths.health_unit, monitoring.render_health_unit(MARKER))
        write_atomic(paths.health_timer, monitoring.render_health_timer(MARKER, settings["interval_seconds"]))
    else:
        # Reinstall also reconciles a disabled policy, but only for files already proved owned.
        if not runtime_stopped:
            if paths.health_timer.exists():
                run(["systemctl", "stop", HEALTH_TIMER])
                run(["systemctl", "disable", HEALTH_TIMER])
            if paths.health_unit.exists():
                run(["systemctl", "stop", HEALTH_SERVICE])
        paths.health_timer.unlink(missing_ok=True)
        paths.health_unit.unlink(missing_ok=True)


def set_monitor(args: argparse.Namespace, paths: Paths) -> None:
    require_host(paths)
    with operation_lock(paths):
        assert_owned(paths)
        state = load_state(paths)
        if not state:
            raise ToastError("ToastWeb is not installed.")
        old_notify = state["monitor"]["notify_command"]
        settings = dict(state["monitor"])
        settings["enabled"] = args.monitor_action == "enable"
        for option, key in (
            ("interval", "interval_seconds"),
            ("failures", "failure_threshold"),
            ("warn_cert_days", "warn_cert_days"),
            ("notify_command", "notify_command"),
        ):
            value = getattr(args, option, None)
            if value is not None:
                settings[key] = value
        if getattr(args, "clear_notifier", False):
            settings["notify_command"] = None
        settings = import_module("toastweb_monitor").normalize_monitor(settings)
        if settings["enabled"] and settings["notify_command"]:
            validate_notifier(paths, settings["notify_command"])
        changing_channel = old_notify != settings["notify_command"]
        # Lock before the snapshot and through commit/rollback. A running probe
        # holding the nonblocking lock makes the switch fail before any changes.
        delivery_lock = health_lock(paths) if changing_channel else contextlib.nullcontext()
        with delivery_lock, Transaction(paths, manage_website=False) as transaction:
            # Missing units are normal on first enable; a running probe must really stop.
            run(["systemctl", "stop", HEALTH_TIMER], check=transaction.health_timer_was_active)
            run(["systemctl", "stop", HEALTH_SERVICE], check=transaction.health_was_active)
            if not settings["enabled"]:
                run(["systemctl", "disable", HEALTH_TIMER], check=transaction.health_timer_was_enabled)
            if changing_channel:
                if paths.health_state.is_symlink():
                    raise ToastError("Refusing a symlink at the monitor state.")
                if paths.health_state.exists():
                    reset = import_module("toastweb_monitor").reset_delivery_state(read_json(paths.health_state))
                    write_atomic(paths.health_state, json.dumps(reset, ensure_ascii=False, indent=2) + "\n", 0o600)
            configure_health_files(paths, settings, runtime_stopped=True)
            state["monitor"] = settings
            state["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
            write_atomic(paths.state, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
            run(["systemctl", "daemon-reload"])
            if settings["enabled"]:
                run(["systemctl", "enable", "--now", HEALTH_TIMER])
        post_success_cleanup(paths)
    print("Local backend monitor " + ("enabled." if settings["enabled"] else "disabled."))
    print("No website/REALITY service was started, stopped or restarted by monitor configuration.")


@contextlib.contextmanager
def health_lock(paths: Paths) -> Iterator[None]:
    directory = paths.at("/run/toastweb-health")
    if directory.is_symlink():
        raise ToastError("Refusing a symlink at the monitor runtime directory.")
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    if sys.platform == "linux":
        metadata = directory.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ToastError("Monitor runtime directory must be private and root-owned.")
    lock_path = directory / "monitor.lock"
    if lock_path.is_symlink():
        raise ToastError("Refusing a symlink at the monitor lock.")
    fcntl: Any = import_module("fcntl")
    with lock_path.open("a", encoding="utf-8") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OperationBusy("Another monitor check is already running.") from exc
        yield


def _stdout_is_journal() -> bool:
    stream = os.environ.get("JOURNAL_STREAM", "")
    if ":" not in stream:
        return False
    device_text, inode_text = stream.split(":", 1)
    try:
        expected = (int(device_text), int(inode_text))
        stat_result = os.fstat(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return False
    return (stat_result.st_dev, stat_result.st_ino) == expected


def emit_syslog_event(event: dict[str, Any]) -> bool:
    try:
        syslog_mod: Any = import_module("syslog")
        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        priority = syslog_mod.LOG_INFO if event.get("kind") == "recovery" else syslog_mod.LOG_WARNING
        syslog_mod.openlog("toastweb-health", syslog_mod.LOG_PID, syslog_mod.LOG_DAEMON)
        try:
            syslog_mod.syslog(priority, payload)
        finally:
            syslog_mod.closelog()
        return True
    except (ImportError, OSError, ValueError):
        return False


def deliver_health_event(
    paths: Paths, settings: dict[str, Any], event: dict[str, Any], *, stdout_journal: bool = True
) -> bool:
    command = settings["notify_command"]
    if not command:
        return True if stdout_journal else emit_syslog_event(event)
    try:
        target = validate_notifier(paths, command)  # Revalidate at every delivery, not only configuration.
        result = subprocess.run(
            [str(target)],
            input=json.dumps(event, ensure_ascii=False) + "\n",
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired, ToastError):
        return False


def monitor_check(paths: Paths, *, json_output: bool = False) -> int:
    require_host(paths)
    state = load_state(paths)
    if not state:
        raise ToastError("ToastWeb is not installed.")
    if not state["monitor"]["enabled"]:
        print(json.dumps({"enabled": False, "status": "disabled"}))
        return 0
    monitoring = import_module("toastweb_monitor")
    diagnostics = import_module("toastweb_diagnostics")
    with health_lock(paths):
        state = load_state(paths)
        if not state:
            raise ToastError("ToastWeb is not installed.")
        if not state["monitor"]["enabled"]:
            print(json.dumps({"enabled": False, "status": "disabled"}))
            return 0
        assert_owned(paths)
        if paths.health_state.is_symlink():
            raise ToastError("Refusing a symlink at the monitor state.")
        previous = read_json(paths.health_state) if paths.health_state.exists() else None
        report = collect_diagnostics(paths, state)  # DNS is opt-in doctor-only, not a timer dependency.
        now = time.time()
        current, event = monitoring.advance(previous, report, state["monitor"], now=now)
        write_atomic(paths.health_state, json.dumps(current, ensure_ascii=False, indent=2) + "\n", 0o600)
        on_journal = _stdout_is_journal()
        command_configured = bool(state["monitor"]["notify_command"])
        delivered: bool | None = None
        if event:
            delivered = deliver_health_event(paths, state["monitor"], event, stdout_journal=on_journal)
        report["monitor"] = {
            "enabled": True,
            "event": event,
            "delivered": delivered,
            "channel": "command" if command_configured else "journal",
            "consecutive_failures": current["consecutive_failures"],
            "failure_threshold": state["monitor"]["failure_threshold"],
        }
        rendered = (
            json.dumps(report, ensure_ascii=False, indent=2)
            if json_output
            else diagnostics.format_report(report) + "\nMonitor: " + json.dumps(report["monitor"], ensure_ascii=False)
        )
        output_failed = False
        try:
            print(rendered, flush=True)
        except OSError:
            output_failed = True
            if event and not command_configured and on_journal:
                delivered = False
        if event:
            assert delivered is not None
            current = monitoring.record_delivery(current, event, success=delivered, now=now)
            write_atomic(paths.health_state, json.dumps(current, ensure_ascii=False, indent=2) + "\n", 0o600)
        return 1 if output_failed or delivered is False else diagnostics.report_exit_code(report)


def monitor_status(paths: Paths) -> None:
    state = load_state(paths)
    if not state:
        raise ToastError("ToastWeb is not installed.")
    settings = dict(state["monitor"])
    settings["notifier_configured"] = bool(settings.pop("notify_command"))
    if paths.health_state.is_symlink():
        raise ToastError("Refusing a symlink at the monitor state.")
    previous = read_json(paths.health_state) if paths.health_state.exists() else None
    # Validate all fields before displaying metadata, not just its ownership marker.
    if previous is not None:
        previous = import_module("toastweb_monitor").validate_runtime_state(previous)
    units: dict[str, str] = {}
    for label, unit in (("timer", HEALTH_TIMER), ("probe", HEALTH_SERVICE)):
        try:
            observed = run(["systemctl", "is-active", unit], check=False, timeout=8).stdout.strip()
        except ToastError:
            observed = "unknown"
        units[label] = (
            observed if observed in {"active", "inactive", "failed", "activating", "deactivating"} else "unknown"
        )
    print(
        json.dumps(
            {
                "settings": settings,
                "units": units,
                "last_check": {
                    key: previous.get(key) for key in ("last_checked_at", "last_level", "consecutive_failures")
                }
                if previous
                else None,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def renew_test(paths: Paths) -> None:
    require_host(paths)
    state = load_state(paths)
    if not state:
        raise ToastError("ToastWeb is not installed.")
    run(
        ["certbot", "renew", "--cert-name", "toastweb-" + state["domain"], "--dry-run", "--non-interactive"],
        timeout=600,
    )
    run(["/usr/sbin/nginx", "-t", "-c", str(paths.config)])
    print(
        "CA renewal dry-run passed. Existing production certificates were not replaced; deploy hooks are not exercised by this test."
    )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--version", action="version", version=VERSION)
    commands = result.add_subparsers(dest="command", required=True)
    for name in ("install", "plan"):
        sub = commands.add_parser(
            name, help="Install the site" if name == "install" else "Print a no-change deployment plan"
        )
        sub.add_argument("--domain")
        sub.add_argument("--email")
        sub.add_argument("--port", type=int, default=8443)
        sub.add_argument(
            "--worker-connections",
            type=int,
            help="64–8192; default 512 or existing setting; paired with a file-descriptor budget",
        )
        sub.add_argument(
            "--keep-releases",
            type=int,
            help="Keep at least this many registered releases (1–50; default 5), plus rollback dependencies",
        )
        sub.add_argument("--keep-backups", type=int, help="Keep this many registered backups (1–50; default 5)")
        sub.add_argument(
            "--theme",
            choices=["auto", *THEMES],
            default="auto",
            help="New sites infer docs/status/api from the first subdomain label; existing sites keep their theme",
        )
        sub.add_argument("--title", help="Site title; defaults to the selected theme or existing configuration")
        sub.add_argument(
            "--description", help="Site description; defaults to the selected theme or existing configuration"
        )
        sub.add_argument("--content-dir", help="A prebuilt static website containing index.html")
        sub.add_argument(
            "--expected-ip", action="append", default=[], help="Explicit public address for NAT; repeat if needed"
        )
        sub.add_argument(
            "--package-upgrade-restart",
            action=argparse.BooleanOptionalAction,
            default=None,
            help="Opt in to scoped package-update restarts; default off, or preserve the existing policy",
        )
        sub.add_argument("--accept-tos", action="store_true")
        sub.add_argument("--confirm-port-80", action="store_true")
        sub.add_argument("--allow-existing-acme", action="store_true")
        sub.add_argument("--non-interactive", action="store_true")
    sub = commands.add_parser("update", help="Publish static content without changing certificate or domain")
    sub.add_argument("--content-dir")
    sub.add_argument("--theme", choices=list(THEMES), help="Explicitly switch the built-in template")
    sub = commands.add_parser("http-redirect", help="Set HTTP redirect policy only after public HTTPS cutover")
    sub.add_argument("mode", choices=["enable", "disable"])
    sub.add_argument(
        "--confirm-public-https",
        action="store_true",
        help="Your explicit confirmation that public HTTPS serves this site; not an automatic probe",
    )
    sub = commands.add_parser("prune", help="Preview retention cleanup; deletes nothing unless --apply is specified")
    sub.add_argument("--keep-releases", type=int)
    sub.add_argument("--keep-backups", type=int)
    sub.add_argument("--apply", action="store_true")
    commands.add_parser("package-refresh", help="Apply pending runtime package updates to this active site only")
    sub = commands.add_parser("doctor", help="Read-only local diagnostics, not a REALITY authentication test")
    sub.add_argument("--json", action="store_true", dest="json_output")
    sub.add_argument("--warn-cert-days", type=int, choices=range(1, 91), metavar="1..90")
    sub.add_argument("--dns-checks", action="store_true", help="Opt in to public CAA/DNSSEC queries via dns.google")
    monitor = commands.add_parser("monitor", help="Configure/run the opt-in local backend health monitor")
    actions = monitor.add_subparsers(dest="monitor_action", required=True)
    sub = actions.add_parser("enable")
    sub.add_argument("--interval", type=int, choices=range(60, 3601), metavar="60..3600")
    sub.add_argument("--failures", type=int, choices=range(1, 11), metavar="1..10")
    sub.add_argument("--warn-cert-days", type=int, choices=range(1, 91), metavar="1..90")
    notifier = sub.add_mutually_exclusive_group()
    notifier.add_argument("--notify-command", help="Absolute root-owned executable; receives safe event JSON on stdin")
    notifier.add_argument("--clear-notifier", action="store_true", help="Use journal only")
    actions.add_parser("disable")
    actions.add_parser("status")
    sub = actions.add_parser("check")
    sub.add_argument("--json", action="store_true", dest="json_output")
    for name in ("rollback", "status", "renew-test"):
        commands.add_parser(name)
    return result


def load_plan_state(paths: Paths) -> tuple[dict[str, Any] | None, Literal["loaded", "absent", "unreadable"]]:
    try:
        state = load_state(paths)
    except PermissionError:
        return None, "unreadable"
    except ToastError as exc:
        if isinstance(exc.__cause__, PermissionError):
            return None, "unreadable"
        raise
    return state, "loaded" if state is not None else "absent"


def build_plan(args: argparse.Namespace, paths: Paths) -> dict[str, Any]:
    old, state_source = load_plan_state(paths)
    if old and (old["domain"] != args.domain or old["port"] != args.port):
        raise ToastError(
            "V1 manages one site. Domain/port migration requires an explicit manual plan; existing service was not changed."
        )
    _, theme = select_content(args.domain, args.theme, args.content_dir, old)
    title, description = site_metadata(args.title, args.description, theme, old)
    policy = old or {}
    connections = validate_connections(
        args.worker_connections if args.worker_connections is not None else policy.get("worker_connections", 512)
    )
    keep_releases = validate_keep(
        args.keep_releases if args.keep_releases is not None else policy.get("keep_releases", 5)
    )
    keep_backups = validate_keep(args.keep_backups if args.keep_backups is not None else policy.get("keep_backups", 5))
    package_restart = (
        args.package_upgrade_restart
        if args.package_upgrade_restart is not None
        else policy.get("package_upgrade_restart", False)
    )
    monitor = import_module("toastweb_monitor").normalize_monitor(policy.get("monitor", {}))
    return {
        "version": VERSION,
        "domain": args.domain,
        "theme": theme,
        "title": title,
        "description": description,
        "theme_policy": "auto preserves the existing theme on reinstall",
        "https_backend": f"127.0.0.1:{args.port}",
        "http_validation_port": 80,
        "certificate_method": "HTTP-01 webroot",
        "worker_connections": connections,
        "file_descriptor_limit": file_limit(connections),
        "http_redirect": bool(policy.get("http_redirect", False)),
        "package_upgrade_restart": bool(package_restart),
        "package_restart_policy": "default off; reinstall preserves the existing policy unless explicit",
        "monitor_enabled": bool(monitor["enabled"]),
        "monitor_policy": "default off; existing monitoring settings are preserved on reinstall",
        "existing_state": state_source,
        "warnings": (
            ["Existing site configuration is unreadable; using first-install defaults and explicit options only."]
            if state_source == "unreadable"
            else []
        ),
        "keep_releases": keep_releases,
        "keep_backups": keep_backups,
        "service": SERVICE,
        "changes": [
            "APT dependencies",
            "ToastWeb-owned files/service",
            "ToastWeb certificate",
            "ToastWeb renewal timer",
        ],
        "never_changes": ["DNS", "Xray/x-ui", "subscriptions", "firewall", "kernel parameters"],
        "executed": False,
    }


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    paths = Paths()
    try:
        if args.command in {"install", "plan"}:
            for name, prompt in (("domain", "Website domain"), ("email", "Certificate contact email")):
                if not getattr(args, name):
                    if args.non_interactive or not sys.stdin.isatty():
                        raise ToastError(f"--{name} is required without an interactive terminal.")
                    setattr(args, name, input(prompt + ": ").strip())
            args.domain = normalize_domain(args.domain)
            args.email = validate_email(args.email)
            validate_port(args.port)
            if args.worker_connections is not None:
                validate_connections(args.worker_connections)
            for value in (args.keep_releases, args.keep_backups):
                if value is not None:
                    validate_keep(value)
            if args.title is not None:
                validate_text(args.title)
            if args.description is not None:
                validate_text(args.description)
        if args.command == "plan":
            print(json.dumps(build_plan(args, paths), ensure_ascii=False, indent=2))
        elif args.command == "install":
            install(args, paths)
        elif args.command in {"update", "rollback"}:
            update(args, paths, rollback=args.command == "rollback")
        elif args.command == "status":
            status(paths)
        elif args.command == "doctor":
            return doctor(
                paths, json_output=args.json_output, warn_cert_days=args.warn_cert_days, dns_checks=args.dns_checks
            )
        elif args.command == "monitor":
            if args.monitor_action in {"enable", "disable"}:
                set_monitor(args, paths)
            elif args.monitor_action == "check":
                return monitor_check(paths, json_output=args.json_output)
            else:
                monitor_status(paths)
        elif args.command == "renew-test":
            renew_test(paths)
        elif args.command == "package-refresh":
            package_refresh(paths)
        elif args.command == "http-redirect":
            set_http_redirect(args, paths)
        elif args.command == "prune":
            require_host(paths)
            with operation_lock(paths):
                assert_owned(paths)
                state = load_state(paths)
                if not state:
                    raise ToastError("ToastWeb is not installed.")
                report = prune_history(
                    paths,
                    args.keep_releases if args.keep_releases is not None else state["keep_releases"],
                    args.keep_backups if args.keep_backups is not None else state["keep_backups"],
                    apply=args.apply,
                )
                print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except (ToastError, OSError, ValueError) as exc:
        print(f"ToastWeb: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("ToastWeb: cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
