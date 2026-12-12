#!/usr/bin/env python3
"""Validate malabar-registry index.json and (optionally) fetch pinned plugins.

Mirrors the validation rules enforced by malabar-core's MarketplaceRegistry so
broken or unsafe PRs are rejected before merge. Zero external dependencies.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.parse
from typing import Any

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ENTRY_JS_BYTES = 2 * 1024 * 1024
GIT_TIMEOUT_SECS = 30

ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
CMD_RE = re.compile(r"^[a-z0-9_-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

VALID_ROOM_SCOPES = {"any", "group_only", "dm_only"}
VALID_CONFIG_TYPES = {"string", "number", "boolean"}
VALID_PLATFORM_CAPS = {
    "send_text",
    "reply",
    "mentions",
    "reactions",
    "polls",
    "media_receive",
    "media_send",
    "delete_message",
    "edit_message",
    "group_moderation",
    "dm_initiate",
}
VALID_HOOKS = {"on_message", "on_member_join", "on_member_leave", "on_reaction"}
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}


class ValidationError(Exception):
    pass


def is_blocked_hostname(host: str) -> bool:
    h = host.rstrip(".").lower()
    if h in BLOCKED_HOSTNAMES:
        return True
    return h.endswith((".localhost", ".local", ".internal"))


def is_blocked_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_global


def validate_safe_relative_path(rel: str, label: str = "path") -> pathlib.PurePosixPath:
    if not isinstance(rel, str) or not rel.strip() or "\\" in rel or "\0" in rel:
        raise ValidationError(f"{label} must be a non-empty relative path")
    p = pathlib.PurePosixPath(rel)
    if p.is_absolute():
        raise ValidationError(f"absolute {label} not allowed: '{rel}'")
    parts = [part for part in p.parts if part != "."]
    if not parts or any(part == ".." for part in parts):
        raise ValidationError(f"path traversal not allowed in {label}: '{rel}'")
    return pathlib.PurePosixPath(*parts)


def validate_git_repo_url(repo_url: str, allow_file: bool = False) -> None:
    if not isinstance(repo_url, str):
        raise ValidationError("repo_url must be a string")
    trimmed = repo_url.strip()
    if not trimmed or trimmed.startswith("-") or any(c.isspace() for c in trimmed):
        raise ValidationError(f"invalid git repo URL '{repo_url}'")
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme == "https":
        if parsed.username is not None or parsed.password is not None:
            raise ValidationError("git repo URLs with embedded credentials are not allowed")
        host = parsed.hostname
        if not host:
            raise ValidationError(f"git repo URL missing host: '{repo_url}'")
        if is_blocked_hostname(host) or is_blocked_ip(host):
            raise ValidationError(f"git repo host '{host}' is blocked by SSRF policy")
    elif parsed.scheme == "file" and allow_file:
        return
    else:
        raise ValidationError(
            f"unsupported git repo URL scheme '{parsed.scheme}' in '{repo_url}' (only https:// is allowed)"
        )


def validate_http_domain_pattern(domain: str) -> None:
    if not isinstance(domain, str):
        raise ValidationError("http domain pattern must be a string")
    trimmed = domain.strip()
    if trimmed == "*":
        return
    if (
        not trimmed
        or any(c.isspace() for c in trimmed)
        or "://" in trimmed
        or any(ch in trimmed for ch in "/:?#@")
    ):
        raise ValidationError(f"invalid http domain requirement '{domain}'")
    if trimmed.startswith("*."):
        host_part = trimmed[2:]
        if not host_part or "*" in host_part or "." not in host_part:
            raise ValidationError(f"invalid wildcard http domain requirement '{domain}'")
    elif "*" in trimmed:
        raise ValidationError(f"invalid wildcard http domain requirement '{domain}'")
    else:
        host_part = trimmed

    host_lc = host_part.rstrip(".").lower()
    if not host_lc or is_blocked_hostname(host_lc) or is_blocked_ip(host_lc):
        raise ValidationError(f"blocked or empty http domain requirement '{domain}'")
    for label in host_lc.split("."):
        if not HOST_LABEL_RE.match(label):
            raise ValidationError(f"invalid hostname label in http domain requirement '{domain}'")


def validate_index_data(data: Any, allow_file: bool = False) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValidationError("index root must be a JSON object")
    version = data.get("version", 1)
    if type(version) is not int or version != 1:
        raise ValidationError(f"unsupported index version: {version!r} (expected 1)")
    plugins = data.get("plugins")
    if not isinstance(plugins, list):
        raise ValidationError("'plugins' must be a JSON array")

    seen_ids: set[str] = set()
    for i, entry in enumerate(plugins):
        if not isinstance(entry, dict):
            raise ValidationError(f"plugins[{i}] must be an object")
        pid = entry.get("id")
        if not isinstance(pid, str) or not ID_RE.match(pid):
            raise ValidationError(f"plugins[{i}]: invalid plugin id {pid!r}")
        if pid in seen_ids:
            raise ValidationError(f"duplicate plugin id '{pid}'")
        seen_ids.add(pid)

        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValidationError(f"plugin '{pid}': 'name' must be a non-empty string")

        ver = entry.get("version")
        if not isinstance(ver, str) or not SEMVER_RE.match(ver):
            raise ValidationError(f"plugin '{pid}': invalid semver version {ver!r}")

        desc = entry.get("description", "")
        if not isinstance(desc, str):
            raise ValidationError(f"plugin '{pid}': 'description' must be a string")

        validate_git_repo_url(entry.get("repo_url", ""), allow_file=allow_file)

        sha = entry.get("pinned_sha")
        if not isinstance(sha, str) or not SHA_RE.match(sha):
            raise ValidationError(
                f"plugin '{pid}': pinned_sha must be a 40-char lowercase commit SHA, got {sha!r}"
            )

        subdir = entry.get("subdir")
        if subdir is not None:
            validate_safe_relative_path(subdir, label=f"plugin '{pid}' subdir")

        cats = entry.get("categories", [])
        if not isinstance(cats, list) or not all(isinstance(c, str) and c.strip() for c in cats):
            raise ValidationError(f"plugin '{pid}': 'categories' must be an array of non-empty strings")

        verified = entry.get("verified", True)
        if type(verified) is not bool:
            raise ValidationError(f"plugin '{pid}': 'verified' must be a boolean")

    return plugins


def validate_manifest(manifest: Any, expected_id: str, expected_version: str) -> list[str]:
    if not isinstance(manifest, dict):
        raise ValidationError("plugin.json root must be a JSON object")

    pid = manifest.get("id")
    if not isinstance(pid, str) or not ID_RE.match(pid):
        raise ValidationError(f"invalid manifest id {pid!r}")
    if pid != expected_id:
        raise ValidationError(f"manifest id '{pid}' does not match index id '{expected_id}'")

    ver = manifest.get("version")
    if not isinstance(ver, str) or not SEMVER_RE.match(ver):
        raise ValidationError(f"invalid manifest version {ver!r}")
    if ver != expected_version:
        raise ValidationError(
            f"manifest version '{ver}' does not match index version '{expected_version}'"
        )

    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("manifest 'name' must be a non-empty string")

    entry = manifest.get("entry")
    validate_safe_relative_path(entry, label="manifest entry")

    scope = manifest.get("room_scope", "any")
    if scope not in VALID_ROOM_SCOPES:
        raise ValidationError(f"invalid room_scope {scope!r}")

    commands = manifest.get("commands", [])
    if not isinstance(commands, list):
        raise ValidationError("manifest 'commands' must be an array")
    seen_cmds: set[str] = set()
    for cmd in commands:
        if not isinstance(cmd, dict):
            raise ValidationError("each command spec must be an object")
        cname = cmd.get("name")
        if not isinstance(cname, str) or not CMD_RE.match(cname):
            raise ValidationError(f"invalid command name {cname!r}")
        if cname in seen_cmds:
            raise ValidationError(f"duplicate command '{cname}'")
        seen_cmds.add(cname)

    config = manifest.get("config", [])
    if not isinstance(config, list):
        raise ValidationError("manifest 'config' must be an array")
    seen_cfg: set[str] = set()
    for cfg in config:
        if not isinstance(cfg, dict):
            raise ValidationError("each config field must be an object")
        key = cfg.get("key")
        if not isinstance(key, str) or not CMD_RE.match(key):
            raise ValidationError(f"invalid config key {key!r}")
        if key in seen_cfg:
            raise ValidationError(f"duplicate config key '{key}'")
        seen_cfg.add(key)

        ftype = cfg.get("type")
        if ftype not in VALID_CONFIG_TYPES:
            raise ValidationError(f"invalid config field type {ftype!r} for '{key}'")

        secret = cfg.get("secret", False)
        if type(secret) is not bool:
            raise ValidationError(f"config '{key}': 'secret' must be a boolean")

        default = cfg.get("default")
        if secret and default is not None:
            raise ValidationError(f"secret config field '{key}' must not specify a plaintext default")
        if default is not None:
            type_ok = (
                (ftype == "string" and isinstance(default, str))
                or (ftype == "number" and isinstance(default, (int, float)) and type(default) is not bool)
                or (ftype == "boolean" and type(default) is bool)
            )
            if not type_ok:
                raise ValidationError(f"default value for config key '{key}' does not match type '{ftype}'")

    warnings: list[str] = []
    requires = manifest.get("requires", {})
    if not isinstance(requires, dict):
        raise ValidationError("manifest 'requires' must be an object")

    for cap in requires.get("platform", []):
        if cap not in VALID_PLATFORM_CAPS:
            raise ValidationError(f"unknown platform capability {cap!r}")

    hooks = requires.get("hooks", [])
    if not isinstance(hooks, list):
        raise ValidationError("manifest 'requires.hooks' must be an array")
    for hook in hooks:
        if hook not in VALID_HOOKS:
            raise ValidationError(f"unknown hook kind {hook!r}")
    if hooks:
        warnings.append(f"passive hooks: {', '.join(hooks)}")

    http_domains = requires.get("http", [])
    if not isinstance(http_domains, list):
        raise ValidationError("manifest 'requires.http' must be an array")
    for domain in http_domains:
        validate_http_domain_pattern(domain)
        if domain.strip() == "*":
            warnings.append("WILDCARD HTTP ('*') requested — requires careful security review")

    return warnings


def run_git(cwd: pathlib.Path, args: list[str], allow_file: bool = False) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "https:file" if allow_file else "https",
        }
    )
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "init.templateDir=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "credential.helper=",
        "-c",
        "protocol.ext.allow=never",
        *args,
    ]
    res = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECS,
        check=False,
    )
    if res.returncode != 0:
        raise ValidationError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout.strip()


def verify_checked_out_plugin(
    entry: dict[str, Any], checkout_root: pathlib.Path
) -> list[str]:
    pid = entry["id"]
    real_checkout = checkout_root.resolve()
    subdir = entry.get("subdir")
    plugin_dir = checkout_root / validate_safe_relative_path(subdir) if subdir else checkout_root
    real_plugin_dir = plugin_dir.resolve()
    try:
        real_plugin_dir.relative_to(real_checkout)
    except ValueError as exc:
        raise ValidationError(f"plugin '{pid}' directory escapes checkout root") from exc

    manifest_path = real_plugin_dir / "plugin.json"
    if not manifest_path.exists():
        raise ValidationError(f"plugin '{pid}': missing plugin.json in {subdir or '.'}")
    real_manifest = manifest_path.resolve()
    try:
        real_manifest.relative_to(real_plugin_dir)
    except ValueError as exc:
        raise ValidationError(f"plugin '{pid}': plugin.json symlink escapes plugin directory") from exc
    if not real_manifest.is_file():
        raise ValidationError(f"plugin '{pid}': plugin.json is not a regular file")
    if real_manifest.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValidationError(f"plugin '{pid}': plugin.json exceeds {MAX_MANIFEST_BYTES} bytes")

    try:
        manifest = json.loads(real_manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"plugin '{pid}': invalid plugin.json: {exc}") from exc

    warnings = validate_manifest(manifest, expected_id=pid, expected_version=entry["version"])

    entry_rel = validate_safe_relative_path(manifest["entry"], label="manifest entry")
    entry_path = real_plugin_dir / entry_rel
    if not entry_path.exists():
        raise ValidationError(f"plugin '{pid}': missing entry file '{manifest['entry']}'")
    real_entry = entry_path.resolve()
    try:
        real_entry.relative_to(real_plugin_dir)
    except ValueError as exc:
        raise ValidationError(f"plugin '{pid}': entry file escapes plugin directory") from exc
    if not real_entry.is_file():
        raise ValidationError(f"plugin '{pid}': entry file is not a regular file")
    if real_entry.stat().st_size > MAX_ENTRY_JS_BYTES:
        raise ValidationError(f"plugin '{pid}': entry JS exceeds {MAX_ENTRY_JS_BYTES} bytes")
    real_entry.read_text(encoding="utf-8")  # Ensure valid UTF-8

    if entry.get("verified", True):
        warnings.append("verified: true")
    return warnings


def fetch_and_verify_plugins(
    plugins: list[dict[str, Any]], allow_file: bool = False
) -> dict[str, list[str]]:
    # Deduplicate (repo_url, pinned_sha) checkouts when multiple plugins share one repo commit.
    cache: dict[tuple[str, str], pathlib.Path] = {}
    notes: dict[str, list[str]] = {}
    with tempfile.TemporaryDirectory(prefix="malabar-registry-check-") as tmp:
        tmp_path = pathlib.Path(tmp)
        for idx, entry in enumerate(plugins):
            key = (entry["repo_url"], entry["pinned_sha"])
            checkout_root = cache.get(key)
            if checkout_root is None:
                checkout_root = tmp_path / f"repo-{idx}"
                checkout_root.mkdir()
                run_git(checkout_root, ["init", "--quiet"], allow_file=allow_file)
                run_git(
                    checkout_root,
                    ["remote", "add", "origin", "--", entry["repo_url"]],
                    allow_file=allow_file,
                )
                run_git(
                    checkout_root,
                    ["fetch", "--quiet", "--depth", "1", "origin", entry["pinned_sha"]],
                    allow_file=allow_file,
                )
                fetched = run_git(checkout_root, ["rev-parse", "FETCH_HEAD"], allow_file=allow_file)
                if fetched != entry["pinned_sha"]:
                    raise ValidationError(
                        f"plugin '{entry['id']}': fetched {fetched} != pinned {entry['pinned_sha']}"
                    )
                run_git(checkout_root, ["checkout", "--quiet", "FETCH_HEAD"], allow_file=allow_file)
                cache[key] = checkout_root

            notes[entry["id"]] = verify_checked_out_plugin(entry, checkout_root)
    return notes


def run_self_tests() -> None:
    def expect_err(fn: Any, label: str) -> None:
        try:
            fn()
        except ValidationError:
            return
        raise AssertionError(f"expected ValidationError for {label}")

    valid_sha = "a" * 40
    good_index = {
        "version": 1,
        "plugins": [
            {
                "id": "demo",
                "name": "Demo",
                "version": "1.0.0",
                "repo_url": "https://github.com/example/demo.git",
                "pinned_sha": valid_sha,
            }
        ],
    }
    assert len(validate_index_data(good_index)) == 1

    # Floating refs, short SHAs, non-HTTPS, and SSRF targets must fail.
    for bad_sha in ("main", "deadbeef", "A" * 40):
        bad = {"version": 1, "plugins": [{**good_index["plugins"][0], "pinned_sha": bad_sha}]}
        expect_err(lambda b=bad: validate_index_data(b), f"bad sha {bad_sha}")

    for bad_url in (
        "http://github.com/a/b.git",
        "git@github.com:a/b.git",
        "file:///tmp/repo",
        "https://user:pass@github.com/a/b.git",
        "https://127.0.0.1/a/b.git",
        "https://localhost/a/b.git",
        "https://[::ffff:127.0.0.1]/a/b.git",
    ):
        expect_err(lambda u=bad_url: validate_git_repo_url(u), f"bad url {bad_url}")

    # Manifest checks: secret default, traversal, SSRF HTTP domain, wildcard warning.
    expect_err(
        lambda: validate_manifest(
            {
                "id": "demo",
                "name": "Demo",
                "version": "1.0.0",
                "entry": "../escape.js",
            },
            "demo",
            "1.0.0",
        ),
        "entry path traversal",
    )
    expect_err(
        lambda: validate_manifest(
            {
                "id": "demo",
                "name": "Demo",
                "version": "1.0.0",
                "entry": "index.js",
                "config": [{"key": "tok", "type": "string", "secret": True, "default": "leak"}],
            },
            "demo",
            "1.0.0",
        ),
        "secret default",
    )
    expect_err(
        lambda: validate_http_domain_pattern("169.254.169.254"),
        "metadata IP in http domain",
    )
    warns = validate_manifest(
        {
            "id": "demo",
            "name": "Demo",
            "version": "1.0.0",
            "entry": "index.js",
            "requires": {"http": ["*"], "hooks": ["on_message"]},
        },
        "demo",
        "1.0.0",
    )
    assert any("WILDCARD" in w for w in warns) and any("on_message" in w for w in warns)
    print("All validator self-tests passed.")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Validate malabar-registry index.json")
    parser.add_argument("index", nargs="?", default="index.json", help="Path to index.json")
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Shallow-fetch each pinned repo commit and validate plugin.json + entry JS",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in unit assertions and exit",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        run_self_tests()
        return 0

    index_path = pathlib.Path(args.index)
    if not index_path.is_file():
        print(f"ERROR: index file not found: {index_path}", file=sys.stderr)
        return 1
    if index_path.stat().st_size > MAX_INDEX_BYTES:
        print(f"ERROR: {index_path} exceeds {MAX_INDEX_BYTES} byte limit", file=sys.stderr)
        return 1

    try:
        raw = json.loads(index_path.read_text(encoding="utf-8"))
        plugins = validate_index_data(raw)
        print(f"Schema OK: {len(plugins)} plugin(s) in {index_path}")
        if args.fetch:
            notes = fetch_and_verify_plugins(plugins)
            for p in plugins:
                pid = p["id"]
                extra = f" [{'; '.join(notes[pid])}]" if notes.get(pid) else ""
                print(f"  OK {pid}@{p['version']} ({p['pinned_sha'][:10]}){extra}")
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
