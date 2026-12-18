#!/usr/bin/env python3
"""Check every app has what Home Assistant needs, and that nothing personal slipped in. Needs PyYAML."""

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ("name", "version", "slug", "description", "arch")
PERSONAL = {
    "MAC address": re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I),
    "email address": re.compile(r"\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b", re.I),
    "GitHub token": re.compile(r"\b(?:ghp_|github_pat_)\w+"),
    "private key": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
}

problems = []
slugs = {}
if not yaml.safe_load((ROOT / "repository.yaml").read_text()).get("name"):
    problems.append("repository.yaml: name is missing")

apps = sorted(p.parent for p in ROOT.glob("*/config.yaml"))
for app in apps:
    config = yaml.safe_load((app / "config.yaml").read_text())
    for key in REQUIRED:
        if not config.get(key):
            problems.append(f"{app.name}/config.yaml: {key} is missing")
    if not isinstance(config.get("version"), str):
        problems.append(f"{app.name}/config.yaml: version must be in quotes")
    if config.get("slug") in slugs:
        problems.append(f"{app.name}: slug is already used by {slugs[config['slug']]}")
    slugs[config.get("slug")] = app.name
    if "image" not in config and not (app / "Dockerfile").exists():
        problems.append(f"{app.name}: no Dockerfile")

for path in sorted(ROOT.rglob("*")):
    if not path.is_file() or ".git" in path.relative_to(ROOT).parts:
        continue
    data = path.read_bytes()
    if path.suffix == ".sh" and b"\r\n" in data:
        problems.append(f"{path.relative_to(ROOT)}: Windows line endings stop it from running")
    text = data.decode(errors="ignore")
    for what, pattern in PERSONAL.items():
        if pattern.search(text):
            problems.append(f"{path.relative_to(ROOT)}: contains what looks like a {what}")

print("\n".join(problems) or f"OK: {len(apps)} app(s) checked")
sys.exit(bool(problems))
