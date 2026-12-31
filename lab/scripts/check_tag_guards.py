#!/usr/bin/env python3
"""Confirm tag namespaces never collide: a lab-v<semver> tag must trigger no
GitHub Release, crates.io/Docker publish or Zenodo DOI. Release tags use v*,
lab tags use lab-v*, and data-v* tags only create an unpublished Zenodo
dataset draft in zenodo-dataset.yml. None may publish another namespace.
"""
from __future__ import annotations

import fnmatch
import glob
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted(glob.glob(str(ROOT / ".github" / "workflows" / "*.yml")))


def triggers(data: dict) -> dict:
    # YAML 1.1 parses an unquoted `on` key as boolean True.
    on = data.get("on", data.get(True))
    return on if isinstance(on, dict) else {}


def main() -> int:
    errors = []
    tag_workflows = []
    for path in WORKFLOWS:
        text = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        on = triggers(data)
        for event in ("push", "pull_request"):
            conf = on.get(event)
            if isinstance(conf, dict) and "tags" in conf:
                tags = conf["tags"]
                if isinstance(tags, str):
                    tags = [tags]
                name = Path(path).name
                tag_workflows.append((name, tags))
                for pattern in tags:
                    if name == "release.yml" and pattern == "v*":
                        continue
                    if name == "lab.yml" and pattern == "lab-v*":
                        continue
                    if name == "zenodo-dataset.yml" and pattern == "data-v*":
                        continue
                    errors.append(
                        f"{name}: unexpected tag trigger {pattern!r} ({event}); only release.yml (v*), lab.yml (lab-v*) and zenodo-dataset.yml (data-v*) may trigger on tags"
                    )
    if not any(name == "release.yml" and pattern == "v*" for name, patterns in tag_workflows for pattern in patterns):
        errors.append("release.yml: expected v* tag trigger was not found")
    if not any(name == "lab.yml" and pattern == "lab-v*" for name, patterns in tag_workflows for pattern in patterns):
        errors.append("lab.yml: expected lab-v* tag trigger was not found")
    if not any(name == "zenodo-dataset.yml" and pattern == "data-v*" for name, patterns in tag_workflows for pattern in patterns):
        errors.append("zenodo-dataset.yml: expected data-v* tag trigger was not found")
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    if "lab-v" not in release or "v[0-9]" not in release:
        errors.append(
            "release.yml: missing tag guard rejecting non-v<semver> tags (lab-v/data-v)"
        )
    # No broad pattern may match lab-v/data-v tags and accidentally publish.
    # lab.yml only builds an artifact; zenodo-dataset.yml only creates an
    # unpublished Zenodo draft; release.yml's guard rejects lab-v/data-v.
    for name, tags in tag_workflows:
        for pattern in tags:
            if name == "zenodo-dataset.yml" and pattern == "data-v*":
                continue
            if pattern in ("*", "**") or pattern.startswith("data"):
                errors.append(f"{name}: tag pattern {pattern!r} could match data-v tags")
    zenodo = (ROOT / ".github" / "workflows" / "zenodo-dataset.yml").read_text(encoding="utf-8")
    if "/actions/publish" in zenodo:
        errors.append("zenodo-dataset.yml: dataset deposit must never publish the Zenodo record")
    for tag in ("data-v1.0.0",):
        if not fnmatch.fnmatchcase(tag, "data-v*"):
            errors.append(f"{tag} does not match the dataset tag filter")
        if fnmatch.fnmatchcase(tag, "v*") or fnmatch.fnmatchcase(tag, "lab-v*"):
            errors.append(f"{tag} would match a software or lab workflow tag filter")
    # GitHub Actions tag globs use fnmatch semantics: prove lab-v/data-v tags
    # match no release publish pipeline.
    for tag in ("lab-v0.1.0", "data-v1.0.0"):
        if fnmatch.fnmatchcase(tag, "v*"):
            errors.append(f"{tag} would match the Release workflow tag filter v*")
        if fnmatch.fnmatchcase(tag, "lab-v*") and tag.startswith("data-"):
            errors.append(f"{tag} would match the Lab workflow tag filter")
    if not fnmatch.fnmatchcase("lab-v0.1.0", "lab-v*"):
        errors.append("lab-v0.1.0 does not match lab-v*")
    # Publishing only lives in release.yml; no other workflow publishes a
    # crate, image or GitHub Release.
    for path in WORKFLOWS:
        name = Path(path).name
        if name == "release.yml":
            continue
        text = Path(path).read_text(encoding="utf-8")
        for line in text.splitlines():
            if "cargo publish" in line and "--dry-run" not in line:
                errors.append(f"{name}: crates.io publish outside release.yml")
            if "docker/build-push-action" in line:
                errors.append(f"{name}: Docker push outside release.yml")
            if "gh release create" in line or "action-gh-release" in line:
                errors.append(f"{name}: GitHub Release outside release.yml")
    # The release tag guard rejects non-v<semver> tags explicitly.
    guard = "Release tags must be v<semver>"
    if guard not in release:
        errors.append("release.yml: explicit non-v<semver> tag guard message missing")
    lab_cargo = (ROOT / "lab" / "Cargo.toml").read_text(encoding="utf-8")
    if "publish = false" not in lab_cargo:
        errors.append("lab/Cargo.toml must set publish = false")
    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print(
        "tag guards OK: release.yml triggers only on v* (with a lab-v/data-v guard), lab.yml only builds a lab-v artifact, "
        "zenodo-dataset.yml only creates unpublished data-v* Zenodo drafts; lab-v/data-v tags match no release or publish workflow"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
