"""Writes driver.json, the release's entry for Docklet's driver registry.

Usage: driver_entry.py <tag> <owner/repo> <package.tar.gz>...
Each package is named docklet-driver-<id>-<version>-<platform>.tar.gz.
Docklet reads it from releases/latest/download/driver.json and checks the
package it downloads against the sha256 here.
"""
import hashlib
import json
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None


def read_cargo_version(path: str = "Cargo.toml") -> str:
    if tomllib is not None:
        with open(path, "rb") as f:
            data = tomllib.load(f)
        version = data.get("package", {}).get("version")
        if not isinstance(version, str) or not version:
            sys.exit(f"missing [package].version in {path}")
        return version

    in_package = False
    with open(path, encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped.startswith("["):
                in_package = stripped == "[package]"
                continue
            if in_package:
                m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
                if m:
                    return m.group(1)
    sys.exit(f"missing [package].version in {path}")


def main(argv: list[str]) -> None:
    if len(argv) < 3:
        sys.exit("Usage: driver_entry.py <tag> <owner/repo> <package.tar.gz>...")

    tag, repo, *packages = argv
    if not packages:
        sys.exit("at least one package archive must be provided")

    with open("manifest.json", encoding="utf-8") as f:
        manifest = json.load(f)

    manifest_version = manifest["version"]
    cargo_version = read_cargo_version("Cargo.toml")
    if cargo_version != manifest_version:
        sys.exit(
            f"Cargo.toml version {cargo_version} does not match manifest.json version {manifest_version}"
        )
    if tag != "v" + manifest_version:
        sys.exit(f"tag {tag} does not match manifest version {manifest_version}")

    entry = {
        key: manifest[key]
        for key in ("id", "kind", "name", "description", "version", "apiVersion")
    }
    entry["packages"] = {}
    prefix = f"docklet-driver-{manifest['id']}-{manifest_version}-"

    for path in sorted(packages, key=lambda p: (os.path.basename(p), p)):
        if not os.path.isfile(path):
            sys.exit(f"package file does not exist: {path}")
        name = os.path.basename(path)
        if not (name.startswith(prefix) and name.endswith(".tar.gz")):
            sys.exit(f"unexpected package name {name}")
        platform = name[len(prefix) : -len(".tar.gz")]
        if not platform:
            sys.exit(f"missing platform suffix in package name {name}")
        if platform in entry["packages"]:
            sys.exit(f"duplicate package for platform {platform}")
        with open(path, "rb") as f:
            data = f.read()
        entry["packages"][platform] = {
            "url": f"https://github.com/{repo}/releases/download/{tag}/{name}",
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }

    if not entry["packages"]:
        sys.exit("no valid packages found")

    json.dump(entry, sys.stdout, ensure_ascii=False, indent=2)
    print()


if __name__ == "__main__":
    main(sys.argv[1:])
