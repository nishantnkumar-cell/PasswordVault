#!/usr/bin/env python3
"""Write the third-party notices that ship with Secret Vault.

    contrib/release/notices.py OUTPUT TARGET...
        every library compiled into the programs for these Rust targets, with
        its licence texts

    contrib/release/notices.py --phone [--maven FILE] OUTPUT TARGET...
        the same for the phone apps: what vault-mobile links in, plus the
        Android libraries listed in FILE, one group:name:version a line

    contrib/release/notices.py --lgpl-sources DIR TARGET...
        copy the unmodified source of each LGPL library into DIR, to publish
        next to the downloads

It reads `cargo metadata` and the library sources Cargo downloaded, so run it
where the programs were built. It fails rather than leave a library without a
licence text.
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# Standard texts, for libraries that name a licence but ship no copy of it, in
# the order to choose from when a library offers several.
STANDARD = ("Apache-2.0", "MIT", "BSD-3-Clause", "BSL-1.0", "MPL-2.0")
# The workspace member the phone apps are built from; it is not part of the
# desktop downloads.
PHONE = {"vault-mobile"}
# Built only into the Docker sync server image (server/sync), not shipped
# with the programs or the phone apps.
DOCKER = {"vault-sync-front"}
# Android libraries by the start of their group name. A library from any other
# group fails the build until its licence has been looked up and added here.
# JNA offers Apache-2.0 or LGPL; Secret Vault uses it under Apache-2.0.
MAVEN_APACHE = (
    "androidx.",
    "com.google.android.datatransport",
    "com.google.errorprone",
    "com.google.firebase",
    "com.google.guava",
    "javax.inject",
    "net.java.dev.jna",
    "org.jetbrains",
    "org.jspecify",
)
# Google's own libraries (the QR code scanner), under the Android SDK terms.
MAVEN_GOOGLE = ("com.google.android.gms", "com.google.android.odml", "com.google.mlkit")
# Libraries whose LGPL parts are compiled in. The last one calls itself MIT, but
# the KDE protocol definitions it is generated from are LGPL.
LGPL = ("libwebauthn", "pxp", "wayland-protocols-plasma")
# Licence files below a library's top folder that cover code or data compiled in.
NESTED = {
    "bluer": ["bluetooth-numbers-database/LICENSE"],
    "epaint_default_fonts": ["fonts/*.txt"],
    "hidapi": ["etc/hidapi/LICENSE.txt", "etc/hidapi/LICENSE-bsd.txt"],
    "regex-syntax": ["src/unicode_tables/LICENSE-UNICODE"],
    "ring": ["third_party/fiat/LICENSE"],
    "tracing-core": ["src/spin/LICENSE"],
    "wayland-protocols": ["protocols/COPYING"],
    "wayland-protocols-plasma": ["plasma-wayland-protocols/COPYING.LIB"],
    "zerocopy": ["src/third_party/rust/LICENSE-*"],
}
LICENCE_FILE = re.compile(r"(?i)^(licen[sc]e|copying|copyright|notice|unlicense)([-_.].*)?$")


def fail(message):
    sys.exit(f"notices.py: {message}")


def shipped(targets, phone=False):
    """The third-party packages linked into the programs, for any target."""
    found = {}
    for target in targets:
        meta = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
                cwd=ROOT,
            )
        )
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        ours = set(meta["workspace_members"])
        todo = [
            i
            for i in ours
            if (packages[i]["name"] in PHONE) == phone and packages[i]["name"] not in DOCKER
        ]
        seen = set()
        while todo:
            i = todo.pop()
            if i in seen:
                continue
            seen.add(i)
            for dep in nodes[i]["deps"]:
                # Normal dependencies only: build tools, tests and macros
                # run while building and are not in the programs.
                if not any(k["kind"] is None for k in dep["dep_kinds"]):
                    continue
                if any("proc-macro" in t["kind"] for t in packages[dep["pkg"]]["targets"]):
                    continue
                todo.append(dep["pkg"])
        found.update({i: packages[i] for i in seen - ours})
    return sorted(found.values(), key=lambda p: (p["name"], p["version"]))


def licence_files(package):
    folder = Path(package["manifest_path"]).parent
    files = [f for f in folder.iterdir() if f.is_file() and LICENCE_FILE.match(f.name)]
    # Where the library offers a choice, the GPL copy is not the one used.
    if " OR " in (package["license"] or "") or "/" in (package["license"] or ""):
        files = [f for f in files if "GPL" not in f.name.upper()]
    top = bool(files)
    for pattern in NESTED.get(package["name"], []):
        files += [f for f in folder.glob(pattern) if f.is_file()]
    return top, [(f.relative_to(folder).as_posix(), f) for f in sorted(set(files))]


def check_nested(packages):
    """Notice when an update moves a file that NESTED expects. Older and newer
    versions of one library differ, so one version having it is enough."""
    for name, patterns in NESTED.items():
        folders = [Path(p["manifest_path"]).parent for p in packages if p["name"] == name]
        for pattern in patterns:
            if folders and not any(any(f.glob(pattern)) for f in folders):
                fail(f"no version of {name} has {pattern} any more; update NESTED")


def read(path):
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip("\n")


def maven_section(modules):
    """The listing for the Android app's Java and Kotlin libraries."""

    def under(group, prefixes):
        return any(group == p.rstrip(".") or group.startswith(p.rstrip(".") + ".") for p in prefixes)

    apache, google = [], []
    for module in sorted(set(modules)):
        group = module.split(":")[0]
        if under(group, MAVEN_GOOGLE):
            google.append(module)
        elif under(group, MAVEN_APACHE):
            apache.append(module)
        else:
            fail(f"no licence known for the Android library {module}; add its group to notices.py")
    rule = "=" * 78
    out = ["", rule, f"Android libraries under the Apache License 2.0 ({len(apache)})", rule, ""]
    out += apache
    if google:
        out += [
            "",
            rule,
            f"Google libraries ({len(google)})",
            rule,
            "",
            "Under the Android Software Development Kit License Agreement,",
            "https://developer.android.com/studio/terms",
            "",
        ]
        out += google
    return out


def notices(packages, phone=False, modules=()):
    check_nested(packages)
    texts = {}  # key -> (text, [who])

    def add(text, who):
        key = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
        texts.setdefault(key, (text, []))[1].append(who)

    listing = []
    for p in packages:
        name = f"{p['name']} {p['version']}"
        expression = p["license"]
        if not expression:
            fail(f"{name} names no licence")
        line = f"{name}\n    Licence: {expression}"
        if p["authors"]:
            line += f"\n    Authors: {', '.join(p['authors'])}"
        if p["repository"]:
            line += f"\n    Source: {p['repository']}"
        listing.append(line)
        top, files = licence_files(p)
        for relative, path in files:
            add(read(path), f"{name} ({relative})")
        if not top:
            options = re.split(r"[\s()/]+", expression)
            standard = next((s for s in STANDARD if s in options), None)
            if standard is None:
                fail(f"{name} ({expression}) ships no licence file and there is no standard text for it")
            add(read(HERE / "licences" / f"{standard}.txt"), f"{name} (standard {standard} text)")

    add(read(HERE / "licences" / "Apache-2.0.txt"), "the Rust standard library (MIT OR Apache-2.0)")

    lgpl = [p for p in packages if p["name"] in LGPL]
    if phone and lgpl:
        # The releases offer no way to rebuild a phone app with a changed
        # library, which the LGPL asks for.
        fail(f"the phone apps must not link LGPL libraries: {', '.join(p['name'] for p in lgpl)}")
    rule = "=" * 78
    out = [
        "Secret Vault: third-party notices",
        rule,
        "",
        "Secret Vault's own licence is in LICENSE.md. The libraries below are other",
        "people's work, each under its own licence, which Secret Vault's licence does",
        "not limit. The programs also include the Rust standard library.",
        "",
        "The password generator's word list is the EFF Long Wordlist by the Electronic",
        "Frontier Foundation, used under CC BY 3.0 US",
        "(https://creativecommons.org/licenses/by/3.0/us/).",
    ]
    if lgpl:
        out += [
            "",
            rule,
            "Libraries under the GNU Lesser General Public License",
            rule,
            "",
            "These programs use the following, under the GNU Lesser General Public License,",
            "version 2.1 or later. Its text is included below.",
            "",
        ]
        for p in lgpl:
            what = " (the KDE protocol definitions in it)" if p["name"] == "wayland-protocols-plasma" else ""
            out.append(f"    {p['name']} {p['version']}{what}")
            out.append(f"        https://crates.io/crates/{p['name']}/{p['version']}")
        out += [
            "",
            "Each release offers their unmodified source (the .crate files, which are",
            "gzipped tar archives) next to the downloads, and Secret Vault's own source",
            "at the release's tag. To use a changed version of one of them: unpack it,",
            "change it, point Cargo at your folder with a [patch.crates-io] entry in",
            "Secret Vault's Cargo.toml, and run `cargo build --release`. LICENSE.md,",
            '"Additional Permission for LGPL Libraries", allows this.',
        ]
    out += ["", rule, f"Libraries ({len(packages)})", rule, ""]
    out += listing
    if modules:
        out += maven_section(modules)
    out += ["", rule, "Licence texts", rule]
    for text, who in sorted(texts.values(), key=lambda t: sorted(t[1])):
        out += ["", "-" * 78, "Applies to:"]
        out += [f"    {w}" for w in sorted(who)]
        out += ["-" * 78, "", text]
    return "\n".join(out) + "\n"


def lgpl_sources(packages, directory):
    import tomllib

    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    sums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    directory.mkdir(parents=True, exist_ok=True)
    for p in packages:
        if p["name"] not in LGPL:
            continue
        # Cargo keeps each downloaded .crate beside the unpacked sources:
        # registry/src/INDEX/NAME-VERSION and registry/cache/INDEX/NAME-VERSION.crate
        folder = Path(p["manifest_path"]).parent
        crate = folder.parents[2] / "cache" / folder.parent.name / f"{folder.name}.crate"
        if not crate.is_file():
            fail(f"no downloaded source at {crate}")
        if hashlib.sha256(crate.read_bytes()).hexdigest() != sums.get((p["name"], p["version"])):
            fail(f"{crate} does not match the checksum in Cargo.lock")
        shutil.copyfile(crate, directory / crate.name)
        print(directory / crate.name)


def main(args):
    sources = args[:1] == ["--lgpl-sources"]
    phone = args[:1] == ["--phone"]
    if sources or phone:
        args = args[1:]
    modules = []
    if phone and args[:1] == ["--maven"] and len(args) > 1:
        modules = Path(args[1]).read_text(encoding="utf-8").split()
        args = args[2:]
    if len(args) < 2:
        fail("usage: notices.py [--lgpl-sources | --phone [--maven FILE]] OUTPUT TARGET...")
    destination, targets = Path(args[0]).resolve(), args[1:]
    packages = shipped(targets, phone)
    if sources:
        lgpl_sources(packages, destination)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        # open() rather than write_text(newline=...), which needs Python 3.10:
        # macOS ships 3.9.
        with open(destination, "w", encoding="utf-8", newline="\n") as f:
            f.write(notices(packages, phone, modules))
        print(f"{destination}: {len(packages)} libraries")


if __name__ == "__main__":
    main(sys.argv[1:])
