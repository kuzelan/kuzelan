#!/usr/bin/env python3
"""Offline checks for the repository's small YAML and Markdown conventions."""

import argparse
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
INDEX = "docs/README.md"
STATUS = "docs/STATUS.md"
TYPES = set("""
guide vision architecture status roadmap milestone decision security-property
threat-model verification experiment research glossary template redirect
""".split())
STATES = set("active proposed accepted complete partial blocked superseded archived draft".split())
TAGS = set("""
architecture boot capabilities deployment documentation formal-verification guest
http isolation networking operations research rust security sel4 storage testing
""".split())


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout.decode("utf-8")


def paths(*args):
    return set(git(*args, "-z").split("\0")) - {""}


def split_note(text):
    lines = text.splitlines()
    if lines[:1] != ["---"] or "---" not in lines[1:]:
        return [], lines
    end = lines.index("---", 1)
    return lines[1:end], lines[end + 1:]


def properties(header, known):
    # Deliberately support only single-line text and simple lists of identifiers.
    fields = {}
    block = None
    for index, line in enumerate(header):
        if match := re.fullmatch(r"([a-z]+):(?: (.+))?", line):
            key, value = match.groups()
            if key in fields:
                raise ValueError(f"duplicate property {key}")
            if key in ("tags", "milestones"):
                if value is None and (index + 1 == len(header) or not header[index + 1].startswith("  - ")):
                    raise ValueError(f"use [] for an empty {key} list")
                if value is None or value == "[]":
                    fields[key] = []
                elif re.fullmatch(r"\[[\w.-]+(?:, *[\w.-]+)*\]", value):
                    fields[key] = re.split(", *", value[1:-1])
                else:
                    raise ValueError(f"{key} must be a list")
            elif value and re.fullmatch(r"[\w][^:#]*", value):
                fields[key] = value
            else:
                raise ValueError(f"invalid text for {key}")
            block = key if value is None else None
        elif (match := re.fullmatch(r"  - ([\w.-]+)", line)) and fields and block:
            fields[block].append(match[1])
        else:
            raise ValueError(f"unsupported frontmatter line {line!r}")
    required = {"title", "type", "status", "tags", "milestones"}
    if set(fields) != required:
        raise ValueError(f"missing or unknown properties: {sorted(required ^ set(fields))}")
    if fields["type"] not in TYPES or fields["status"] not in STATES:
        raise ValueError("unknown type or status")
    for key, allowed in (("tags", TAGS), ("milestones", known)):
        values = fields[key]
        if len(set(values)) != len(values) or set(values) - allowed:
            raise ValueError(f"duplicate or unknown {key}: {values}")
    if not fields["tags"]:
        raise ValueError("supply at least one tag")
    return fields


def visible(text):
    # Preserve line numbers while dropping single-line and multi-line comments.
    return re.sub(r"<!--.*?(?:-->|$)", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)


def prose(lines):
    fence = None
    for number, line in enumerate(visible("\n".join(lines)).splitlines(), 1):
        if fence:
            if re.fullmatch(r" {0,3}" + fence[0] + "{" + str(len(fence)) + r",}\s*", line):
                fence = None
        elif match := re.match(r" {0,3}(`{3,}|~{3,})", line):
            fence = match[1]
        elif not line.startswith(("    ", "\t")):
            yield number, re.sub(r"(`+).+?\1", "code", line)
    if fence:
        raise ValueError("unclosed code fence")


def validate(files):
    errors = []
    notes = {p for p in files if p.startswith("docs/") and p.endswith(".md")}
    known = {Path(p).stem for p in notes
             if re.fullmatch(r"docs/milestones/(?:K0|M[1-9][0-9]*(?:\.[1-9][0-9]*)?)\.md", p)}
    pages, anchors, edges, types = {}, {}, {}, {}
    for name in sorted(p for p in files if p.endswith(".md")):
        text = (ROOT / name).read_text(encoding="utf-8")
        header, body = split_note(text)
        try:
            lines = list(prose(body))
            offset = len(header) + 2 if header else 0
            pages[name] = [(n + offset, line) for n, line in lines]
            anchors[name] = set()
            for _, line in lines:
                if m := re.match(r"^#{1,6} (.+)", line):
                    slug = re.sub(r"[^\w -]", "", m[1].strip().lower()).replace(" ", "-")
                    anchor, i = slug, 0
                    while anchor in anchors[name]:
                        i += 1
                        anchor = f"{slug}-{i}"
                    anchors[name].add(anchor)
            if name in notes:
                meta = properties(header, known)
                types[name] = meta["type"]
                if meta["type"] == "template" and not name.startswith("docs/templates/"):
                    raise ValueError("replace the template type before filing this note")
                if [line[2:] for _, line in lines if line.startswith("# ")] != [meta["title"]]:
                    raise ValueError("one H1 must match the title")
                if name.startswith("docs/milestones/") and (
                    meta["type"] != "milestone" or Path(name).stem not in meta["milestones"]
                ):
                    raise ValueError("milestone note must identify itself")
        except ValueError as error:
            errors.append(f"{name}: {error}")

    for name, lines in pages.items():
        edges[name] = set()
        for number, line in lines:
            location = f"{name}:{number}"
            links = re.findall(r"(?<!\\)(!?)\[([^\[\]]*)\]\(([^)]*)\)", line)
            if line.count("](") != len(links):
                errors.append(f"{location}: incomplete inline link")
            if "[[" in line:
                errors.append(f"{location}: use a relative Markdown link")
            if re.match(r"^ {0,3}\[[^]]+\]:", line):
                errors.append(f"{location}: use inline links instead of reference definitions")
            for image, label, url in links:
                if url.startswith(("https://", "http://", "mailto:")):
                    continue
                path, _, fragment = url.partition("#")
                path, fragment = unquote(path), unquote(fragment)
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path)) if path else name
                if not url or " " in url or target not in files:
                    errors.append(f"{location}: invalid local target {url!r}")
                elif fragment and fragment not in anchors.get(target, set()):
                    errors.append(f"{location}: missing heading {url!r}")
                elif target in notes and not image and label.strip():
                    edges[name].add(target)

    for page in (INDEX, STATUS):
        if page not in notes:
            errors.append(f"missing {page}")
    seen, pending = set(), {INDEX}
    while pending:
        name = pending.pop()
        seen.add(name)
        pending.update(edges.get(name, set()) - seen)
    for name in sorted(notes - seen):
        errors.append(f"{name}: unreachable from {INDEX}")
    for name, kind in types.items():
        if kind == "security-property":
            targets = {types.get(t) for t in edges[name]}
            if not {"verification", "threat-model"} <= targets:
                errors.append(f"{name}: link the evidence and threat model")
        if kind == "milestone" and "docs/ROADMAP.md" in notes and name not in edges.get("docs/ROADMAP.md", set()):
            errors.append(f"{name}: link this milestone from the roadmap")
    return errors


def content(text):
    # Frontmatter, page titles and formatting alone cannot document a change.
    _, body = split_note(text)
    return "".join(visible("\n".join(line for line in body if not line.startswith("# "))).split())


def check_updates(base, files, untracked):
    revision = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    changed = paths("diff", "--no-renames", "--name-only", revision) | untracked
    development = sorted(p for p in changed if not p.endswith(".md") and not p.startswith("docs/"))
    if not development:
        return []
    candidates = {p for p in changed if p.startswith("docs/") and p.endswith(".md")
                  and not p.startswith("docs/templates/") and p != "docs/M1.md"}
    old = paths("ls-tree", "-r", "--name-only", revision)
    previous = {content(git("show", f"{revision}:{p}")) for p in candidates & old} | {""}
    updated = {p for p in candidates & files
               if content((ROOT / p).read_text(encoding="utf-8")) not in previous}
    if STATUS not in updated or not updated - {STATUS}:
        return [f"{development[0]} changed: update the body of {STATUS} and a relevant docs page"]
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="also require documentation updates relative to a Git revision")
    args = parser.parse_args()
    if (ROOT / ".git").exists():
        untracked = paths("ls-files", "--others", "--exclude-standard")
        files = paths("ls-files", "--cached") | untracked
    else:
        untracked = set()
        files = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                 if p.relative_to(ROOT).parts[0] not in {".tools", ".evidence", ".obsidian", ".trash", "target"}}
    files = {p for p in files if (ROOT / p).is_file() and not (ROOT / p).is_symlink()}
    errors = validate(files)
    if args.base is not None:
        if not (ROOT / ".git").exists():
            raise SystemExit("--base requires a Git checkout")
        errors.extend(check_updates(args.base, files, untracked))
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Documentation OK ({sum(p.endswith('.md') for p in files)} Markdown files)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Git check failed: {exc.stderr.strip()}")
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
