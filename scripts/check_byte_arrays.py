#!/usr/bin/env python3
"""Fail on any string literal that initializes a byte array.

Usage: check_byte_arrays.py [clang flags...] -- file.c...

Clang types a string literal that initializes an array as that array, so the
check reads the AST and resolves typedefs instead of matching spellings.
Exit status: 0 clean, 1 findings, 2 clang failure or no input.
"""

from pathlib import Path
import json
import os
import re
import subprocess
import sys

BYTE_TYPES = ("unsigned char", "signed char")
QUALIFIERS_RE = re.compile(r"\b(?:const|volatile|restrict|__restrict)\b")
ARRAY_RE = re.compile(r"\[[^\]]*\]")


def base_type(qual_type):
    """Strip qualifiers and array bounds from a clang type spelling."""
    text = ARRAY_RE.sub("", QUALIFIERS_RE.sub("", qual_type))
    return " ".join(text.split())


def type_of(node):
    """Return every spelling clang gives a node's type."""
    found = node.get("type", {})
    return [found[key] for key in ("qualType", "desugaredQualType")
            if key in found]


def walk(node, visit):
    """Visit every AST node in document order without recursion."""
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            visit(item)
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))


def is_byte_type(spelling, typedefs):
    """True if the element type resolves to a byte type; fail closed on an
    unresolvable or cyclic name."""
    pending = [spelling]
    seen = set()
    while pending:
        name = base_type(pending.pop())
        if name in BYTE_TYPES:
            return True
        if (name in seen) or ("*" in name) or ("(" in name):
            continue
        seen.add(name)
        if name in typedefs:
            pending.extend(typedefs[name])
        elif re.fullmatch(r"[A-Za-z_]\w*", name) is not None and \
                name not in ("char", "wchar_t", "int", "short", "long",
                             "unsigned", "signed", "char16_t", "char32_t",
                             "char8_t"):
            return True
    return False


def scan(ast, project=None):
    """Return 'file:line' for each string literal typed as a byte array in a
    project file. Clang omits a location's file or line when it repeats the
    previous one, so every location is replayed in document order."""
    typedefs = {}
    literals = []
    state = {"file": "?", "line": 0}

    def note(node):
        if "offset" in node:
            state["file"] = node.get("file", state["file"])
            state["line"] = node.get("line", state["line"])
            node["_at"] = f"{state['file']}:{state['line']}"
            node["_file"] = state["file"]
        elif node.get("kind") == "TypedefDecl":
            typedefs.setdefault(node.get("name", ""), []).extend(type_of(node))
        elif node.get("kind") == "StringLiteral":
            literals.append(node)

    walk(ast, note)
    findings = []
    for node in literals:
        if any(is_byte_type(spelling, typedefs) for spelling in type_of(node)):
            begin = node.get("range", {}).get("begin", {})
            begin = begin.get("expansionLoc", begin)
            if (project is None) or \
                    (os.path.realpath(begin.get("_file", "?")) in project):
                findings.append(begin.get("_at", "?:0"))
    return findings


def main(argv):
    if "--" not in argv:
        print("usage: check_byte_arrays.py [clang flags...] -- file.c...",
              file=sys.stderr)
        return 2
    split = argv.index("--")
    flags, files = argv[:split], argv[split + 1:]
    if len(files) == 0:
        print("no C sources to check", file=sys.stderr)
        return 2
    status = 0
    root = Path(os.path.realpath(os.getcwd()))
    project = set(os.path.realpath(path) for path in files)
    for top in ("src", "include"):
        if (root / top).is_dir():
            project.update(os.path.realpath(path) for path in
                           (root / top).rglob("*") if path.is_file())
    for path in files:
        try:
            run = subprocess.run(
                ["clang", "-Xclang", "-ast-dump=json", "-fsyntax-only"] +
                flags + [path], capture_output=True, text=True, check=False)
        except OSError as error:
            print(f"{path}: could not run clang: {error}", file=sys.stderr)
            return 2
        if (run.returncode != 0) or (run.stdout.strip() == ""):
            print(f"{path}: clang failed\n{run.stderr}", file=sys.stderr)
            return 2
        for finding in scan(json.loads(run.stdout), project):
            print(f"{finding}: byte array initialized from a string literal")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
