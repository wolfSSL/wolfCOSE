#!/usr/bin/env python3
"""Prove every for loop in the library is well formed, from clang's AST.

Usage: check_loops.py [clang flags...] -- file.c...

A loop passes when its counter is a local int, long or long long, signed or
not, set from a literal, a local or a sum of them and stepped only by ++, and
its condition joins one counter < bound test, needing no conversion of the
counter, with guards that compare a local int to a constant. The bound is a
local of the counter's declared type, or an integer literal that fits int on
every target. None of them is volatile or has its address taken, and the body
never writes the counter or the bound, so the counter reaches the bound. Loops
in project files are checked, every for spelled there must compile, and loop
macros fail.
Exit status: 0 clean, 1 findings, 2 clang failure or no input.
"""

from pathlib import Path
import json
import os
import re
import subprocess
import sys

WRAPPERS = ("ImplicitCastExpr", "ParenExpr")
ASSIGNMENTS = ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=",
               ">>=")


def strip(node):
    """Skip implicit casts and parentheses."""
    while (node.get("kind") in WRAPPERS) and (len(node.get("inner", [])) == 1):
        node = node["inner"][0]
    return node


def children(node):
    return [child for child in node.get("inner", []) if isinstance(child, dict)]


def walk(node):
    """Yield every node below and including node, without recursion."""
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        stack.extend(reversed(children(item)))


def decl_of(node):
    """Return the referenced declaration id of a plain variable use."""
    node = strip(node)
    if node.get("kind") != "DeclRefExpr":
        return None
    ref = node.get("referencedDecl", {})
    if ref.get("kind") not in ("VarDecl", "ParmVarDecl"):
        return None
    return ref.get("id")


def is_constant(node):
    """True for an expression of literals, enumerators, casts and sizeof."""
    for item in walk(node):
        kind = item.get("kind")
        if kind == "DeclRefExpr":
            if item.get("referencedDecl", {}).get("kind") != "EnumConstantDecl":
                return False
        elif kind not in WRAPPERS + ("IntegerLiteral", "CharacterLiteral",
                                     "CStyleCastExpr", "UnaryExprOrTypeTraitExpr",
                                     "ConstantExpr", "BinaryOperator",
                                     "UnaryOperator"):
            return False
        elif (kind == "BinaryOperator") and \
                (item.get("opcode") not in ("+", "-", "*", "/", "%", "<<",
                                            ">>", "&", "|", "^")):
            return False
        elif (kind == "UnaryOperator") and \
                (item.get("opcode") not in ("+", "-", "~")):
            return False
    return True


COUNTER_TYPES = ("int", "unsigned int", "long", "unsigned long", "long long",
                 "unsigned long long")


def canonical(ref):
    """Return a declaration's type with typedefs resolved."""
    kind = ref.get("type", {})
    return kind.get("desugaredQualType", kind.get("qualType", ""))


def is_volatile(ref):
    return "volatile" in canonical(ref).split()


def is_pure(node, locals_):
    """True for a constant or a non-volatile local, plus constants."""
    for item in walk(node):
        kind = item.get("kind")
        if kind == "DeclRefExpr":
            ref = item.get("referencedDecl", {})
            if (ref.get("kind") != "EnumConstantDecl") and \
                    ((ref.get("id") not in locals_) or is_volatile(ref)):
                return False
        elif kind not in WRAPPERS + ("IntegerLiteral", "CStyleCastExpr",
                                     "BinaryOperator"):
            return False
        elif (kind == "BinaryOperator") and (item.get("opcode") != "+"):
            return False
    return True


def written(body):
    """Return declaration ids the body assigns, increments or decrements."""
    found = set()
    for item in walk(body):
        kind = item.get("kind")
        target = None
        if (kind in ("BinaryOperator", "CompoundAssignOperator")) and \
                (item.get("opcode") in ASSIGNMENTS):
            target = children(item)[0]
        elif (kind == "UnaryOperator") and \
                (item.get("opcode") in ("++", "--")):
            target = children(item)[0]
        if target is not None:
            found.add(decl_of(target))
    return found


def terms(node):
    """Flatten a && chain into its operands."""
    pending = [node]
    out = []
    while pending:
        item = strip(pending.pop())
        if (item.get("kind") == "BinaryOperator") and \
                (item.get("opcode") == "&&"):
            pending.extend(reversed(children(item)))
        else:
            out.append(item)
    return out


def declared(node):
    """Return a variable reference's type as written, typedef names kept."""
    ref = strip(node).get("referencedDecl", {})
    return ref.get("type", {}).get("qualType", "")


def ref_type(node):
    return canonical(strip(node).get("referencedDecl", {}))


def converted(node):
    """True when an operand is converted beyond reading its value."""
    while node.get("kind") in WRAPPERS:
        if (node.get("kind") == "ImplicitCastExpr") and \
                (node.get("castKind") != "LValueToRValue"):
            return True
        if len(children(node)) != 1:
            return False
        node = children(node)[0]
    return False


def loop_problem(loop, locals_, escaped):
    """Return why a ForStmt is not well formed, or None."""
    parts = loop.get("inner", [])
    if len(parts) != 5:
        return "unexpected loop structure"
    init, cond_var, cond, inc, body = parts
    if (len(cond_var) != 0) or (len(cond) == 0):
        return "the loop has no plain condition"
    init = strip(init) if len(init) != 0 else {}
    if (init.get("kind") != "BinaryOperator") or (init.get("opcode") != "=") \
            or (len(children(init)) != 2):
        return "the first clause does not assign the counter"
    counter = decl_of(children(init)[0])
    if (counter is None) or (counter not in locals_) or \
            (is_pure(children(init)[1], locals_) is False):
        return "the counter is not a local set from a literal, a local or a sum"
    inc = strip(inc) if len(inc) != 0 else {}
    if (inc.get("kind") != "UnaryOperator") or (inc.get("opcode") != "++") or \
            (decl_of(children(inc)[0]) != counter):
        return "the third clause does not increment the counter"
    bounds = []
    guards = []
    for term in terms(cond):
        operands = children(term)
        if (term.get("kind") != "BinaryOperator") or (len(operands) != 2):
            return "a condition term is not a comparison"
        left, right = operands
        if (term.get("opcode") == "<") and (decl_of(left) == counter):
            if (ref_type(left) not in COUNTER_TYPES) or converted(left):
                return "the counter type can wrap or be converted before " \
                    "the bound test"
            bounds.append(right)
        elif (term.get("opcode") in ("==", "!=")) and \
                (decl_of(left) is not None) and (decl_of(left) != counter) and \
                (ref_type(left) == "int") and is_constant(right):
            guards.append(decl_of(left))
        else:
            return "a condition term is neither the bound nor a guard"
    if len(bounds) != 1:
        return "the condition does not test the counter against one bound"
    bound = None if is_constant(bounds[0]) else decl_of(bounds[0])
    if (is_constant(bounds[0]) is False) and \
            ((bound is None) or (bound == counter)):
        return "the bound is neither a constant nor a local"
    literal = strip(bounds[0])
    if (bound is None) and ((literal.get("kind") != "IntegerLiteral") or
                            (int(literal.get("value", "-1")) not in
                             range(0, 32768))):
        return "a constant bound must be an integer literal of at most 32767"
    if (bound is None) and canonical(literal).startswith("unsigned") and \
            (ref_type(children(init)[0]).startswith("unsigned") is False):
        return "a signed counter needs a signed constant bound"
    if (bound is not None) and (declared(bounds[0]) !=
                                declared(children(init)[0])):
        return "the bound and the counter differ in declared type"
    if any(is_volatile(strip(node).get("referencedDecl", {}))
           for node in [children(init)[0]] + bounds):
        return "the counter or the bound is volatile"
    sources = [ref for ref in (decl_of(item) for item in
                               walk(children(init)[1])) if ref is not None]
    names = [counter] + guards + ([bound] if bound is not None else []) + \
        sources
    for name in names:
        if (name not in locals_) or (name in escaped):
            return (f"{locals_.get(name, 'a variable')} is not a local, or "
                    f"its address escapes")
    if (counter in written(body)) or ((bound is not None) and
                                      (bound in written(body))):
        return "the body writes the counter or the bound"
    if any(name in written(body) for name in sources):
        return "the body writes a variable the first clause reads"
    return None


def in_scope(node, files):
    begin = node.get("loc", {})
    begin = begin.get("expansionLoc", begin)
    name = begin.get("_at", ("?", 0))[0]
    return os.path.realpath(name) in files


def plain_use(item, parent):
    """True when a variable reference only reads, writes or steps the value,
    or is cast to void or measured by sizeof, so its address cannot leave."""
    kind = parent.get("kind")
    if kind == "ImplicitCastExpr":
        return parent.get("castKind") == "LValueToRValue"
    if kind == "CStyleCastExpr":
        return parent.get("castKind") == "ToVoid"
    if kind == "UnaryOperator":
        return parent.get("opcode") in ("++", "--")
    if (kind in ("BinaryOperator", "CompoundAssignOperator")) and \
            (parent.get("opcode") in ASSIGNMENTS):
        return strip(children(parent)[0]) is item
    return kind == "UnaryExprOrTypeTraitExpr"


def function_problems(func):
    """Yield (ForStmt, reason) for each loop in a function that fails."""
    locals_ = {}
    escaped = set()
    asm = False
    stack = [(func, {})]
    while stack:
        item, parent = stack.pop()
        kind = item.get("kind")
        if (kind == "ParmVarDecl") or \
                ((kind == "VarDecl") and
                 (item.get("storageClass") not in ("extern", "static"))):
            locals_[item.get("id")] = item.get("name", "?")
        elif (kind == "DeclRefExpr") and \
                (plain_use(item, parent) is False):
            escaped.add(item.get("referencedDecl", {}).get("id"))
        elif kind in ("GCCAsmStmt", "MSAsmStmt"):
            asm = True
        above = parent if kind == "ParenExpr" else item
        stack.extend((child, above) for child in reversed(children(item)))
    for item in walk(func):
        if item.get("kind") == "ForStmt":
            reason = "the function contains inline assembly" if asm else \
                loop_problem(item, locals_, escaped)
            if reason is not None:
                yield item, reason


LEXEME_RE = re.compile(
    r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
DIRECTIVE_RE = re.compile(r"^[ \t]*(?:#|%:)(?:[^\n]*\\\n)*[^\n]*", re.M)


def blank_all(match):
    return re.sub(r"[^\n]", " ", match.group(0))


def splice(text):
    """Delete backslash-newlines as translation phase 2 does, returning the
    text and each character's original line and byte column."""
    out = []
    places = []
    line = 1
    col = 1
    pos = 0
    while pos < len(text):
        if text.startswith("\\\n", pos):
            pos += 2
            line += 1
            col = 1
        else:
            out.append(text[pos])
            places.append((line, col))
            col += len(text[pos].encode("utf-8"))
            if text[pos] == "\n":
                line += 1
                col = 1
            pos += 1
    return "".join(out), places


def spelled_loops(raw):
    """Return the (line, column) of each for a file's code spells outside
    comments, literals and directives, and each spelling that could hide one:
    a loop macro, token pasting, a universal character name or a trigraph."""
    text, places = splice(raw)
    bare = LEXEME_RE.sub(blank_all, text)
    plain = DIRECTIVE_RE.sub(blank_all, bare)
    hidden = [(places[match.start()][0], "token pasting can form a loop this "
               "check cannot see") for match in re.finditer(r"##|%:%:", bare)]
    hidden += [(places[match.start()][0], "a universal character name can "
                "hide a loop this check cannot see")
               for match in re.finditer(r"\\[uU]", bare)]
    hidden += [(raw.count("\n", 0, match.start()) + 1, "a trigraph can spell "
                "a loop this check cannot see")
               for match in re.finditer(r"\?\?[=/'()!<>-]", raw)]
    hidden += [(places[match.start()][0], "a loop inside a macro cannot be "
                "checked in every expansion")
               for match in re.finditer(r"\bfor\b", bare)
               if plain[match.start()] != "f"]
    hidden += [(raw.count("\n", 0, match.start()) + 1, "a form feed or "
                "vertical tab can hide a directive this check cannot see")
               for match in re.finditer(r"[\f\v]", raw)]
    return ({places[match.start()]
             for match in re.finditer(r"\bfor\b", plain)}, sorted(set(hidden)))


def repo_path(name, root):
    """Return a repo-relative path under src/ or include/, or None."""
    try:
        rel = Path(os.path.realpath(name)).relative_to(root)
    except ValueError:
        return None
    return rel if rel.parts[0] in ("src", "include") else None


def scan(ast, covered=None, files=frozenset()):
    """Return 'file:line: function: reason' for each failing loop, adding
    the source lines of each checked loop to covered. Clang omits a location's
    file or line when it repeats, so all are replayed."""
    state = {"file": "?", "line": 0, "col": 0}
    for item in walk(ast):
        for loc in (item.get("loc", {}), item.get("range", {}).get("begin", {}),
                    item.get("range", {}).get("end", {})):
            for place in (loc.get("spellingLoc", loc),
                          loc.get("expansionLoc", {})):
                if "offset" in place:
                    state["file"] = place.get("file", state["file"])
                    state["line"] = place.get("line", state["line"])
                    state["col"] = place.get("col", state["col"])
                    place["_at"] = (state["file"], state["line"],
                                    state["col"])
    findings = []
    for item in walk(ast):
        if (item.get("kind") == "FunctionDecl") and \
                any(child.get("kind") == "CompoundStmt"
                    for child in children(item)) and in_scope(item, files):
            for loop, reason in function_problems(item):
                findings.append(f"{where_of(loop)[0]}:{where_of(loop)[1]}: "
                                f"{item.get('name', '?')}: {reason}")
            for loop in walk(item):
                if (covered is not None) and (loop.get("kind") == "ForStmt"):
                    begin = loop.get("range", {}).get("begin", {})
                    for place in (begin.get("spellingLoc", begin),
                                  begin.get("expansionLoc", begin)):
                        covered.add(place.get("_at", ("?", 0, 0)))
    return findings


def where_of(loop):
    begin = loop.get("range", {}).get("begin", {})
    begin = begin.get("expansionLoc", begin)
    return begin.get("_at", ("?", 0, 0))


def main(argv):
    if "--" not in argv:
        print("usage: check_loops.py [clang flags...] -- file.c...",
              file=sys.stderr)
        return 2
    split = argv.index("--")
    flags, files = argv[:split], argv[split + 1:]
    if len(files) == 0:
        print("no C sources to check", file=sys.stderr)
        return 2
    seen = set()
    covered = set()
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
        for finding in scan(json.loads(run.stdout), covered,
                            frozenset(project)):
            if finding not in seen:
                seen.add(finding)
                print(finding)
                status = 1
    compiled = set()
    for name, line, col in covered:
        rel = repo_path(name, root)
        if rel is not None:
            compiled.add((rel, line, col))
    sources = set(repo_path(path, root) for path in project)
    for name in sorted(sources - {None}):
        data = (root / name).read_bytes()
        if (b"\0" in data) and (name.suffix not in (".c", ".h", ".inc")):
            continue
        try:
            raw = data.decode("utf-8")
        except UnicodeDecodeError:
            print(f"{name.as_posix()}: file is not UTF-8 text, so its loops "
                  f"cannot be checked")
            status = 1
            continue
        loops, pastes = spelled_loops(raw.replace("\r\n", "\n").replace(
            "\r", "\n"))
        for line, reason in pastes:
            print(f"{name.as_posix()}:{line}: {reason}")
            status = 1
        for line, col in sorted(loops):
            if (name, line, col) not in compiled:
                print(f"{name.as_posix()}:{line}: loop is not compiled under "
                      f"this configuration, so it cannot be checked")
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
