#!/usr/bin/env python3
"""Self-test for check_loops.py; needs clang on PATH."""

from pathlib import Path
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_loops  # noqa: E402

PRELUDE = """#include <stddef.h>
enum { OK = 0, LIMIT = 4 };
typedef int status_t;
typedef volatile size_t vsize_t;
size_t g_count;
void keep(size_t* p);
int work(size_t i);
size_t next(void);
"""

GOOD = PRELUDE + """
int good(size_t n)
{
    int ret = OK;
    status_t done = 0;
    size_t i;
    size_t m = n;

    for (i = 0u; (ret == OK) && (i < m); i++) {
        ret = work(i);
    }
    for (i = n + 1u; (i < 4u) && (done == 0); i++) {
        done = work(i);
    }
    for (i = 0u; i < 8u; i++) {
        (void)work(i);
    }
    return ret;
}
"""

INACTIVE_LOOP = (GOOD + "#if 0\n" +
                 "void off(void)\n{\n    size_t k;\n\n" +
                 "    for (k = 0u; k < 2u; k++) {\n    }\n}\n" +
                 "#endif\n")

UNUSED_LOOP_MACRO = GOOD + "#define EACH(v) for (v = 0u; v < 2u; v--)\n"


def loop_function(prefix, loop, body="        ret = work(i);\n"):
    return (PRELUDE + "#define mutate(x) ((x)++)\n#define EACH(v) for (v = 0u;"
            " v < 2u; v--)\nint bad(size_t n)\n{\n    int ret = OK;\n"
            "    size_t i;\n" + prefix + "    " + loop + " {\n" + body +
            "    }\n    return ret;\n}\n")


BAD = {
    "bound address escapes": loop_function(
        "    keep(&n);\n", "for (i = 0u; (ret == OK) && (i < n); i++)"),
    "guard address escapes": loop_function(
        "    keep((size_t*)&ret);\n",
        "for (i = 0u; (ret == OK) && (i < n); i++)"),
    "body writes the counter": loop_function(
        "", "for (i = 0u; (ret == OK) && (i < n); i++)",
        "        i = 0u;\n"),
    "body writes the bound": loop_function(
        "", "for (i = 0u; (ret == OK) && (i < n); i++)", "        n++;\n"),
    "macro writes the bound": loop_function(
        "", "for (i = 0u; i < n; i++)", "        mutate(n);\n"),
    "file-scope bound": loop_function(
        "", "for (i = 0u; (ret == OK) && (i < g_count); i++)"),
    "member bound": loop_function(
        "    struct { size_t n; } s = { 1u };\n",
        "for (i = 0u; i < s.n; i++)"),
    "difference as first value": loop_function(
        "", "for (i = n - 1u; i < 4u; i++)"),
    "side effect in first clause": loop_function(
        "", "for (i = next(); i < n; i++)"),
    "missing first clause": loop_function("", "for (; i < n; i++)"),
    "wrong step": loop_function("", "for (i = 0u; i < n; i += 2u)"),
    "or condition": loop_function(
        "", "for (i = 0u; (ret == OK) || (i < n); i++)"),
    "two bounds": loop_function(
        "", "for (i = 0u; (i < n) && (i < 9u); i++)"),
    "call in condition": loop_function(
        "", "for (i = 0u; (work(i) == OK) && (i < n); i++)"),
    "macro-made loop": loop_function("", "EACH(i)", "        (void)i;\n"),
    "static counter": PRELUDE + "int f(size_t n)\n{\n    static size_t i;\n"
        "    for (i = 0u; i < n; i++) {\n    }\n    return 0;\n}\n",
    "global counter shadowed elsewhere": PRELUDE + "size_t i;\n"
        "int f(size_t n)\n{\n    {\n        size_t i = 0u;\n        (void)i;\n"
        "    }\n    for (i = 0u; i < n; i++) {\n    }\n    return 0;\n}\n",
    "volatile first value": loop_function(
        "    volatile size_t start = 0u;\n",
        "for (i = start; i < n; i++)"),
    "volatile bound": loop_function(
        "    volatile size_t lim = n;\n", "for (i = 0u; i < lim; i++)"),
    "non-int guard": loop_function(
        "    size_t left = n;\n",
        "for (i = 0u; (left != 0u) && (i < n); i++)"),
    "pointer guard": loop_function(
        "    const char* p = \"\";\n",
        "for (i = 0u; (p != NULL) && (i < n); i++)"),
    "volatile typedef bound": loop_function(
        "    vsize_t lim = n;\n", "for (i = 0u; i < lim; i++)"),
    "less-or-equal bound": loop_function("", "for (i = 0u; i <= n; i++)"),
    "bool counter": loop_function(
        "    _Bool b;\n", "for (b = 0; b < n; b++)", "        (void)b;\n"),
    "double counter": loop_function(
        "    double d;\n", "for (d = 0; d < n; d++)", "        (void)d;\n"),
    "narrow counter": loop_function(
        "    unsigned char c;\n", "for (c = 0u; c < n; c++)",
        "        (void)c;\n"),
    "signed counter, unsigned bound": loop_function(
        "    int k;\n", "for (k = 0; k < n; k++)", "        (void)k;\n"),
    "first value written in the body": loop_function(
        "    size_t start = 0u;\n", "for (i = start; i < n; i++)",
        "        start++;\n"),
    "signed counter, unsigned literal bound": loop_function(
        "    long k;\n", "for (k = 0; k < 4u; k++)", "        (void)k;\n"),

    "dereferenced bound": loop_function(
        "", "for (i = 0u; i < *(const size_t*)16; i++)"),
    "builtin address": loop_function(
        "    size_t* p = __builtin_addressof(i);\n",
        "for (i = 0u; i < n; i++)", "        *p = 0u;\n"),
    "enumerator bound": loop_function("", "for (i = 0u; i < LIMIT; i++)"),
    "arithmetic constant bound": loop_function(
        "", "for (i = 0u; i < (8u / 2u); i++)"),
    "literal too large for a 16-bit int": loop_function(
        "", "for (i = 0u; i < 40000u; i++)"),
    "bound of another declared type": loop_function(
        "    unsigned long m = n;\n", "for (i = 0u; i < m; i++)"),
    "inline assembly": loop_function(
        "", "for (i = 0u; i < n; i++)", "        __asm__(\"\");\n"),
}


class LoopTest(unittest.TestCase):
    def check(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.c"
            path.write_text(source, encoding="utf-8")
            out = io.StringIO()
            saved = os.getcwd()
            os.chdir(tmp)
            try:
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = check_loops.main(["-std=gnu99", "--", str(path)])
            finally:
                os.chdir(saved)
        return status, out.getvalue()

    def test_well_formed_loops_are_accepted(self):
        self.assertEqual(self.check(GOOD), (0, ""))

    def test_malformed_loops_are_rejected(self):
        for name, source in BAD.items():
            with self.subTest(name=name):
                status, out = self.check(source)
                self.assertEqual(status, 1, out)
                self.assertEqual(len(out.splitlines()), 1, out)

    def check_in_tree(self, source, extra=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in dict(extra or {}, **{"src/a.c": source}).items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                if isinstance(text, bytes):
                    (root / name).write_bytes(text)
                else:
                    (root / name).write_text(text, encoding="utf-8")
            saved = os.getcwd()
            os.chdir(root)
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = check_loops.main(["-std=c99", "-I", "dep", "--",
                                               "src/a.c"])
            finally:
                os.chdir(saved)
        return status, out.getvalue().splitlines()

    def test_compiled_tree_is_accepted(self):
        self.assertEqual(self.check_in_tree(GOOD), (0, []))

    def test_uncompiled_loops_are_rejected(self):
        tail = ": loop is not compiled under this configuration, so it " \
            "cannot be checked"
        lines = len(GOOD.splitlines())
        self.assertEqual(self.check_in_tree(INACTIVE_LOOP),
                         (1, [f"src/a.c:{lines + 6}{tail}"]))
        macro = ": a loop inside a macro cannot be checked in every expansion"
        self.assertEqual(self.check_in_tree(UNUSED_LOOP_MACRO),
                         (1, [f"src/a.c:{lines + 1}{macro}"]))
        header = {"src/a.h": "#define EACH(v) for (v = 0u; v < 2u; v--)\n"}
        self.assertEqual(self.check_in_tree('#include "a.h"\n' + GOOD, header),
                         (1, [f"src/a.h:1{macro}"]))
        self.assertEqual(self.check_in_tree(GOOD, header),
                         (1, [f"src/a.h:1{macro}"]))
        mixed = "#define LOOP(v, step) for (v = 0u; v < 2u; step)\n" + GOOD + \
            "void two(void)\n{\n    size_t k;\n    LOOP(k, k++) {\n    }\n" \
            "#if 0\n    LOOP(k, k--) {\n    }\n#endif\n}\n"
        self.assertEqual(self.check_in_tree(mixed), (1, [f"src/a.c:1{macro}"]))
        spaced = "#\vdefine LOOP(v) for (v = 0u; v < 2u; v++)\n" + GOOD
        self.assertEqual(self.check_in_tree(spaced), (1, [
            "src/a.c:1: a form feed or vertical tab can hide a directive this "
            "check cannot see", f"src/a.c:1{macro}"]))

    def test_spliced_and_dependency_expanded_loops_are_rejected(self):
        tail = ": loop is not compiled under this configuration, so it " \
            "cannot be checked"
        lines = len(GOOD.splitlines())
        spliced = GOOD + "#if 0\nvoid off(size_t k)\n{\n    f\\\nor (k = 0u; " \
            "k < 2u; k--) {\n    }\n}\n#endif\n"
        self.assertEqual(self.check_in_tree(spliced),
                         (1, [f"src/a.c:{lines + 4}{tail}"]))
        shared = GOOD + "#define FIRST(a, b) a\nvoid one(size_t k)\n{\n" \
            "    FIRST(for (k = 0u; k < 2u; k++) {}, for (k = 0u; k < 2u; " \
            "k--) {})\n}\n"
        self.assertEqual(self.check_in_tree(shared),
                         (1, [f"src/a.c:{lines + 4}{tail}"]))
        for spelling, reason in (
                ("LOOP(v) f ## or", "token pasting can form a loop this check"),
                ("LOOP(v) f %:%: or",
                 "token pasting can form a loop this check"),
                ("\\u00c0(v) for", "a universal character name can hide a "
                 "loop this check"),
                ("LOOP(v) f?" "?/\nor", "a trigraph can spell a loop this check")):
            source = GOOD + "#define " + spelling + " (v = 0u; v < 2u; v--)\n"
            with self.subTest(spelling=spelling):
                status, out = self.check_in_tree(source)
                self.assertEqual(status, 1)
                self.assertIn(f"src/a.c:{lines + 1}: {reason} cannot see", out)
        files = {"src/a.h": "#define EACH(v) for (v = 0u; v < 2u; v--)\n",
                 "dep/d.h": "static inline void spin(void)\n{\n"
                 "    unsigned k;\n    EACH(k) {\n    }\n}\n"}
        self.assertEqual(self.check_in_tree(
            '#include "a.h"\n#include "d.h"\n' + GOOD, files),
            (1, ["src/a.h:1: a loop inside a macro cannot be checked in every "
                 "expansion"]))

    def test_digraph_directives_are_directives(self):
        source = "%:define NAME(x) %:x\n" + GOOD + \
            "static const char name[] = NAME(ok);\n"
        self.assertEqual(self.check_in_tree(source), (0, []))
        hidden = "%:define LOOP(v) for (v = 0u; v < 2u; v++)\n" + GOOD
        self.assertEqual(self.check_in_tree(hidden), (1, [
            "src/a.c:1: a loop inside a macro cannot be checked in every "
            "expansion"]))

    def test_included_fragments_are_checked(self):
        fragment = {"src/loop.inc": "static void spin(size_t n)\n{\n"
                    "    size_t k;\n    for (k = 0u; k < n; k--) {\n    }\n}\n"}
        status, out = self.check_in_tree(GOOD + '#include "loop.inc"\n',
                                         fragment)
        self.assertEqual(status, 1)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith("src/loop.inc:4: spin: "), out)

    def test_columns_count_bytes(self):
        source = GOOD + "void micro(void)\n{\n    size_t k;\n" \
            "    /* \u00b5s */ for (k = 0u; k < 2u; k++) {\n    }\n}\n"
        self.assertEqual(self.check_in_tree(source), (0, []))

    def test_build_artifacts_are_skipped(self):
        artifacts = {"src/a.o": b"\x7fELF\x00\xff for (",
                     "include/b.h": b"\xff\n"}
        self.assertEqual(self.check_in_tree(GOOD, artifacts), (1, [
            "include/b.h: file is not UTF-8 text, so its loops cannot be "
            "checked"]))

    def test_dependency_headers_are_not_checked(self):
        dep = {"dep/d.h": "static inline void spin(unsigned n)\n{\n"
               "    unsigned k;\n    for (k = n; k != 0u; k--) {\n    }\n}\n"}
        self.assertEqual(self.check_in_tree('#include "d.h"\n' + GOOD, dep),
                         (0, []))

    def test_clang_failures_fail(self):
        self.assertEqual(self.check("int x = ;\n")[0], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check_loops.main(["--"]), 2)
            self.assertEqual(check_loops.main([]), 2)
        saved = check_loops.subprocess.run

        def missing(*args, **kwargs):
            raise FileNotFoundError("clang")

        check_loops.subprocess.run = missing
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(check_loops.main(["--", "t.c"]), 2)
        finally:
            check_loops.subprocess.run = saved


if __name__ == "__main__":
    unittest.main()
