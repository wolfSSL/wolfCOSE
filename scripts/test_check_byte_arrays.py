#!/usr/bin/env python3
"""Self-test for check_byte_arrays.py; needs clang on PATH."""

from pathlib import Path
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_byte_arrays  # noqa: E402

HITS = """#include <stdint.h>
typedef uint8_t first_t, second_t;
typedef uint8_t array_t[4];
typedef array_t nested_t;
typedef const second_t flag_t;
#define TEXT "m"
#define ID(x) x
#define NAME(v) #v
%:define SPELLED(v) %:v
struct label { uint8_t l[4]; int k; };
static const uint8_t a[] = "a";
static unsigned const char b[] = "b";
static const second_t c[] = "c";
static const nested_t d = "d";
static const uint8_t e[] = TEXT;
static const uint8_t f[] = ID(TEXT);
static const uint8_t g[] = NAME(g);
static const uint8_t h[] = SPELLED(h);
static const struct label i = { "i", 1 };
static const uint8_t j[] = ("j");
static const flag_t k[] = { "k" };
static const signed char l[] = "l";
const void* use(void);
const void* use(void)
{
    static const uint8_t m[] = "m";
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
    (void)h; (void)i; (void)j; (void)k; (void)l;
    return m;
}
"""

CLEAN = """#include <stdint.h>
#define JOIN(a, b) a ## b
static const char text[] = "text";
static const uint8_t bytes[] = { 0x01u, JOIN(0x0, 2u) };
static const char* const name = "name";
const void* use(void);
const void* use(void)
{
    (void)bytes;
    (void)name;
    return text;
}
"""


class ByteArrayTest(unittest.TestCase):
    def check(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.c"
            path.write_text(source, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                status = check_byte_arrays.main(["-std=c99", "--", str(path)])
        return status, [int(line.split(":")[1])
                        for line in out.getvalue().splitlines()]

    def test_every_byte_array_spelling_is_rejected(self):
        status, found = self.check(HITS)
        self.assertEqual(status, 1)
        self.assertEqual(sorted(found), list(range(11, 23)) + [26])

    def test_only_project_files_are_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("src", "dep"):
                (root / name).mkdir()
            byte = "static const unsigned char {0}[] = \"ab\";\n"
            (root / "dep" / "d.h").write_text(byte.format("dep"),
                                              encoding="utf-8")
            (root / "src" / "a.h").write_text(byte.format("own"),
                                              encoding="utf-8")
            (root / "src" / "a.c").write_text(
                '#include "a.h"\n#include "d.h"\nint x;\n', encoding="utf-8")
            saved = os.getcwd()
            os.chdir(root)
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(io.StringIO()):
                    status = check_byte_arrays.main(
                        ["-std=c99", "-I", "dep", "--", "src/a.c"])
            finally:
                os.chdir(saved)
        self.assertEqual(status, 1)
        self.assertEqual([Path(line.split(":")[0]).name
                          for line in out.getvalue().splitlines()], ["a.h"])

    def test_text_and_hex_arrays_are_accepted(self):
        self.assertEqual(self.check(CLEAN), (0, []))

    def test_unparsable_source_fails(self):
        self.assertEqual(self.check("static int x = ;\n")[0], 2)

    def test_clang_launch_failure_fails(self):
        def missing(*args, **kwargs):
            raise FileNotFoundError("clang")

        saved = check_byte_arrays.subprocess.run
        check_byte_arrays.subprocess.run = missing
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                status = check_byte_arrays.main(["--", "t.c"])
        finally:
            check_byte_arrays.subprocess.run = saved
        self.assertEqual(status, 2)

    def test_missing_input_fails(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(check_byte_arrays.main(["--"]), 2)
            self.assertEqual(check_byte_arrays.main([]), 2)


if __name__ == "__main__":
    unittest.main()
