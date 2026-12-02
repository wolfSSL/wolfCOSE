# MISRA C Compliance

wolfCOSE strives for MISRA C compliance and is checked in CI on every pull request. The project is not yet fully MISRA C:2023 compliant since there is no checker for 2023 that is publicly available yet. We do fully test and support the 2012 Misra-C standard. Full MISRA C:2023 verification requires commercial tooling (like LDRA, Polyspace, Cppcheck Premium). The current free tooling provides around 80% coverage across syntax, essential type, and data-flow rules.

## Coverage

### MISRA C:2012

Verified via cppcheck's MISRA addon (`--addon=misra`) with all wolfCOSE algorithm and feature macros defined. Covers ~65-75% of decidable MISRA C:2023 rules including:

- Syntax rules (comments, declarations, expressions)
- Control flow rules (goto, switch, loops)
- Declaration and type rules
- Pointer and array rules

**Workflow**: `.github/workflows/misra-2012.yml`

All wolfCOSE and wolfSSL feature macros are explicitly defined so cppcheck checks the full code path rather than enumerating wolfSSL's hundreds of platform `#ifdef` configurations. This includes all four default-off experimental COSE-HPKE operation gates, `WOLFCOSE_EXPERIMENTAL`, wolfSSL HPKE support, and `WOLFCOSE_ENABLE_DEPRECATED_ALGS`, so draft HPKE code and opt-in RFC 9053 algorithm paths are analyzed rather than silently excluded. See [Macros](Macros.md) for the complete list.

### MISRA C:2023

MISRA C:2023 is essentially MISRA C:2012 plus Amendments 1-4. Since free tooling does not directly support MISRA C:2023, compliance is approximated using two approaches:

**Strict Compiler Warnings** 17 MISRA-adjacent GCC flags beyond the project's standard `-Wall -Wextra -Wpedantic -Wshadow -Wconversion`:

| Flag | MISRA Rule | Purpose |
|------|-----------|---------|
| `-Wcast-qual` | Rule 11.8 | Const qualifier preservation |
| `-Wstrict-prototypes` | Rule 8.2 | Function declaration completeness |
| `-Wmissing-prototypes` | Rule 8.2 | Missing function prototypes |
| `-Wold-style-definition` | Rule 8.2 | Old-style function definitions |
| `-Wdeclaration-after-statement` | Rule 8.x | C90-style declaration ordering |
| `-Wundef` | Rule 20.9 | Undefined macro in `#if` |
| `-Wfloat-equal` | Rule 13.4 | Float equality comparison |
| `-Wpointer-arith` | Rule 18.x | Pointer arithmetic safety |
| `-Wredundant-decls` | Rule 8.x | Redundant declarations |
| `-Wnested-externs` | Rule 8.x | Nested extern declarations |
| `-Wformat=2` | Rule 21.6 | Format string safety |
| `-Wformat-security` | Rule 21.6 | Format string security |
| `-Wlogical-op` | Rule 12.x | Logical vs bitwise operators |
| `-Wjump-misses-init` | Rule 15.1 | Goto skipping initialization |
| `-Wdouble-promotion` | Rule 10.x | Implicit float-to-double |
| `-Wnull-dereference` | Safety | Null pointer dereference |
| `-Wsign-conversion` | Rule 10.x | Signed/unsigned conversion |

**clang-tidy Checks** covers standard library safety (Amendment 3), deep data-flow analysis, and CERT C rules that map to MISRA 2023 logic:

| Check Category | Coverage |
|---------------|----------|
| `bugprone-*` | Unsafe patterns (buffer overflows, integer overflows, suspicious constructs) |
| `cert-*` | CERT C rules mapping to MISRA 2023 logic |
| `clang-analyzer-*` | Inter-procedural data-flow analysis, pointer tracking |
| `misc-*` | Miscellaneous safety checks (excluding `misc-include-cleaner`) |

**Workflow**: `.github/workflows/misra-2023.yml`

## Coverage Summary

| Area | cppcheck (2012) | Compiler Flags + clang-tidy (2023) | Commercial Tools |
|------|----------------|-----------------------------------|-----------------|
| Syntax Rules | High (~90%) | High (~95%) | 100% |
| Essential Types | Medium (~50%) | High (~80%) | 100% |
| Data Flow | Low (~30%) | Medium (~50%) | 100% |
| Std Lib Safety | Low (~20%) | Medium (~60%) | 100% |

## MISRA C:2012 Rule Enforcement

The MISRA C:2012 workflow does not suppress any project rule IDs. It retains
the raw analyzer output, separately reports approved deviations and proven
analyzer limitations, and fails every undeviated finding in `src/` or
`include/wolfcose/`. The remaining cppcheck suppressions only exclude generic
analyzer diagnostics and findings inside third-party wolfSSL headers.

The analyzer includes `tests/misra_consumer.c` as a downstream translation
unit. This gives public APIs and public constants a real external use for Rules
8.7 and 2.5 without linking analyzer-only code into the library. For Rule 2.5,
cppcheck does not count a macro used only by an `#if` or `#ifdef`; the report
classifier accepts that limitation only after finding the exact macro in a
tracked conditional preprocessing directive.

### Approved deviations

| ID | Rule | Location | Rationale and validation |
|----|------|----------|--------------------------|
| D-11.4-001 | 11.4 | `wolfCose_RangesOverlap` in `src/wolfcose_util.c` | The library's buffer-alias checks, such as a verify scratch buffer against its message, share this helper, so their cost does not grow with a caller's buffer size. ISO C leaves relational comparison of pointers to unrelated objects undefined, so the helper compares the two start addresses as `uintptr_t`. This assumes a flat address space in which `uintptr_t` preserves byte order, which holds on every supported target. The conversion is confined to the two anchored lines and never converts an integer back to a pointer. The PSA tests reject exact and partial overlaps of the claims structure, the component array and the scratch buffer, the countersignature tests reject forward and reverse partial output overlaps, and the verify scratch-alias tests reject a scratch buffer that aliases the message. |
| D-19.2-001 | 19.2 | `WOLFCOSE_KEY.key` | The public, discriminated union preserves the established ABI and embedded-memory footprint. `kty` and `attachedType` govern member access. Replacing it with a structure would break ABI and increase RAM. The full tests exercise the supported members, and CI anchors the deviation to the exact union boundaries. |
| D-11.8-002 | 11.8 | `wolfCose_Hpke0Seal` plaintext input | The pinned wolfSSL `wc_HpkeSealBase()` interface accepts a mutable plaintext pointer even though its implementation only consumes plaintext while writing to its distinct ciphertext output. The wrapper keeps the wolfCOSE public input const-qualified and avoids a payload-sized copy in constrained builds. The deviation is anchored to the one interoperability cast and covered by the HPKE unit and sanitizer CI lanes. |
| D-11.8-003 | 11.8 | `wolfCose_Hpke0Open` ciphertext input | The pinned wolfSSL `wc_HpkeOpenBase()` interface accepts a mutable ciphertext pointer even though its implementation only consumes ciphertext while writing to its distinct plaintext output. The wrapper keeps the wolfCOSE public input const-qualified and avoids a ciphertext-sized copy in constrained builds. The deviation is anchored to the one interoperability cast and covered by the HPKE unit and sanitizer CI lanes. |

The C509 module (`src/wolfcose_c509.c`, `include/wolfcose/c509.h`) carries three
groups of advisory-rule deviations, each anchored individually in
`scripts/misra-deviations.json`:

- **`D-2.4-001` (Rule 2.4)** — the public `enum wc_CoseC509KeyType` tag. It is
  referenced only through its typedef'd values (`WOLFCOSE_C509_KEY_*`), so the
  tag itself is unused, but it is part of the published header's declared shape
  and removing it would be gratuitous API churn.
- **`D-8.9-001`…`016` (Rule 8.9)** — the file-scope `static const` DER building
  blocks (the version prefix, the extension OIDs, the BasicConstraints value
  literals, and the signature/SPKI/attribute/EKU codepoint tables). Each is used
  by a single emit/lookup function, but keeping them at file scope preserves one
  byte-exact, auditable definition of each wire constant against the draft;
  moving one into its caller would only cascade the rule to the entries it
  references.
- **`D-10.1-001`…`004` (Rule 10.1)** — four uses of `WOLFCOSE_C509_MAX_DER` /
  `C509_RSA_RECOVER_BUF` (the RSA recover-buffer enum, the shared
  `c509_rsa_sig_oversized` bound check, the `der[]` reconstruction buffer, and
  the `c509_type3_build_cert` size argument). These are a Cppcheck 2.13.0
  false positive: on a wolfSSL whose `RSA_MAX_SIZE` is a *composite* macro
  (`FP_MAX_BITS / 2`, as on master — the configuration the gate builds), 2.13's
  essential-type model mis-flags the all-unsigned size arithmetic. The macro
  already casts to `word32`, so there is no cast that clears it, and newer
  Cppcheck does not report it. The duplicated PSS/PKCS#1 bound check was first
  folded into one helper so the comparison has a single auditable site.

Rule 10.6 is **not** deviated: the fourteen `flag = cond ? 1 : 0` sites 2.13
mis-read as a narrow composite assigned to a wider object were rewritten as
`if`/`else` (or, for the RSA pad, a small helper), which the analyzer accepts
with no change to behaviour or coverage.

`scripts/misra-deviations.json` identifies only these source locations. The
classifier also pins a hash of the public union declaration. It fails if an
expected diagnostic disappears, an anchor or approved declaration changes, or
an additional finding of either rule appears, so a deviation cannot silently
broaden or become stale.

### Project-wide deviations not reported by the configured analyzers

The configured cppcheck and clang-tidy runs do not emit a diagnostic for these
patterns, so they cannot be anchored to analyzer output. Instead the MISRA
workflow runs `scripts/check_loops.py` over every `src/*.c` translation unit
with the analysis flags. It reads clang's AST, so macros, typedefs and
conditional compilation are resolved by the compiler. Every `for` loop in a
file of any kind under `src/` or `include/` must set a local counter from an
integer literal, a local, or a sum of them, step it with `++` in the third
clause, and test it in the second clause with one `<` comparison against a
bound. The counter must be an `int`, `long` or `long long`, signed or unsigned,
that the comparison uses without conversion. The bound is a local of the
counter's declared type, or an integer literal of at most 32767, unsigned only
for an unsigned counter, which fits `int` on every target, so on any data model
the bound fits the counter's type and the counter reaches it without wrapping.
That comparison may only be joined with `&&` to guards that compare a local
`int` to a constant. The counter, bound and guards must be parameters or
automatic locals that are not `volatile` and whose address is never taken
anywhere in the function, and the body may not write the counter, the bound or
a local the first clause reads. No other code can therefore change them, and
the counter bound limits every loop. A function with inline assembly fails, as
does any `for` that a file under `src/` or `include/` spells and no compiled
unit contains, so a loop outside the analysis configuration is never silently
skipped. A `for` anywhere in a directive there, such as a macro body, fails
too, since each expansion can differ. Token pasting, universal character names,
trigraphs, form feeds and vertical tabs in those files fail as well, since they
could form or hide a `for` the source never plainly spells. Any use of a local
other than reading, assigning, stepping, `sizeof` or a cast to `void` counts as
taking its address. Code under a conditional inside a compiled loop is checked
only as the analysis flags select it. Functions in wolfSSL and system headers
are not checked. A loop bounded by a structure field or by a count decoded
through a pointer copies it to a local first. `scripts/test_check_loops.py`
tests the check before each run.

| ID | Rule | Scope | Rationale and validation |
|----|------|-------|--------------------------|
| D-14.2-001 | 14.2 | `for` loops in `src/` and `include/` whose second clause adds a local `int` status or flag compared with a constant, such as `ret == WOLFCOSE_SUCCESS` or `needRng`, `overlap`, `overlaps` and `haveLms`, to the counter bound, as proven by `scripts/check_loops.py` | The single-exit convention behind Rules 15.1 and 15.5 propagates a failure or a found result through the controlling expression instead of `break` or `return`. The guard can only skip the loop or stop it early: the counter is the only object the third clause changes, no body writes the counter or its bound, and the bound limits every loop. Replacing the pattern would add a second flag to each loop and duplicate the status test, with no change in behaviour. The `coverage-force-failure` and `eat-psa-coverage-force-failure` targets inject failures that stop status-guarded loops early. A unit test in the external-signer lane makes `needRng` stop its loop after the first signer. |
| D-1.2-001 | 1.2 | `wolfCose_ZeroBarrier` in `src/wolfcose_util.c` | `wolfCose_ForceZero` calls this barrier through a volatile function pointer so the compiler cannot drop the preceding wipe. If the optimizer still resolves and inlines that call, an empty GNU `__asm__ __volatile__` statement with a `memory` clobber keeps the stores. The statement is compiled only for GCC-compatible compilers (`__GNUC__`, which includes Clang) other than Arm Compiler 5 (`__CC_ARM`), and not when `WOLFSSL_NO_ASM` is defined; every other build gets a plain no-op. It emits no instructions, is the only assembly in the library, and is confined to this one static function. The zeroize test lane checks that every secret wipe still runs. |

## MISRA C:2023 Deviations (clang-tidy)

The following clang-tidy checks are suppressed in the MISRA 2023 workflow. GCC strict MISRA warnings are fully clean (0 warnings).

### bugprone-branch-clone: Identical Consecutive Switch Branches

**Location:** `src/wolfcose_alg.c` (algorithm dispatch switches)

**Justification:** Different COSE algorithms intentionally map to the same wolfCrypt value. For example, ES512 and EdDSA both use `WC_HASH_TYPE_SHA512`, and A128GCM/A192GCM share the same nonce length. The switch branches are not bugs; they represent distinct algorithm IDs with identical cryptographic parameters.

### bugprone-easily-swappable-parameters: Adjacent Parameters of Similar Types

**Location:** Multiple public API functions

**Justification:** Advisory warning about adjacent function parameters of the same type (e.g., `size_t payloadLen, size_t detachedLen`). Fixing requires reordering or wrapping parameters, which would break the public API. The parameter ordering follows RFC 9052 structure conventions.

## Examples and Test Code

`examples/` and `tests/` are runnable demonstration and test programs, not part of the shippable library, and are held to the same style rules where it keeps them useful as reference implementations. They are clean of the rules the library observes (no `goto`, fixed-length-coordinate checks, const-qualified literal payloads, braced statement bodies, unsigned size arithmetic, explicit precedence). The remaining deviations are inherent to runnable demos:

### Rule 21.6: Standard I/O (and 17.7 on its return value)

**Location:** `examples/`, `tests/`.

**Justification:** Demos and test harnesses print human-readable status and PASS/FAIL to the console with `printf`/`fprintf`; the ignored return value (Rule 17.7) is part of the same console-output use. A real integration replaces this one call with a platform output routine. Library code under `src/` uses no standard I/O.

### Rule 10.3: Text literals in byte arrays

**Location:** `examples/`, `tests/`.

**Justification:** Demos and tests initialise `uint8_t` payload, key identifier and label arrays from string literals so the text stays readable. The stored bytes are the same as an explicit hex list, and the wolfCOSE APIs take them as opaque byte strings. Library code under `src/` and `include/` uses hex byte lists for every such constant. The MISRA workflow runs `scripts/check_byte_arrays.py` over every `src/*.c` translation unit under the analysis configuration; it reads clang's AST, where a string literal that initializes an array takes that array's type, and fails on any literal whose element type resolves through typedefs to `unsigned char` or `signed char`, however the declaration is spelled. It also fails if clang cannot parse a unit.

### Rule 15.5: Multiple return / single point of exit

**Location:** `examples/`, `tests/`.

**Justification:** Demonstration code uses early returns for linear, readable top-to-bottom flow. The library itself observes single-exit with cascading `if (ret == 0)` and a single `return`.

### Rule 2.5: Unused macro definitions

**Location:** `examples/`, `tests/`.

**Justification:** Same false positive as the library: CI passes explicit `-D` feature flags so cppcheck checks one code path, which makes the guarded-away feature `#define`s look unused.

### Rules 8.6 / 5.9 / 8.9: External/internal identifier definitions

**Location:** `examples/`.

**Justification:** Each demo is a standalone program with its own `main` and `demo_*` helpers. cppcheck reports these when scanning all demo translation units in a single pass; each program links independently, so there is no real multiple-definition.

## Fully Compliant Rules (Notable)

| Rule | Status | Notes |
|------|--------|-------|
| Rule 15.1 (no goto) | Compliant | All functions use cascading `if (ret == WOLFCOSE_SUCCESS)` with a single `return ret` |
| Rule 15.5 (single exit) | Compliant | All functions have exactly one return statement |
| Rule 17.2 (no recursion) | Compliant | CBOR decoder uses iterative traversal with a bounded stack (`WOLFCOSE_CBOR_MAX_DEPTH`) |
| Rule 17.7 (check returns) | Compliant | All return values checked or explicitly cast to `(void)` |
| Rule 12.1 (explicit precedence) | Compliant | All `&&`/`||` operands and mixed arithmetic explicitly parenthesized |
