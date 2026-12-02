#!/bin/sh

set -eu

scan_status=0
allocators='malloc|calloc|realloc|free|strdup|alloca|aligned_alloc'
allocators="${allocators}|reallocarray|valloc|XMALLOC|XCALLOC|XREALLOC|XFREE"
allocator_call="(^|[^[:alnum:]_])(${allocators})[[:space:]]*[(]"
allocator_ref="([=(&,{]|return[[:space:]]+)[[:space:]]*"
allocator_ref="${allocator_ref}(&[[:space:]]*)?(${allocators})[[:space:]]*[,;})]"
# wolfCrypt's WC_ALLOC_VAR / WC_ALLOC_VAR_EX expand to XMALLOC under
# WOLFSSL_SMALL_STACK, a hidden heap path the literal-allocator patterns above
# cannot see. Flag the call form (name immediately followed by "(") so the
# invariant cannot be re-introduced through the macro; prose mentions in
# comments carry no "(" and are not matched.
wc_alloc_var="(^|[^[:alnum:]_])WC_ALLOC_VAR[A-Za-z0-9_]*[[:space:]]*[(]"
grep -REn --include='*.c' --include='*.h' \
    -e "$allocator_call" -e "$allocator_ref" -e "$wc_alloc_var" \
    src include tests tools examples || scan_status=$?

if [ "$scan_status" -eq 0 ]; then
    echo "FAIL: dynamic allocation call (or WC_ALLOC_VAR) found"
    exit 1
fi

if [ "$scan_status" -ne 1 ]; then
    echo "FAIL: dynamic allocation scan failed"
    exit "$scan_status"
fi

echo "PASS: no dynamic allocation calls"
