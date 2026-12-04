/* settings.h
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfCOSE.
 *
 * wolfCOSE is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfCOSE is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/* wolfCOSE compile-time configuration.
 *
 * Default: every algorithm wolfSSL provides is enabled (full build), except the
 * RFC 9053 alg IDs that RFC 9864 deprecates (opt in with
 * WOLFCOSE_ENABLE_DEPRECATED_ALGS). Strip an individual feature with
 * WOLFCOSE_NO_<X>.
 *
 * WOLFCOSE_LEAN: lean build. Only the core stays on (COSE_Sign1/Encrypt0/Mac0
 * with ESP256, AES-GCM, HMAC-SHA256) and everything else becomes opt-in via
 * WOLFCOSE_ENABLE_<X>.
 *
 * An extension is on when: explicitly enabled (WOLFCOSE_ENABLE_<X>), or it is a
 * full (non-LEAN) build and wolfSSL provides the primitive and it is not opted
 * out. Explicitly enabling something wolfSSL cannot provide is a hard error.
 *
 * Configure via -D flags or the wolfSSL user_settings.h (included before this).
 */

#ifndef WOLFCOSE_SETTINGS_H
#define WOLFCOSE_SETTINGS_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/version.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----- Convenience profiles -----
 * One define each; footprint numbers and rationale live in docs/Macros.md.
 * Each switch is set only if the user has not already chosen it. */

/* Smallest verify-only COSE_Sign1 (ES256). */
#ifdef WOLFCOSE_LEAN_VERIFY
    #ifndef WOLFCOSE_LEAN
        #define WOLFCOSE_LEAN
    #endif
    #ifndef WOLFCOSE_NO_SIGN1_SIGN
        #define WOLFCOSE_NO_SIGN1_SIGN
    #endif
    #ifndef WOLFCOSE_NO_ENCRYPT0
        #define WOLFCOSE_NO_ENCRYPT0
    #endif
    /* A PSA/EAT Mac0 opt-in retains verification only for a full #tfm receiver. */
    #if !defined(WOLFCOSE_NO_MAC0) && \
        !defined(WOLFCOSE_ENABLE_EAT_PSA_MAC0)
        #define WOLFCOSE_NO_MAC0
    #endif
    #ifndef WOLFCOSE_NO_MAC0_CREATE
        #define WOLFCOSE_NO_MAC0_CREATE
    #endif
    #ifndef WOLFCOSE_NO_KEY_ENCODE
        #define WOLFCOSE_NO_KEY_ENCODE
    #endif
    #ifndef WOLFCOSE_NO_KEY_DECODE
        #define WOLFCOSE_NO_KEY_DECODE
    #endif
#endif /* WOLFCOSE_LEAN_VERIFY */

/* Verify-only COSE_Sign1 with ML-DSA (implies WOLFCOSE_LEAN_MLDSA, no signing). */
#ifdef WOLFCOSE_LEAN_VERIFY_MLDSA
    #ifndef WOLFCOSE_LEAN_MLDSA
        #define WOLFCOSE_LEAN_MLDSA
    #endif
    #ifndef WOLFCOSE_NO_SIGN1_SIGN
        #define WOLFCOSE_NO_SIGN1_SIGN
    #endif
#endif /* WOLFCOSE_LEAN_VERIFY_MLDSA */

/* Verify-only COSE_Sign1 with HSS/LMS (implies WOLFCOSE_LEAN_LMS, no signing). */
#ifdef WOLFCOSE_LEAN_VERIFY_LMS
    #ifndef WOLFCOSE_LEAN_LMS
        #define WOLFCOSE_LEAN_LMS
    #endif
    #ifndef WOLFCOSE_NO_SIGN1_SIGN
        #define WOLFCOSE_NO_SIGN1_SIGN
    #endif
#endif /* WOLFCOSE_LEAN_VERIFY_LMS */

/* Lean HSS/LMS-only COSE_Sign1 sign+verify (no ES256, Sign1 only). */
#ifdef WOLFCOSE_LEAN_LMS
    #ifndef WOLFCOSE_LEAN
        #define WOLFCOSE_LEAN
    #endif
    #ifndef WOLFCOSE_ENABLE_LMS
        #define WOLFCOSE_ENABLE_LMS
    #endif
    #ifndef WOLFCOSE_NO_ES256
        #define WOLFCOSE_NO_ES256
    #endif
    #ifndef WOLFCOSE_NO_ENCRYPT0
        #define WOLFCOSE_NO_ENCRYPT0
    #endif
    #ifndef WOLFCOSE_NO_MAC0
        #define WOLFCOSE_NO_MAC0
    #endif
    #ifndef WOLFCOSE_NO_KEY_ENCODE
        #define WOLFCOSE_NO_KEY_ENCODE
    #endif
    #ifndef WOLFCOSE_NO_KEY_DECODE
        #define WOLFCOSE_NO_KEY_DECODE
    #endif
#endif /* WOLFCOSE_LEAN_LMS */

/* The sign+verify LMS profile against a wolfSSL that cannot sign LMS would
 * compile and then reject every local signing call at runtime. */
#if defined(WOLFCOSE_LEAN_LMS) && !defined(WOLFCOSE_LEAN_VERIFY_LMS) && \
    defined(WOLFSSL_LMS_VERIFY_ONLY) && !defined(WOLFCOSE_ENABLE_EXT_SIGN)
    #error "WOLFCOSE_LEAN_LMS needs a sign-capable wolfSSL LMS build; use WOLFCOSE_LEAN_VERIFY_LMS with WOLFSSL_LMS_VERIFY_ONLY"
#endif

/* Lean ML-DSA-only COSE_Sign1 sign+verify (no ES256, Sign1 only). */
#ifdef WOLFCOSE_LEAN_MLDSA
    #ifndef WOLFCOSE_LEAN
        #define WOLFCOSE_LEAN
    #endif
    #ifndef WOLFCOSE_ENABLE_MLDSA
        #define WOLFCOSE_ENABLE_MLDSA
    #endif
    #ifndef WOLFCOSE_NO_ES256
        #define WOLFCOSE_NO_ES256
    #endif
    #ifndef WOLFCOSE_NO_ENCRYPT0
        #define WOLFCOSE_NO_ENCRYPT0
    #endif
    #ifndef WOLFCOSE_NO_MAC0
        #define WOLFCOSE_NO_MAC0
    #endif
    #ifndef WOLFCOSE_NO_KEY_ENCODE
        #define WOLFCOSE_NO_KEY_ENCODE
    #endif
    #ifndef WOLFCOSE_NO_KEY_DECODE
        #define WOLFCOSE_NO_KEY_DECODE
    #endif
#endif /* WOLFCOSE_LEAN_MLDSA */

/* ----- Integration seams -----
 *
 * Opt-in in every build, including a full one. These are not algorithms, so
 * there is no "wolfSSL provides the primitive" clause to auto-enable them and a
 * default build is byte-identical to one built without them.
 * ----- */

/* External/delegated signing: the caller supplies the signature over the
 * to-be-signed bytes, so no private key material enters wolfCOSE — extension. */
#if defined(WOLFCOSE_ENABLE_EXT_SIGN)
    #define WOLFCOSE_EXT_SIGN
#endif

/* ----- Experimental (draft, pre-RFC) features -----
 * Draft or unstable features — IETF Internet-Drafts not yet finalized as an
 * RFC, where the wire format or API may still change — require an explicit
 * acknowledgement. WOLFCOSE_EXPERIMENTAL enables no functionality on its own; it
 * only permits the individually selected experimental features below, each of
 * which keeps its own WOLFCOSE_ENABLE_<X> opt-in. See docs/Macros.md.
 *
 * Every experimental feature copies the guard form below into its own section:
 * enabling the feature without WOLFCOSE_EXPERIMENTAL is a hard error. */

/* Reference exemplar and validation target. Enables no functionality; it exists
 * only to document the pattern and let CI exercise the acknowledgement gate. */
#if defined(WOLFCOSE_ENABLE_EXPERIMENTAL_EXAMPLE) && !defined(WOLFCOSE_EXPERIMENTAL)
    #error "WOLFCOSE_ENABLE_EXPERIMENTAL_EXAMPLE selects experimental draft code (spec not yet a finalized RFC); also define WOLFCOSE_EXPERIMENTAL to acknowledge"
#endif

/* C509 (CBOR-encoded X.509): draft-ietf-cose-cbor-encoded-cert is an IETF
 * Internet-Draft, not yet a finalized RFC, so the C509 decode/verify module and
 * its wc_CoseC509_* public API are experimental - the wire format and API may
 * still change. WOLFCOSE_ENABLE_C509 therefore requires the WOLFCOSE_EXPERIMENTAL
 * acknowledgement, the same two-step opt-in as COSE-HPKE below. */
#if defined(WOLFCOSE_ENABLE_C509) && !defined(WOLFCOSE_EXPERIMENTAL)
    #error "WOLFCOSE_ENABLE_C509 selects experimental draft code (spec not yet a finalized RFC); also define WOLFCOSE_EXPERIMENTAL to acknowledge"
#endif
/* C509 decodes every certificate through the wolfCOSE CBOR decoder
 * (wc_CBOR_DecoderInit / DecodeHead / DecodeBstr / DecodeTstr / Skip), whose
 * declarations and definitions are compiled out by WOLFCOSE_NO_CBOR_DECODE.
 * Reject that combination here with a clear message rather than letting
 * wolfcose_c509.c fail later on implicit declarations. */
#if defined(WOLFCOSE_ENABLE_C509) && defined(WOLFCOSE_NO_CBOR_DECODE)
    #error "WOLFCOSE_ENABLE_C509 requires CBOR decoding (do not define WOLFCOSE_NO_CBOR_DECODE)"
#endif

/* ----- Signature algorithms ----- */

/* RFC 9864 deprecates the polymorphic ES256/ES384/ES512/EdDSA IDs in favour of
 * ESP256/ESP384/ESP512/Ed25519/Ed448. The deprecated IDs are opt-in. */
#if defined(WOLFCOSE_ENABLE_DEPRECATED_ALGS)
    #define WOLFCOSE_HAVE_DEPRECATED_ALGS
#endif

/* ESP256 (and deprecated ES256), core when wolfSSL has P-256 and SHA-256. */
#if !defined(WOLFCOSE_NO_ES256) && defined(HAVE_ECC) && \
    !defined(NO_SHA256) && !defined(NO_ECC256) && \
    (!defined(ECC_MIN_KEY_SZ) || (ECC_MIN_KEY_SZ <= 256))
    #define WOLFCOSE_HAVE_ES256
#endif

/* ES384 — extension. A custom curve build must opt into P-384 explicitly. */
#if defined(WOLFCOSE_ENABLE_ES384)
    #if !defined(HAVE_ECC) || !defined(WOLFSSL_SHA384) || \
        (!defined(HAVE_ECC384) && !defined(HAVE_ALL_CURVES)) || \
        (defined(ECC_MIN_KEY_SZ) && (ECC_MIN_KEY_SZ > 384))
        #error "WOLFCOSE_ENABLE_ES384 requires wolfSSL P-384 ECC + WOLFSSL_SHA384"
    #endif
    #define WOLFCOSE_HAVE_ES384
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_ES384) && \
      defined(HAVE_ECC) && defined(WOLFSSL_SHA384) && \
      (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
      (!defined(ECC_MIN_KEY_SZ) || (ECC_MIN_KEY_SZ <= 384))
    #define WOLFCOSE_HAVE_ES384
#endif

/* ES512 — extension. A custom curve build must opt into P-521 explicitly. */
#if defined(WOLFCOSE_ENABLE_ES512)
    #if !defined(HAVE_ECC) || !defined(WOLFSSL_SHA512) || \
        (!defined(HAVE_ECC521) && !defined(HAVE_ALL_CURVES)) || \
        (defined(ECC_MIN_KEY_SZ) && (ECC_MIN_KEY_SZ > 521))
        #error "WOLFCOSE_ENABLE_ES512 requires wolfSSL P-521 ECC + WOLFSSL_SHA512"
    #endif
    #define WOLFCOSE_HAVE_ES512
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_ES512) && \
      defined(HAVE_ECC) && defined(WOLFSSL_SHA512) && \
      (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
      (!defined(ECC_MIN_KEY_SZ) || (ECC_MIN_KEY_SZ <= 521))
    #define WOLFCOSE_HAVE_ES512
#endif

/* EdDSA (Ed25519) — extension */
#if defined(WOLFCOSE_ENABLE_EDDSA)
    #ifndef HAVE_ED25519
        #error "WOLFCOSE_ENABLE_EDDSA requires wolfSSL HAVE_ED25519"
    #endif
    #define WOLFCOSE_HAVE_EDDSA
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_EDDSA) && defined(HAVE_ED25519)
    #define WOLFCOSE_HAVE_EDDSA
#endif

/* Ed448 — extension */
#if defined(WOLFCOSE_ENABLE_ED448)
    #ifndef HAVE_ED448
        #error "WOLFCOSE_ENABLE_ED448 requires wolfSSL HAVE_ED448"
    #endif
    #define WOLFCOSE_HAVE_ED448
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_ED448) && defined(HAVE_ED448)
    #define WOLFCOSE_HAVE_ED448
#endif

/* ML-DSA (44/65/87) — extension */
#if defined(WOLFCOSE_ENABLE_MLDSA)
    #if !defined(WOLFSSL_HAVE_MLDSA)
        #error "WOLFCOSE_ENABLE_MLDSA requires wolfSSL WOLFSSL_HAVE_MLDSA"
    #elif LIBWOLFSSL_VERSION_HEX < 0x05009002
        #error "wolfCOSE ML-DSA requires wolfSSL newer than 5.9.1"
    #else
        #define WOLFCOSE_HAVE_MLDSA
    #endif
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_MLDSA) && \
      defined(WOLFSSL_HAVE_MLDSA)
    #if LIBWOLFSSL_VERSION_HEX < 0x05009002
        #error "wolfCOSE ML-DSA requires wolfSSL newer than 5.9.1"
    #else
        #define WOLFCOSE_HAVE_MLDSA
    #endif
#endif

/* HSS/LMS (RFC 8778) — extension */
/* wc_LmsKey_ImportPubRaw() derives the parameter set from the key bytes only
 * from wolfSSL 5.9.2; earlier releases dereference unset parameters. */
#if defined(WOLFCOSE_ENABLE_LMS)
    #if !defined(WOLFSSL_HAVE_LMS)
        #error "WOLFCOSE_ENABLE_LMS requires wolfSSL WOLFSSL_HAVE_LMS"
    #elif LIBWOLFSSL_VERSION_HEX < 0x05009002
        #error "WOLFCOSE_ENABLE_LMS requires wolfSSL 5.9.2 or later"
    #else
        #define WOLFCOSE_HAVE_LMS
    #endif
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_LMS) && \
      defined(WOLFSSL_HAVE_LMS)
    #if LIBWOLFSSL_VERSION_HEX < 0x05009002
        #error "wolfCOSE HSS/LMS requires wolfSSL 5.9.2 or later"
    #else
        #define WOLFCOSE_HAVE_LMS
    #endif
#endif

/* RSA-PSS (PS256/384/512) — extension */
#if defined(WOLFCOSE_ENABLE_RSAPSS)
    #ifndef WC_RSA_PSS
        #error "WOLFCOSE_ENABLE_RSAPSS requires wolfSSL WC_RSA_PSS"
    #endif
    #define WOLFCOSE_RSAPSS_ON
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_RSAPSS) && defined(WC_RSA_PSS)
    #define WOLFCOSE_RSAPSS_ON
#endif
#ifdef WOLFCOSE_RSAPSS_ON
    #define WOLFCOSE_HAVE_PS256
    #ifdef WOLFSSL_SHA384
        #define WOLFCOSE_HAVE_PS384
    #endif
    #ifdef WOLFSSL_SHA512
        #define WOLFCOSE_HAVE_PS512
    #endif
#endif

#if defined(WOLFCOSE_HAVE_ES256) || defined(WOLFCOSE_HAVE_ES384) || \
    defined(WOLFCOSE_HAVE_ES512)
    #define WOLFCOSE_HAVE_ECDSA
#endif
#if defined(WOLFCOSE_HAVE_PS256) || defined(WOLFCOSE_HAVE_PS384) || \
    defined(WOLFCOSE_HAVE_PS512)
    #define WOLFCOSE_HAVE_RSAPSS
#endif
/* Private-capable RSA builds enable private serialization with key encoding.
 * Do not silently downgrade that configuration on an older backend. */
#if defined(WOLFCOSE_HAVE_RSAPSS) && !defined(WOLFCOSE_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFCOSE_NO_KEY_ENCODE) && \
    (defined(HAVE_ECC) || defined(WOLFSSL_EXPORT_INT)) && \
    (defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
     !defined(RSA_LOW_MEM)) && \
    (LIBWOLFSSL_VERSION_HEX < 0x05009002)
    #error "Private RSA serialization requires wolfSSL 5.9.2 or later"
#endif
/* Private RSA decoding requires wolfSSL's hardened raw decoder from 5.9.0.
 * Older backends explicitly reject private components. */
#if defined(WOLFCOSE_HAVE_RSAPSS) && !defined(WOLFCOSE_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    (LIBWOLFSSL_VERSION_HEX >= 0x05009000)
    #define WOLFCOSE_HAVE_RSA_PRIVATE_KEY_DECODE
#endif
/* Private RSA serialization additionally needs wc_export_int + RsaKey.u and
 * wolfSSL 5.9.2's bounds-checked fixed-width export. */
#if defined(WOLFCOSE_HAVE_RSA_PRIVATE_KEY_DECODE) && \
    (defined(HAVE_ECC) || defined(WOLFSSL_EXPORT_INT)) && \
    (defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
     !defined(RSA_LOW_MEM)) && \
    (LIBWOLFSSL_VERSION_HEX >= 0x05009002)
    #define WOLFCOSE_HAVE_RSA_PRIVATE_KEY
#endif
#if defined(WOLFCOSE_HAVE_ECDSA) || defined(WOLFCOSE_HAVE_EDDSA) || \
    defined(WOLFCOSE_HAVE_ED448) || defined(WOLFCOSE_HAVE_RSAPSS) || \
    defined(WOLFCOSE_HAVE_MLDSA) || defined(WOLFCOSE_HAVE_LMS)
    #define WOLFCOSE_HAVE_SIG
#endif

/* ----- AEAD algorithms ----- */

/* AES-GCM — core */
#if defined(HAVE_AESGCM) && !defined(WOLFCOSE_NO_AESGCM)
    #define WOLFCOSE_HAVE_AESGCM
#endif

/* ChaCha20-Poly1305 — extension */
#if defined(WOLFCOSE_ENABLE_CHACHA20)
    #if !defined(HAVE_CHACHA) || !defined(HAVE_POLY1305)
        #error "WOLFCOSE_ENABLE_CHACHA20 requires wolfSSL HAVE_CHACHA + HAVE_POLY1305"
    #endif
    #define WOLFCOSE_HAVE_CHACHA20
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_CHACHA20) && \
      defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    #define WOLFCOSE_HAVE_CHACHA20
#endif

/* AES-CCM — extension */
#if defined(WOLFCOSE_ENABLE_AESCCM)
    #ifndef HAVE_AESCCM
        #error "WOLFCOSE_ENABLE_AESCCM requires wolfSSL HAVE_AESCCM"
    #endif
    #define WOLFCOSE_HAVE_AESCCM
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_AESCCM) && defined(HAVE_AESCCM)
    #define WOLFCOSE_HAVE_AESCCM
#endif

#if defined(WOLFCOSE_HAVE_AESGCM) || defined(WOLFCOSE_HAVE_CHACHA20) || \
    defined(WOLFCOSE_HAVE_AESCCM)
    #define WOLFCOSE_HAVE_AEAD
#endif

/* ----- MAC algorithms ----- */

/* HMAC-SHA256 — core */
#if !defined(NO_HMAC) && !defined(NO_SHA256) && \
    !defined(WOLFCOSE_NO_HMAC256)
    #define WOLFCOSE_HAVE_HMAC256
#endif

/* HMAC-SHA384 — extension */
#if defined(WOLFCOSE_ENABLE_HMAC384)
    #if defined(NO_HMAC) || !defined(WOLFSSL_SHA384)
        #error "WOLFCOSE_ENABLE_HMAC384 requires wolfSSL HMAC + WOLFSSL_SHA384"
    #endif
    #define WOLFCOSE_HAVE_HMAC384
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_HMAC384) && \
      !defined(NO_HMAC) && defined(WOLFSSL_SHA384)
    #define WOLFCOSE_HAVE_HMAC384
#endif

/* HMAC-SHA512 — extension */
#if defined(WOLFCOSE_ENABLE_HMAC512)
    #if defined(NO_HMAC) || !defined(WOLFSSL_SHA512)
        #error "WOLFCOSE_ENABLE_HMAC512 requires wolfSSL HMAC + WOLFSSL_SHA512"
    #endif
    #define WOLFCOSE_HAVE_HMAC512
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_HMAC512) && \
      !defined(NO_HMAC) && defined(WOLFSSL_SHA512)
    #define WOLFCOSE_HAVE_HMAC512
#endif

/* AES-CBC-MAC — extension */
#if defined(WOLFCOSE_ENABLE_AESMAC)
    #ifndef HAVE_AES_CBC
        #error "WOLFCOSE_ENABLE_AESMAC requires wolfSSL HAVE_AES_CBC"
    #endif
    #define WOLFCOSE_HAVE_AESMAC
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_AESMAC) && defined(HAVE_AES_CBC)
    #define WOLFCOSE_HAVE_AESMAC
#endif

#if defined(WOLFCOSE_HAVE_HMAC256) || defined(WOLFCOSE_HAVE_HMAC384) || \
    defined(WOLFCOSE_HAVE_HMAC512)
    #define WOLFCOSE_HAVE_HMAC
#endif

#if defined(WOLFCOSE_HAVE_HMAC) || defined(WOLFCOSE_HAVE_AESMAC)
    #define WOLFCOSE_HAVE_MAC
#endif

/* ----- Message types ----- */

/* COSE_Sign1 — core (auto-off if no signature algorithm) */
#if !defined(WOLFCOSE_NO_SIGN1) && defined(WOLFCOSE_HAVE_SIG)
    #define WOLFCOSE_SIGN1
#endif
#ifdef WOLFCOSE_SIGN1
    #ifndef WOLFCOSE_NO_SIGN1_SIGN
        #define WOLFCOSE_SIGN1_SIGN
    #endif
    #ifndef WOLFCOSE_NO_SIGN1_VERIFY
        #define WOLFCOSE_SIGN1_VERIFY
    #endif
#endif

/* COSE_Encrypt0 — core (auto-off if no AEAD) */
#if !defined(WOLFCOSE_NO_ENCRYPT0) && defined(WOLFCOSE_HAVE_AEAD)
    #define WOLFCOSE_ENCRYPT0
#endif
#ifdef WOLFCOSE_ENCRYPT0
    #ifndef WOLFCOSE_NO_ENCRYPT0_ENCRYPT
        #define WOLFCOSE_ENCRYPT0_ENCRYPT
    #endif
    #ifndef WOLFCOSE_NO_ENCRYPT0_DECRYPT
        #define WOLFCOSE_ENCRYPT0_DECRYPT
    #endif
#endif

/* COSE_Mac0 — core (auto-off if no MAC) */
#if !defined(WOLFCOSE_NO_MAC0) && defined(WOLFCOSE_HAVE_MAC)
    #define WOLFCOSE_MAC0
#endif
#ifdef WOLFCOSE_MAC0
    #ifndef WOLFCOSE_NO_MAC0_CREATE
        #define WOLFCOSE_MAC0_CREATE
    #endif
    #ifndef WOLFCOSE_NO_MAC0_VERIFY
        #define WOLFCOSE_MAC0_VERIFY
    #endif
#endif

/* COSE_Sign multi-signer — extension */
#if defined(WOLFCOSE_ENABLE_SIGN)
    #define WOLFCOSE_SIGN_WANT
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_SIGN)
    #define WOLFCOSE_SIGN_WANT
#endif
#if defined(WOLFCOSE_SIGN_WANT) && defined(WOLFCOSE_HAVE_SIG)
    #define WOLFCOSE_SIGN
    #ifndef WOLFCOSE_NO_SIGN_SIGN
        #define WOLFCOSE_SIGN_SIGN
    #endif
    #ifndef WOLFCOSE_NO_SIGN_VERIFY
        #define WOLFCOSE_SIGN_VERIFY
    #endif
#endif

/* RFC 9338 countersignatures, extension */
#if defined(WOLFCOSE_ENABLE_COUNTERSIGN)
    #define WOLFCOSE_COUNTERSIGN_WANT
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_COUNTERSIGN)
    #define WOLFCOSE_COUNTERSIGN_WANT
#endif
/* Countersignatures implement ECDSA, EdDSA, RSA-PSS, and ML-DSA only; the
 * HSS/LMS one-time-state path is not provided, so LMS alone enables nothing. */
#if defined(WOLFCOSE_HAVE_ECDSA) || defined(WOLFCOSE_HAVE_EDDSA) || \
    defined(WOLFCOSE_HAVE_ED448) || defined(WOLFCOSE_HAVE_RSAPSS) || \
    defined(WOLFCOSE_HAVE_MLDSA)
    #define WOLFCOSE_HAVE_COUNTERSIGN_ALG
#endif
#if defined(WOLFCOSE_ENABLE_COUNTERSIGN) && \
    !defined(WOLFCOSE_HAVE_COUNTERSIGN_ALG)
    #error "WOLFCOSE_ENABLE_COUNTERSIGN requires an ECDSA, EdDSA, RSA-PSS, or ML-DSA algorithm; HSS/LMS is not supported for countersignatures"
#endif
#if defined(WOLFCOSE_COUNTERSIGN_WANT) && defined(WOLFCOSE_HAVE_COUNTERSIGN_ALG) && \
    (!defined(WOLFCOSE_NO_COUNTERSIGN_SIGN) || \
     !defined(WOLFCOSE_NO_COUNTERSIGN_VERIFY))
    #define WOLFCOSE_COUNTERSIGN
    #ifndef WOLFCOSE_NO_COUNTERSIGN_SIGN
        #define WOLFCOSE_COUNTERSIGN_SIGN
    #endif
    #ifndef WOLFCOSE_NO_COUNTERSIGN_VERIFY
        #define WOLFCOSE_COUNTERSIGN_VERIFY
    #endif
#endif

/* Exact enforcement of RFC 8230's 2048-bit RSA-PSS minimum needs access to
 * the modulus at the byte boundary. Backend-enabled builds may also carry
 * software keys, so verify-only builds must export the modulus. */
#if defined(WOLFCOSE_HAVE_RSAPSS) && \
    defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(HAVE_ECC) && \
    !defined(WOLFSSL_EXPORT_INT) && \
    (defined(WOLFCOSE_SIGN1_SIGN) || defined(WOLFCOSE_SIGN1_VERIFY) || \
     defined(WOLFCOSE_SIGN_SIGN) || defined(WOLFCOSE_SIGN_VERIFY) || \
     defined(WOLFCOSE_COUNTERSIGN_SIGN) || \
     defined(WOLFCOSE_COUNTERSIGN_VERIFY))
    #error "wolfCOSE RSA-PSS key validation requires WOLFSSL_EXPORT_INT"
#endif

/* Optional RFC 6979 deterministic ECDSA signing; an external-signer-only
 * build never signs locally, so the backend need not support it. */
#if defined(WOLFCOSE_ENABLE_DETERMINISTIC_ECDSA) && \
    defined(WOLFCOSE_HAVE_ECDSA) && !defined(WOLFCOSE_NO_LOCAL_SIGN) && \
    (defined(WOLFCOSE_SIGN1_SIGN) || defined(WOLFCOSE_SIGN_SIGN) || \
     defined(WOLFCOSE_COUNTERSIGN_SIGN)) && \
    !defined(WOLFCOSE_HAVE_DETERMINISTIC_ECDSA)
    #if !defined(WOLFSSL_ECDSA_DETERMINISTIC_K) && \
        !defined(WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)
        #error "WOLFCOSE_ENABLE_DETERMINISTIC_ECDSA requires wolfSSL support"
    #endif

    #define WOLFCOSE_HAVE_DETERMINISTIC_ECDSA
#endif

/* COSE_Encrypt multi-recipient — extension */
#if defined(WOLFCOSE_ENABLE_ENCRYPT)
    #define WOLFCOSE_ENCRYPT_WANT
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_ENCRYPT)
    #define WOLFCOSE_ENCRYPT_WANT
#endif
#if defined(WOLFCOSE_ENCRYPT_WANT) && defined(WOLFCOSE_HAVE_AEAD)
    #define WOLFCOSE_ENCRYPT
    #ifndef WOLFCOSE_NO_ENCRYPT_ENCRYPT
        #define WOLFCOSE_ENCRYPT_ENCRYPT
    #endif
    #ifndef WOLFCOSE_NO_ENCRYPT_DECRYPT
        #define WOLFCOSE_ENCRYPT_DECRYPT
    #endif
#endif

/* COSE_Mac multi-recipient — extension */
#if defined(WOLFCOSE_ENABLE_MAC)
    #define WOLFCOSE_MAC_WANT
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_MAC)
    #define WOLFCOSE_MAC_WANT
#endif
#if defined(WOLFCOSE_MAC_WANT) && defined(WOLFCOSE_HAVE_MAC)
    #define WOLFCOSE_MAC
    #ifndef WOLFCOSE_NO_MAC_CREATE
        #define WOLFCOSE_MAC_CREATE
    #endif
    #ifndef WOLFCOSE_NO_MAC_VERIFY
        #define WOLFCOSE_MAC_VERIFY
    #endif
#endif

/* ----- Recipient key distribution (COSE_Encrypt / COSE_Mac only) ----- */

/* AES key wrap — extension */
#if defined(WOLFCOSE_ENABLE_AESWRAP)
    #ifndef HAVE_AES_KEYWRAP
        #error "WOLFCOSE_ENABLE_AESWRAP requires wolfSSL HAVE_AES_KEYWRAP"
    #endif
    #define WOLFCOSE_WANT_KEY_WRAP
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_AESWRAP) && \
      defined(HAVE_AES_KEYWRAP)
    #define WOLFCOSE_WANT_KEY_WRAP
#endif
#if defined(WOLFCOSE_WANT_KEY_WRAP) && \
    (defined(WOLFCOSE_ENCRYPT) || defined(WOLFCOSE_MAC)) && \
    !defined(WOLFCOSE_NO_RECIPIENTS) && \
    (LIBWOLFSSL_VERSION_HEX < 0x05009000)
    #error "wolfCOSE AES Key Wrap requires wolfSSL 5.9.0 or later"
#endif

/* ECDH-ES — extension */
#if defined(WOLFCOSE_ENABLE_ECDH_ES)
    #if !defined(HAVE_ECC) || !defined(HAVE_HKDF)
        #error "WOLFCOSE_ENABLE_ECDH_ES requires wolfSSL HAVE_ECC + HAVE_HKDF"
    #endif
    #define WOLFCOSE_WANT_ECDH
#elif !defined(WOLFCOSE_LEAN) && !defined(WOLFCOSE_NO_ECDH_ES) && \
      defined(HAVE_ECC) && defined(HAVE_HKDF)
    #define WOLFCOSE_WANT_ECDH
#endif

#if (defined(WOLFCOSE_ENCRYPT) || defined(WOLFCOSE_MAC)) && \
    !defined(WOLFCOSE_NO_RECIPIENTS)
    #define WOLFCOSE_RECIPIENTS
    #ifdef WOLFCOSE_WANT_KEY_WRAP
        #define WOLFCOSE_KEY_WRAP
    #endif
    #ifdef WOLFCOSE_WANT_ECDH
        #define WOLFCOSE_ECDH
        #if defined(HAVE_ECC) && defined(HAVE_HKDF)
            #define WOLFCOSE_ECDH_ES_DIRECT
        #endif
        #ifdef WOLFCOSE_KEY_WRAP
            #define WOLFCOSE_ECDH_WRAP
        #endif
    #endif
#endif

/* ----- COSE-HPKE (draft-ietf-cose-hpke-26) -----
 *
 * HPKE is deliberately opt-in in every build.  The P0 implementation supports
 * only the draft's HPKE-0 ciphersuite: DHKEM(P-256, HKDF-SHA256),
 * HKDF-SHA256, and AES-128-GCM in base mode.  Each wire operation has a
 * separate enable gate so send-only and receive-only targets do not carry the
 * other direction.  The two convenience switches enable both directions for
 * their respective COSE construction.
 */
#if (defined(WOLFCOSE_ENABLE_HPKE_0) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_KE) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_ENCRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_DECRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT)) && \
    !defined(WOLFCOSE_EXPERIMENTAL)
    #error "COSE-HPKE selects experimental draft code (spec not yet a finalized RFC); also define WOLFCOSE_EXPERIMENTAL to acknowledge"
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0)
    #if defined(WOLFCOSE_NO_HPKE_0)
        #error "WOLFCOSE_ENABLE_HPKE_0 conflicts with WOLFCOSE_NO_HPKE_0"
    #endif
    #if !defined(WOLFCOSE_NO_HPKE_0_ENCRYPT)
        #define WOLFCOSE_ENABLE_HPKE_0_ENCRYPT
    #endif
    #if !defined(WOLFCOSE_NO_HPKE_0_DECRYPT)
        #define WOLFCOSE_ENABLE_HPKE_0_DECRYPT
    #endif
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_KE)
    #if defined(WOLFCOSE_NO_HPKE_0)
        #error "WOLFCOSE_ENABLE_HPKE_0_KE conflicts with WOLFCOSE_NO_HPKE_0"
    #endif
    #if !defined(WOLFCOSE_NO_HPKE_0_KE_ENCRYPT)
        #define WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT
    #endif
    #if !defined(WOLFCOSE_NO_HPKE_0_KE_DECRYPT)
        #define WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT
    #endif
#endif

#if defined(WOLFCOSE_NO_HPKE_0) && \
    (defined(WOLFCOSE_ENABLE_HPKE_0_ENCRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_DECRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT) || \
     defined(WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT))
    #error "WOLFCOSE_NO_HPKE_0 conflicts with an HPKE-0 operation enable"
#endif

#if (defined(WOLFCOSE_ENABLE_HPKE_0_ENCRYPT) && \
     defined(WOLFCOSE_NO_HPKE_0_ENCRYPT)) || \
    (defined(WOLFCOSE_ENABLE_HPKE_0_DECRYPT) && \
     defined(WOLFCOSE_NO_HPKE_0_DECRYPT)) || \
    (defined(WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT) && \
     defined(WOLFCOSE_NO_HPKE_0_KE_ENCRYPT)) || \
    (defined(WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT) && \
     defined(WOLFCOSE_NO_HPKE_0_KE_DECRYPT))
    #error "An HPKE-0 operation cannot be both enabled and disabled"
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_ENCRYPT) || \
    defined(WOLFCOSE_ENABLE_HPKE_0_DECRYPT) || \
    defined(WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT) || \
    defined(WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT)
    #if !defined(HAVE_HPKE) || !defined(HAVE_ECC) || \
        !defined(HAVE_HKDF) || !defined(HAVE_ECC_DHE) || \
        !defined(HAVE_AESGCM) || !defined(WOLFSSL_AES_128) || \
        defined(NO_SHA256) || defined(NO_ECC_SECP) || \
        (defined(NO_ECC256) && !defined(HAVE_ALL_CURVES)) || \
        (defined(ECC_MIN_KEY_SZ) && (ECC_MIN_KEY_SZ > 256))
        #error "HPKE-0 requires HPKE, ECC P-256 ECDH, HKDF-SHA256, SHA-256, AES-GCM, and AES-128"
    #endif
    #define WOLFCOSE_HAVE_HPKE_0
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_ENCRYPT)
    #if !defined(WOLFCOSE_ENCRYPT0_ENCRYPT)
        #error "WOLFCOSE_ENABLE_HPKE_0_ENCRYPT requires COSE_Encrypt0 encrypt"
    #endif
    #define WOLFCOSE_HPKE_0_ENCRYPT
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_DECRYPT)
    #if !defined(WOLFCOSE_ENCRYPT0_DECRYPT)
        #error "WOLFCOSE_ENABLE_HPKE_0_DECRYPT requires COSE_Encrypt0 decrypt"
    #endif
    #define WOLFCOSE_HPKE_0_DECRYPT
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT)
    #if !defined(WOLFCOSE_ENCRYPT_ENCRYPT) || !defined(WOLFCOSE_RECIPIENTS)
        #error "WOLFCOSE_ENABLE_HPKE_0_KE_ENCRYPT requires COSE_Encrypt recipients and encrypt"
    #endif
    #define WOLFCOSE_HPKE_0_KE_ENCRYPT
#endif

#if defined(WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT)
    #if !defined(WOLFCOSE_ENCRYPT_DECRYPT) || !defined(WOLFCOSE_RECIPIENTS)
        #error "WOLFCOSE_ENABLE_HPKE_0_KE_DECRYPT requires COSE_Encrypt recipients and decrypt"
    #endif
    #define WOLFCOSE_HPKE_0_KE_DECRYPT
#endif

/* ----- COSE_Key serialization — core ----- */
#ifndef WOLFCOSE_NO_KEY_ENCODE
    #define WOLFCOSE_KEY_ENCODE
#endif
#ifndef WOLFCOSE_NO_KEY_DECODE
    #define WOLFCOSE_KEY_DECODE
#endif

/* ----- CBOR layer -----
 * Encode is required by any sign/encrypt/MAC-create op and by COSE_Key encode;
 * decode by any verify/decrypt/MAC-verify op and COSE_Key decode.
 * Countersignature creation and verification require both layers because each
 * operation decodes its target and encodes a Countersign_structure. On by
 * default; fail loud if explicitly disabled while still required. */
#if !defined(WOLFCOSE_NO_CBOR_ENCODE)
    #define WOLFCOSE_CBOR_ENCODE
#elif defined(WOLFCOSE_SIGN1_SIGN) || defined(WOLFCOSE_ENCRYPT0_ENCRYPT) || \
      defined(WOLFCOSE_MAC0_CREATE) || defined(WOLFCOSE_SIGN_SIGN) || \
      defined(WOLFCOSE_ENCRYPT_ENCRYPT) || defined(WOLFCOSE_MAC_CREATE) || \
      defined(WOLFCOSE_COUNTERSIGN_SIGN) || \
      defined(WOLFCOSE_COUNTERSIGN_VERIFY) || \
      defined(WOLFCOSE_KEY_ENCODE)
    #error "WOLFCOSE_NO_CBOR_ENCODE conflicts with an enabled encode operation"
#endif
#if !defined(WOLFCOSE_NO_CBOR_DECODE)
    #define WOLFCOSE_CBOR_DECODE
#elif defined(WOLFCOSE_SIGN1_VERIFY) || defined(WOLFCOSE_ENCRYPT0_DECRYPT) || \
      defined(WOLFCOSE_MAC0_VERIFY) || defined(WOLFCOSE_SIGN_VERIFY) || \
      defined(WOLFCOSE_ENCRYPT_DECRYPT) || defined(WOLFCOSE_MAC_VERIFY) || \
      defined(WOLFCOSE_COUNTERSIGN_SIGN) || \
      defined(WOLFCOSE_COUNTERSIGN_VERIFY) || \
      defined(WOLFCOSE_KEY_DECODE)
    #error "WOLFCOSE_NO_CBOR_DECODE conflicts with an enabled decode operation"
#endif

/* ----- PSA EAT attestation tokens (RFC 9783) -----
 *
 * PSA/EAT is always opt-in. The core current-profile decoder, every envelope
 * family, issuance, legacy compatibility, and convenience helper are selected
 * independently so an embedded verifier carries only the code it uses.
 * Generic WOLFCOSE_ENABLE_<algorithm> controls remain the algorithm gates.
 *
 *   WOLFCOSE_ENABLE_EAT_PSA                    common PSA/EAT API and types
 *   WOLFCOSE_ENABLE_EAT_PSA_CURRENT            RFC 9783 TF-M claim profile
 *   WOLFCOSE_ENABLE_EAT_PSA_SIGN1              tagged Sign1 consumption
 *   WOLFCOSE_ENABLE_EAT_PSA_MAC0               tagged Mac0 consumption
 *   WOLFCOSE_ENABLE_EAT_PSA_ISSUE              current claim encoding
 *   WOLFCOSE_ENABLE_EAT_PSA_SIGN1_ISSUE        tagged Sign1 issuance
 *   WOLFCOSE_ENABLE_EAT_PSA_MAC0_ISSUE         tagged Mac0 issuance
 *   WOLFCOSE_ENABLE_EAT_PSA_LEGACY             PSA_IOT_PROFILE_1 consume
 *   WOLFCOSE_ENABLE_EAT_PSA_UEID_RESOLVER      claim-based key lookup helper
 *   WOLFCOSE_ENABLE_EAT_PSA_COMPONENT_ITERATOR component traversal helper
 */
#if defined(WOLFCOSE_ENABLE_EAT_PSA)
    #define WOLFCOSE_EAT_PSA
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_CURRENT)
    #if !defined(WOLFCOSE_EAT_PSA)
        #error "WOLFCOSE_ENABLE_EAT_PSA_CURRENT requires EAT_PSA"
    #endif
    #define WOLFCOSE_EAT_PSA_CURRENT
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_LEGACY)
    #if !defined(WOLFCOSE_EAT_PSA)
        #error "WOLFCOSE_ENABLE_EAT_PSA_LEGACY requires EAT_PSA"
    #endif
    #define WOLFCOSE_EAT_PSA_LEGACY
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_ISSUE)
    #if !defined(WOLFCOSE_EAT_PSA_CURRENT) || !defined(WOLFCOSE_CBOR_ENCODE)
        #error "WOLFCOSE_ENABLE_EAT_PSA_ISSUE requires EAT_PSA_CURRENT and CBOR encode"
    #endif
    #define WOLFCOSE_EAT_PSA_ISSUE
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_SIGN1)
    #if !defined(WOLFCOSE_EAT_PSA) || !defined(WOLFCOSE_SIGN1_VERIFY) || \
        !defined(WOLFCOSE_CBOR_DECODE) || \
        !defined(WOLFCOSE_HAVE_DEPRECATED_ALGS) || \
        (!defined(WOLFCOSE_HAVE_ES256) && !defined(WOLFCOSE_HAVE_ES384) && \
         !defined(WOLFCOSE_HAVE_ES512))
        #error "WOLFCOSE_ENABLE_EAT_PSA_SIGN1 requires EAT_PSA, deprecated IDs, and an ECDSA COSE Sign1 verifier"
    #endif
    #define WOLFCOSE_EAT_PSA_SIGN1
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_MAC0)
    #if !defined(WOLFCOSE_EAT_PSA) || !defined(WOLFCOSE_MAC0_VERIFY) || \
        !defined(WOLFCOSE_CBOR_DECODE) || !defined(WOLFCOSE_HAVE_HMAC)
        #error "WOLFCOSE_ENABLE_EAT_PSA_MAC0 requires EAT_PSA and HMAC COSE Mac0 verify"
    #endif
    #define WOLFCOSE_EAT_PSA_MAC0
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_SIGN1_ISSUE)
    #if !defined(WOLFCOSE_EAT_PSA_ISSUE) || \
        !defined(WOLFCOSE_SIGN1_SIGN) || \
        !defined(WOLFCOSE_HAVE_DEPRECATED_ALGS) || \
        (!defined(WOLFCOSE_HAVE_ES256) && !defined(WOLFCOSE_HAVE_ES384) && \
         !defined(WOLFCOSE_HAVE_ES512))
        #error "EAT_PSA_SIGN1_ISSUE needs EAT_PSA_ISSUE, deprecated IDs, and ECDSA Sign1 signing"
    #endif
    #define WOLFCOSE_EAT_PSA_SIGN1_ISSUE
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_MAC0_ISSUE)
    #if !defined(WOLFCOSE_EAT_PSA_ISSUE) || \
        !defined(WOLFCOSE_MAC0_CREATE) || !defined(WOLFCOSE_HAVE_HMAC)
        #error "EAT_PSA_MAC0_ISSUE needs EAT_PSA_ISSUE and HMAC Mac0 creation"
    #endif
    #define WOLFCOSE_EAT_PSA_MAC0_ISSUE
#endif

#if defined(WOLFCOSE_EAT_PSA_SIGN1) || defined(WOLFCOSE_EAT_PSA_MAC0)
    #define WOLFCOSE_EAT_PSA_VERIFY
#endif

/* RFC 9052 permits integer and text-string labels in COSE header maps. */
#if defined(WOLFCOSE_CBOR_DECODE)
    #define WOLFCOSE_COSE_TEXT_LABELS
#endif

#if defined(WOLFCOSE_EAT_PSA) && !defined(WOLFCOSE_EAT_PSA_CURRENT) && \
    !defined(WOLFCOSE_EAT_PSA_LEGACY)
    #error "WOLFCOSE_ENABLE_EAT_PSA needs EAT_PSA_CURRENT and/or EAT_PSA_LEGACY"
#endif

#if defined(WOLFCOSE_EAT_PSA) && !defined(WOLFCOSE_EAT_PSA_VERIFY) && \
    !defined(WOLFCOSE_EAT_PSA_ISSUE)
    #error "WOLFCOSE_ENABLE_EAT_PSA needs a verifier and/or issuer operation"
#endif

#if defined(WOLFCOSE_EAT_PSA_LEGACY) && \
    !defined(WOLFCOSE_EAT_PSA_VERIFY)
    #error "WOLFCOSE_ENABLE_EAT_PSA_LEGACY is consume-only and needs a verifier"
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_UEID_RESOLVER)
    #if !defined(WOLFCOSE_EAT_PSA_VERIFY)
        #error "WOLFCOSE_ENABLE_EAT_PSA_UEID_RESOLVER requires an EAT_PSA verifier"
    #endif
    #define WOLFCOSE_EAT_PSA_UEID_RESOLVER
#endif

#if defined(WOLFCOSE_ENABLE_EAT_PSA_COMPONENT_ITERATOR)
    #if !defined(WOLFCOSE_EAT_PSA_VERIFY)
        #error "WOLFCOSE_ENABLE_EAT_PSA_COMPONENT_ITERATOR requires an EAT_PSA verifier"
    #endif
    #define WOLFCOSE_EAT_PSA_COMPONENT_ITERATOR
#endif

/* RFC 9783 Section 5.2 gives the standardized #tfm profile a fixed receiver
 * capability floor: both COSE_Sign1 and COSE_Mac0, with ES256/384/512 and
 * HMAC 256/256, 384/384, and 512/512. This is intentionally derived rather
 * than user-selectable. It gates #tfm receiver conformance only: an attester
 * may issue #tfm with one selected RFC-permitted Sign1 or Mac0 algorithm. */
#if defined(WOLFCOSE_EAT_PSA_TFM_FULL)
    #error "WOLFCOSE_EAT_PSA_TFM_FULL is derived; do not define it"
#endif

#if defined(WOLFCOSE_EAT_PSA_CURRENT) && \
    defined(WOLFCOSE_EAT_PSA_SIGN1) && defined(WOLFCOSE_EAT_PSA_MAC0) && \
    defined(WOLFCOSE_HAVE_DEPRECATED_ALGS) && \
    defined(WOLFCOSE_HAVE_ES256) && defined(WOLFCOSE_HAVE_ES384) && \
    defined(WOLFCOSE_HAVE_ES512) && defined(WOLFCOSE_HAVE_HMAC256) && \
    defined(WOLFCOSE_HAVE_HMAC384) && defined(WOLFCOSE_HAVE_HMAC512)
    #define WOLFCOSE_EAT_PSA_TFM_FULL
#endif

/* ----- Configurable limits (precedence: -D > WOLFCOSE_MIN_BUFFERS > default) -----
 * Floors track the largest enabled signature algorithm. See docs/Macros.md. */
#ifndef WOLFCOSE_MAX_SCRATCH_SZ
    #if defined(WOLFCOSE_HAVE_LMS)
        /* Holds the Sig_structure and the HSS/LMS signature placed after it;
         * the largest W4 predefined set (L4_H10_W4) is 10204 bytes. */
        #define WOLFCOSE_MAX_SCRATCH_SZ      11264u
    #elif defined(WOLFCOSE_HAVE_MLDSA)
        #define WOLFCOSE_MAX_SCRATCH_SZ      8192u
    #elif defined(WOLFCOSE_HAVE_RSAPSS) && defined(WOLFCOSE_COUNTERSIGN_SIGN)
        /* A countersignature keeps the 512-byte RSA-4096 signature after the
         * Countersign_structure in the same buffer. */
        #define WOLFCOSE_MAX_SCRATCH_SZ      1024u
    #else
        #define WOLFCOSE_MAX_SCRATCH_SZ      512u
    #endif
#endif
#ifndef WOLFCOSE_MAX_SIG_SZ
    /* HSS/LMS signature length depends on the key's parameter set
     * (levels/height/Winternitz). The default covers every W4 and W8
     * predefined set (largest is L4_H10_W4 at 10204 bytes); the low-Winternitz
     * (W1/W2) multi-level sets reach 18012 bytes and need a -D override. An
     * attached key whose signature exceeds these buffers is rejected before
     * any signing so no one-time state is consumed. */
    #if defined(WOLFCOSE_HAVE_LMS)
        #define WOLFCOSE_MAX_SIG_SZ  10240u
    #elif defined(WOLFCOSE_HAVE_MLDSA)
        #define WOLFCOSE_MAX_SIG_SZ  4627u
    #elif defined(WOLFCOSE_HAVE_RSAPSS)
        #define WOLFCOSE_MAX_SIG_SZ  512u
    #else
        #define WOLFCOSE_MAX_SIG_SZ  132u
    #endif
#endif
#ifndef WOLFCOSE_PROTECTED_HDR_MAX
    #define WOLFCOSE_PROTECTED_HDR_MAX    64u
#endif
#ifndef WOLFCOSE_CBOR_MAX_DEPTH
    #if defined(WOLFCOSE_MIN_BUFFERS)
        #define WOLFCOSE_CBOR_MAX_DEPTH    6u
    #else
        #define WOLFCOSE_CBOR_MAX_DEPTH    8u
    #endif
#endif
#ifndef WOLFCOSE_MAX_MAP_ITEMS
    #if defined(WOLFCOSE_MIN_BUFFERS)
        #if defined(WOLFCOSE_HAVE_RSAPSS)
            /* Full private RSA key = 11 entries
             * (kty,n,e,d,p,q,dP,dQ,qInv,kid,alg) per RFC 8230. */
            #define WOLFCOSE_MAX_MAP_ITEMS    11u
        #else
            #define WOLFCOSE_MAX_MAP_ITEMS    8u
        #endif
    #else
        #define WOLFCOSE_MAX_MAP_ITEMS    16u
    #endif
#endif

#if defined(WOLFCOSE_EAT_PSA)
    /* Maximum software-component maps accepted in one PSA token. This bounds
     * verification time and issuer input size. */
    #ifndef WOLFCOSE_EAT_PSA_MAX_COMPONENTS
        #define WOLFCOSE_EAT_PSA_MAX_COMPONENTS 32u
    #endif
#endif

#if defined(WOLFCOSE_EAT_PSA_VERIFY)
    /* PSA/EAT map keys must be unique, including unknown extension keys. The
     * allocation-free duplicate check re-scans earlier entries, so bound both
     * maps to retain predictable verifier time. Defaults leave room for
     * vendor extensions beyond all standardized claims. */
    #ifndef WOLFCOSE_EAT_PSA_MAX_CLAIMS
        #define WOLFCOSE_EAT_PSA_MAX_CLAIMS 64u
    #endif
    #ifndef WOLFCOSE_EAT_PSA_MAX_COMPONENT_CLAIMS
        #define WOLFCOSE_EAT_PSA_MAX_COMPONENT_CLAIMS 16u
    #endif
#endif

/* Floor checks: an override below the structural minimum is a build error. */
#if WOLFCOSE_MAX_SIG_SZ < 132u
    #error "WOLFCOSE_MAX_SIG_SZ below 132 cannot hold an ES256/EdDSA signature"
#endif
#if WOLFCOSE_MAX_SCRATCH_SZ < 256u
    #error "WOLFCOSE_MAX_SCRATCH_SZ below 256 is too small for COSE structures"
#endif
#if WOLFCOSE_CBOR_MAX_DEPTH < 4u
    #error "WOLFCOSE_CBOR_MAX_DEPTH below 4 cannot parse nested COSE messages"
#endif
#if WOLFCOSE_MAX_MAP_ITEMS < 4u
    #error "WOLFCOSE_MAX_MAP_ITEMS below 4 is too small for COSE headers"
#endif
#if defined(WOLFCOSE_EAT_PSA)
    #if WOLFCOSE_EAT_PSA_MAX_COMPONENTS < 1u
        #error "WOLFCOSE_EAT_PSA_MAX_COMPONENTS must permit one component"
    #endif
#endif
#if defined(WOLFCOSE_EAT_PSA_VERIFY)
    #if WOLFCOSE_EAT_PSA_MAX_CLAIMS < 10u
        #error "WOLFCOSE_EAT_PSA_MAX_CLAIMS must permit all current-profile claims"
    #endif
    #if WOLFCOSE_EAT_PSA_MAX_COMPONENT_CLAIMS < 5u
        #error "WOLFCOSE_EAT_PSA_MAX_COMPONENT_CLAIMS must permit all component claims"
    #endif
#endif

#if defined(WOLFCOSE_HAVE_MLDSA) && (WOLFCOSE_MAX_SCRATCH_SZ < 4096u)
    #error "wolfCOSE: ML-DSA enabled but WOLFCOSE_MAX_SCRATCH_SZ too small"
#endif

#if defined(WOLFCOSE_HAVE_LMS) && (WOLFCOSE_MAX_SCRATCH_SZ < 4096u)
    #error "wolfCOSE: HSS/LMS enabled but WOLFCOSE_MAX_SCRATCH_SZ too small"
#endif

/* Countersigning builds the Countersign_structure and then places the signature
 * after it in scratch, so the buffer must hold both. */
#if defined(WOLFCOSE_COUNTERSIGN_SIGN) && \
    (WOLFCOSE_MAX_SCRATCH_SZ < (WOLFCOSE_MAX_SIG_SZ + 256u))
    #error "wolfCOSE: countersigning needs WOLFCOSE_MAX_SCRATCH_SZ >= WOLFCOSE_MAX_SIG_SZ + 256"
#endif

#if defined(WOLFCOSE_EXT_SIGN) && !defined(WOLFCOSE_SIGN1_SIGN) && \
    !defined(WOLFCOSE_SIGN_SIGN) && !defined(WOLFCOSE_COUNTERSIGN_SIGN)
    #error "WOLFCOSE_ENABLE_EXT_SIGN needs a signing op, which needs at least one local signature algorithm; the LEAN_VERIFY profiles are incompatible"
#endif

/* WOLFCOSE_NO_LOCAL_SIGN: every signature comes from the external signer. */
#if defined(WOLFCOSE_NO_LOCAL_SIGN) && !defined(WOLFCOSE_EXT_SIGN)
    #error "WOLFCOSE_NO_LOCAL_SIGN requires WOLFCOSE_ENABLE_EXT_SIGN"
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFCOSE_SETTINGS_H */
