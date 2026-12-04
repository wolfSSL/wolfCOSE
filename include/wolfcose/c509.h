/* c509.h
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

/*!
    \file wolfcose/c509.h
    \brief Decode and verify C509 certificates (CBOR-encoded X.509).
*/

/*
 * C509 (draft-ietf-cose-cbor-encoded-cert) is a compact CBOR encoding of an
 * X.509 certificate, used by constrained protocols such as EDHOC (RFC 9528).
 * Two certificate types are defined:
 *   - type 2: "natively signed" -- the issuer signature covers the CBOR
 *     sequence of the TBSCertificate fields;
 *   - type 3: "CBOR re-encoded X.509" -- the signature covers the ORIGINAL
 *     DER TBSCertificate, so verification reconstructs that DER and checks the
 *     signature over the reconstructed TBSCertificate with the same
 *     per-algorithm verify helpers as the type-2 path (ECDSA over any supported
 *     curve/hash with keyType selecting the curve, RSA sha256WithRSAEncryption
 *     only, and Ed25519 / Ed448).
 *
 * This module decodes and verifies only; it does not issue (encode) C509
 * certificates. It is enabled with --enable-c509 (WOLFCOSE_ENABLE_C509) and needs
 * certificate support (ASN.1) plus the relevant signature algorithm(s).
 */

#ifndef WOLFCOSE_C509_H
#define WOLFCOSE_C509_H

#include <wolfcose/wolfcose.h>

#ifdef WOLFCOSE_ENABLE_C509

/* C509 needs certificate (ASN.1) support; a user_settings build that enables
 * WOLFCOSE_ENABLE_C509 but also defines NO_ASN would compile this header and the test
 * but not the implementation. Fail loudly instead. */
#ifdef NO_ASN
    #error "WOLFCOSE_ENABLE_C509 requires ASN.1 support (do not define NO_ASN)"
#endif

/* RSA_MAX_SIZE (the compiled-in maximum RSA modulus, in bits) sizes the default
 * WOLFCOSE_C509_MAX_DER below. Pulled in only when RSA is compiled in; an EC/EdDSA
 * only build never references it. */
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif

/* Type-3 (CBOR re-encoded X.509) support reconstructs the original DER
 * certificate so the issuer signature over it can be verified, and backs
 * wc_CoseC509_ToDer. It is a sizable sub-feature and is enabled by default; define
 * WOLFCOSE_NO_C509_TYPE3 to compile it out, leaving type-2 (natively
 * CBOR-signed) verification and subject-public-key extraction. When it is
 * compiled out, wc_CoseC509_ToDer and verifying a type-3 certificate return
 * WOLFCOSE_E_UNSUPPORTED. WOLFCOSE_NO_C509_TYPE3 is a CFLAGS define (wolfCOSE
 * has no configure step), so define it identically for the library and the
 * application. */
/* Expressed without #undef (MISRA C:2012 Rule 20.5): the opt-out is the absence
 * of WOLFCOSE_C509_TYPE3, so WOLFCOSE_NO_C509_TYPE3 is the only control - do not
 * also pre-define WOLFCOSE_C509_TYPE3 yourself when opting out. */
#if !defined(WOLFCOSE_NO_C509_TYPE3) && !defined(WOLFCOSE_C509_TYPE3)
    #define WOLFCOSE_C509_TYPE3
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Subject public key type reported by wc_CoseC509_GetPubKey. */
enum wc_CoseC509KeyType {
    WOLFCOSE_C509_KEY_UNKNOWN = 0,
    WOLFCOSE_C509_KEY_ED25519 = 1,  /* 32-byte raw public key                    */
    WOLFCOSE_C509_KEY_P256    = 2,  /* 64-byte X||Y (uncompressed point, no 0x04) */
    WOLFCOSE_C509_KEY_P384    = 3,  /* 96-byte X||Y                              */
    WOLFCOSE_C509_KEY_P521    = 4,  /* 132-byte X||Y (secp521r1)                 */
    WOLFCOSE_C509_KEY_ED448   = 5,  /* 57-byte raw public key                    */
    WOLFCOSE_C509_KEY_BP256   = 6,  /* 64-byte X||Y  (brainpoolP256r1)           */
    WOLFCOSE_C509_KEY_BP384   = 7,  /* 96-byte X||Y  (brainpoolP384r1)           */
    WOLFCOSE_C509_KEY_BP512   = 8,  /* 128-byte X||Y (brainpoolP512r1)           */
    WOLFCOSE_C509_KEY_RSA     = 9   /* RSA modulus (exponent assumed 65537)      */
};

/* Reconstructed-DER buffer bound. It sizes the suggested CALLER buffer for
 * wc_CoseC509_ToDer and the library's fixed type-3 reconstruction buffer, and caps
 * the accepted RSA signature length.
 *
 * wolfCOSE never allocates on the public API's behalf (the zero-allocation
 * invariant), so type-3 reconstruction always uses this fixed, compile-time
 * bound on EVERY build - there is no heap path that sizes the buffer to the
 * certificate, including under WOLFSSL_SMALL_STACK. wc_CoseC509_Verify /
 * wc_CoseC509_VerifyEx and wc_CoseC509_ToDer reconstruct into a
 * WOLFCOSE_C509_MAX_DER buffer and return WOLFCOSE_E_BUFFER_TOO_SMALL for a
 * certificate whose reconstructed DER exceeds it (as does a single DER element
 * at or above the 64 KB der_len limit - der_len encodes lengths up to 65535).
 * The size query (wc_CoseC509_ToDer with out == NULL) still reports the exact
 * length needed, so a caller can detect an over-large profile and raise
 * WOLFCOSE_C509_MAX_DER for it.
 *
 * The default is derived from the compiled-in algorithms rather than a flat
 * guess, so it tracks the build, with a 1024-byte floor that fits the in-profile
 * EC/EdDSA certificates the tests cover (the draft 3.6 secp521r1/ES512 type-3
 * certificate reconstructs to 811 bytes). With RSA the reconstructed DER carries
 * the modulus (in the SPKI) and the signature, each up to RSA_MAX_SIZE/8 bytes,
 * plus ~512 bytes for the serial, names, validity and extensions; without RSA
 * the largest material is an EC/EdDSA SPKI plus an ECDSA/EdDSA signature.
 * RSA_MAX_SIZE (rsa.h) is the compiled maximum (FP_MAX_BITS / SP_INT_BITS, else
 * the 4096/8192 fallback), so an RSA build up to RSA-2048 (and a NO_RSA build)
 * gives the 1024 floor, RSA-4096 gives 1536 and RSA-8192 gives 2560. Because
 * both the library and the application derive it from the same compile-time
 * macros, the default already agrees on both sides. A hand-set WOLFCOSE_C509_MAX_DER
 * (to bound a no-malloc build, or admit a larger profile) must still match
 * between them. */
/* Defined as an unsigned (u-suffixed) length so it has an essentially-unsigned
 * type: it is compared against and cast to word32 lengths throughout, and an
 * unsigned bound keeps those operations MISRA C:2012 10.x-clean. */
#ifndef WOLFCOSE_C509_MAX_DER
    #ifdef NO_RSA
        #define WOLFCOSE_C509_MAX_DER 1024u
    #elif (512u + (2u * (RSA_MAX_SIZE / 8u))) > 1024u
        /* Cast RSA_MAX_SIZE (a signed wolfSSL macro) to word32 so the value is
         * an essentially-unsigned constant expression - it is compared against
         * and used to size word32 buffers (MISRA C:2012 10.4). */
        #define WOLFCOSE_C509_MAX_DER (512u + (2u * ((word32)RSA_MAX_SIZE / 8u)))
    #else
        #define WOLFCOSE_C509_MAX_DER 1024u
    #endif
#endif

#ifndef NO_RSA
/* Minimum RSA issuer-key modulus (in bits) the verifier accepts. The floor
 * rejects an EC X||Y key fed in as an RSA modulus (P-256 is 64 bytes, P-384 96)
 * while still admitting a legitimate smaller-than-RSA_MIN_SIZE issuer key. It
 * defaults to 1024, but a hardened build raises it - to 2048 bits under
 * WOLFSSL_HARDEN_TLS >= 112, or 3072 under WOLFSSL_HARDEN_TLS >= 128 or
 * WOLFSSL_MAX_STRENGTH, mirroring the NIST SP 800-57 strength ladder that
 * internal.h's WOLFSSL_MIN_RSA_BITS uses for the X.509 path (2048 for 112-bit,
 * 3072 for 128-bit security strength) - and WOLFCOSE_C509_RSA_MIN_BITS can be defined
 * to override it directly. A certificate signed by an RSA issuer key whose
 * modulus is shorter than this floor verifies as WOLFCOSE_E_INVALID_ARG. */
#ifndef WOLFCOSE_C509_RSA_MIN_BITS
    #if defined(WOLFSSL_MAX_STRENGTH)
        #define WOLFCOSE_C509_RSA_MIN_BITS 3072
    #elif defined(WOLFSSL_HARDEN_TLS) && (WOLFSSL_HARDEN_TLS >= 128)
        #define WOLFCOSE_C509_RSA_MIN_BITS 3072
    #elif defined(WOLFSSL_HARDEN_TLS) && (WOLFSSL_HARDEN_TLS >= 112)
        #define WOLFCOSE_C509_RSA_MIN_BITS 2048
    #else
        #define WOLFCOSE_C509_RSA_MIN_BITS 1024
    #endif
#endif
#endif /* !NO_RSA */

/**
 * \brief Extract the subject public key from a C509 certificate.
 *
 * Returns the raw key bytes - EC X||Y (compressed points are decompressed under
 * HAVE_COMP_KEY), an Ed25519/Ed448 raw key, or the RSA modulus - into \p out,
 * with the inferred wc_CoseC509KeyType in \p keyType. For RSA only the modulus is
 * returned; a [modulus, exponent] array is accepted only when its exponent is
 * 65537 (any other exponent returns WOLFCOSE_E_UNSUPPORTED), so success always
 * implies exponent 65537.
 *
 * \param[in]     c509     C509 certificate bytes.
 * \param[in]     c509Sz   Length of \p c509.
 * \param[out]    out      Buffer receiving the raw subject public key.
 * \param[in,out] outLen   In: capacity of \p out; out: key length written.
 * \param[out]    keyType  Optional (may be NULL); receives the wc_CoseC509KeyType.
 * \return WOLFCOSE_SUCCESS, WOLFCOSE_E_INVALID_ARG, WOLFCOSE_E_BUFFER_TOO_SMALL,
 *         WOLFCOSE_E_C509_MALFORMED, WOLFCOSE_E_UNSUPPORTED, WOLFCOSE_E_MEMORY
 *         (a wolfCrypt allocation failure), or WOLFCOSE_E_CRYPTO (an
 *         unclassified wolfCrypt error).
 */
WOLFCOSE_API int wc_CoseC509_GetPubKey(const byte* c509, word32 c509Sz,
    byte* out, word32* outLen, int* keyType);

/**
 * \brief As wc_CoseC509_GetPubKey, with a heap hint for the internal EC
 *        point-decompression key.
 *
 * Lets a compressed-point extraction draw from a static-memory pool. There is no
 * devId: the only crypto here is public-point decompression, which is never
 * routed to a crypto-callback device. wc_CoseC509_GetPubKey is this call with
 * \p heap == NULL.
 *
 * \param[in]     c509     C509 certificate bytes.
 * \param[in]     c509Sz   Length of \p c509.
 * \param[out]    out      Buffer receiving the raw subject public key.
 * \param[in,out] outLen   In: capacity of \p out; out: key length written.
 * \param[out]    keyType  Optional (may be NULL); receives the wc_CoseC509KeyType.
 * \param[in]     heap     Heap hint for the decompression key (may be NULL).
 * \return Same as wc_CoseC509_GetPubKey.
 */
WOLFCOSE_API int wc_CoseC509_GetPubKeyEx(const byte* c509, word32 c509Sz,
    byte* out, word32* outLen, int* keyType, void* heap);

/**
 * \brief Reconstruct the byte-exact DER X.509 certificate from a type-3 C509.
 *
 * A type-2 certificate has no DER equivalent and returns WOLFCOSE_E_INVALID_ARG.
 * Needs type-3 support (a WOLFCOSE_NO_C509_TYPE3 build returns
 * WOLFCOSE_E_UNSUPPORTED). Covers authorityKeyIdentifier (keyIdentifier
 * byte-string form) and the single-dNSName subjectAltName shortcut; a CBOR-tagged
 * (EUI/MAC) name, the AKI [keyId, certIssuer, serial] array form, and other
 * registered compact extension forms (e.g. RFC 3779 IPAddrBlocks) yield
 * WOLFCOSE_E_UNSUPPORTED. On any error the output buffer is cleared and \p outLen
 * set to 0 whenever \p out and \p outLen are both non-NULL.
 *
 * \param[in]     c509     Type-3 C509 certificate bytes.
 * \param[in]     c509Sz   Length of \p c509.
 * \param[out]    out      Buffer receiving the reconstructed DER certificate, or
 *                         NULL to query the required length only.
 * \param[in,out] outLen   With \p out non-NULL, in: capacity, out: DER length.
 *                         With \p out NULL, out: the required length.
 * \return WOLFCOSE_SUCCESS; LENGTH_ONLY_E for a NULL-out size query (with
 *         \p *outLen set, the wolfCrypt size-query convention);
 *         WOLFCOSE_E_INVALID_ARG, WOLFCOSE_E_BUFFER_TOO_SMALL,
 *         WOLFCOSE_E_C509_MALFORMED, WOLFCOSE_E_UNSUPPORTED, WOLFCOSE_E_MEMORY
 *         (a wolfCrypt allocation failure), or WOLFCOSE_E_CRYPTO (an
 *         unclassified wolfCrypt error).
 */
WOLFCOSE_API int wc_CoseC509_ToDer(const byte* c509, word32 c509Sz,
    byte* out, word32* outLen);

/**
 * \brief Verify a C509 certificate's issuer signature with the issuer's raw
 *        public key.
 *
 * Checks ONLY the signature - not the validity period, basicConstraints,
 * keyUsage, name chaining or revocation; WOLFCOSE_SUCCESS means the signature is
 * valid, not that the certificate is trusted. Infers the issuer key type from the
 * signature algorithm, so it returns WOLFCOSE_E_INVALID_ARG for an RSA signature
 * algorithm: an RSA issuer (like a SHAKE or brainpool issuer) MUST use
 * wc_CoseC509_VerifyEx.
 *
 * \param[in] issuerPub    Raw issuer public key.
 * \param[in] issuerPubSz  Length of \p issuerPub.
 * \param[in] c509         C509 certificate bytes.
 * \param[in] c509Sz       Length of \p c509.
 * \return WOLFCOSE_SUCCESS on a valid signature, WOLFCOSE_E_COSE_SIG_FAIL on a
 *         bad one, WOLFCOSE_E_INVALID_ARG, WOLFCOSE_E_C509_MALFORMED,
 *         WOLFCOSE_E_UNSUPPORTED, WOLFCOSE_E_MEMORY (a wolfCrypt allocation
 *         failure), or WOLFCOSE_E_CRYPTO (an unclassified wolfCrypt error).
 */
WOLFCOSE_API int wc_CoseC509_Verify(const byte* issuerPub, word32 issuerPubSz,
    const byte* c509, word32 c509Sz);

/**
 * \brief As wc_CoseC509_Verify with the issuer key type supplied.
 *
 * The \p keyType (a wc_CoseC509KeyType) disambiguates a brainpool key from the
 * wire-identical NIST curve, selects the curve for the SHAKE signature
 * algorithms, and names an RSA issuer (WOLFCOSE_C509_KEY_RSA) that
 * wc_CoseC509_Verify refuses; it selects the curve for both type-2 and type-3
 * ECDSA. WOLFCOSE_C509_KEY_UNKNOWN infers as wc_CoseC509_Verify does. A keyType
 * whose family does not match the certificate's signature algorithm, or an
 * out-of-range value, returns WOLFCOSE_E_INVALID_ARG (not
 * WOLFCOSE_E_COSE_SIG_FAIL).
 *
 * \param[in] issuerPub    Raw issuer public key.
 * \param[in] issuerPubSz  Length of \p issuerPub.
 * \param[in] keyType      Issuer wc_CoseC509KeyType (WOLFCOSE_C509_KEY_UNKNOWN to
 *                         infer).
 * \param[in] c509         C509 certificate bytes.
 * \param[in] c509Sz       Length of \p c509.
 * \return Same as wc_CoseC509_Verify.
 */
WOLFCOSE_API int wc_CoseC509_VerifyEx(const byte* issuerPub, word32 issuerPubSz,
    int keyType, const byte* c509, word32 c509Sz);

/**
 * \brief As wc_CoseC509_VerifyEx with a heap hint and device id.
 *
 * The issuer-key import and signature check can use a static-memory pool and/or a
 * crypto-callback device (PKCS#11, a secure element). wc_CoseC509_VerifyEx is this
 * call with \p heap == NULL and \p devId == INVALID_DEVID. This is the entry point
 * for the constrained / offloaded targets C509 serves.
 *
 * \param[in] issuerPub    Raw issuer public key.
 * \param[in] issuerPubSz  Length of \p issuerPub.
 * \param[in] keyType      Issuer wc_CoseC509KeyType (WOLFCOSE_C509_KEY_UNKNOWN to
 *                         infer).
 * \param[in] c509         C509 certificate bytes.
 * \param[in] c509Sz       Length of \p c509.
 * \param[in] heap         Heap hint (may be NULL for the default heap).
 * \param[in] devId        Device id (INVALID_DEVID for software crypto).
 * \return Same as wc_CoseC509_Verify.
 */
WOLFCOSE_API int wc_CoseC509_VerifyEx2(const byte* issuerPub, word32 issuerPubSz,
    int keyType, const byte* c509, word32 c509Sz, void* heap, int devId);

/**
 * \brief As wc_CoseC509_VerifyEx2 with a caller-provided RsaKey scratch, for
 *        verifying an RSA issuer signature without a large stack frame.
 *
 * An RSA issuer key is imported into a wolfCrypt \c RsaKey, whose structure is
 * several kilobytes with SP math and a large RSA_MAX_SIZE. To keep wolfCOSE
 * free of both heap allocation and large stack frames, that object is supplied
 * by the caller here rather than placed on a wolfCOSE stack frame. \p rsaScratch
 * points to a caller-allocated \c RsaKey (declare one and pass its address; the
 * caller chooses stack or heap storage). wolfCOSE initialises and frees it; the
 * caller only provides the memory.
 *
 * This is the only entry point that verifies an **RSA** issuer signature:
 * wc_CoseC509_Verify / wc_CoseC509_VerifyEx / wc_CoseC509_VerifyEx2 pass no
 * scratch and therefore return WOLFCOSE_E_INVALID_ARG for an RSA issuer (EC and
 * EdDSA issuers, which need no such object, work through all entry points). A
 * non-RSA certificate verified through this call ignores \p rsaScratch, so NULL
 * is acceptable there.
 *
 * \param[in] issuerPub    Raw issuer public key.
 * \param[in] issuerPubSz  Length of \p issuerPub.
 * \param[in] keyType      Issuer wc_CoseC509KeyType (WOLFCOSE_C509_KEY_UNKNOWN to
 *                         infer).
 * \param[in] c509         C509 certificate bytes.
 * \param[in] c509Sz       Length of \p c509.
 * \param[in] heap         Heap hint (may be NULL for the default heap).
 * \param[in] devId        Device id (INVALID_DEVID for software crypto).
 * \param[in] rsaScratch   Address of a caller-allocated wolfCrypt \c RsaKey used
 *                         to import an RSA issuer key; required for an RSA
 *                         issuer, ignored (may be NULL) otherwise.
 * \return Same as wc_CoseC509_Verify.
 */
WOLFCOSE_API int wc_CoseC509_VerifyEx3(const byte* issuerPub, word32 issuerPubSz,
    int keyType, const byte* c509, word32 c509Sz, void* heap, int devId,
    void* rsaScratch);

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLFCOSE_ENABLE_C509 */
#endif /* WOLFCOSE_C509_H */
