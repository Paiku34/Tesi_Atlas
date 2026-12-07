/* =============================================================================
 * bench_mlkem.c — Porting Bare-Metal ML-KEM (Post-Quantum)
 *
 * Allineato a src/bench_mlkem.cpp (One-Way Buoy Operation):
 *   - Supporta ML-KEM-512, ML-KEM-768, ML-KEM-1024
 *   - Flusso misurato lato boa:
 *       1. Verifica HMAC-SHA256 della challenge GS (gs_nonce || gs_pk)
 *       2. Generazione buoy_nonce + KEM Encapsulation (pk -> ct, ss)
 *       3. Autenticazione risposta (gs_nonce || buoy_nonce || ct) con HMAC-SHA256
 *       4. Derivazione session_key con HKDF-SHA256 (salt=psk, ikm=ss, info="ATLAS_MLKEM")
 *   - Emette i 1000 campioni CSV raw nel formato key_management_raw.csv:
 *       category,scheme,paradigm,exchanged_bytes,sample_id,latency_us,cycles,energy_uj,ram_kb
 * =========================================================================== */

#include "bench_core.h"

#if defined(HAS_MLKEM) && defined(HAS_MBEDTLS)

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"

#define MLKEM_WARMUP        KEY_MGMT_WARMUP_ITERATIONS
#define MLKEM_ITERATIONS    KEY_MGMT_MEASUREMENT_ITERATIONS

/* Dimensioni massime ML-KEM-1024 per buffer statici (zero malloc/VLA) */
#define MLKEM_MAX_PK_BYTES  1568
#define MLKEM_MAX_SK_BYTES  3168
#define MLKEM_MAX_CT_BYTES  1568
#define MLKEM_MAX_SS_BYTES  32

typedef struct {
    const char *name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    size_t ss_bytes;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
} mlkem_variant_t;

#ifdef HAS_MLKEM_MULTI
/* Modalita' multi-variante (es. pqm4 / PQClean con simboli prefissati) */
#include "mlkem_variants.h"
#else
/* Modalita' standard single-header reference C (pqcrystals/kyber o pqm4) */
#include "kem.h"

static const char *infer_mlkem_name(void) {
#if CRYPTO_CIPHERTEXTBYTES == 768
    return "ML-KEM-512";
#elif CRYPTO_CIPHERTEXTBYTES == 1088
    return "ML-KEM-768";
#elif CRYPTO_CIPHERTEXTBYTES == 1568
    return "ML-KEM-1024";
#else
    return "ML-KEM";
#endif
}

static int single_keypair(uint8_t *pk, uint8_t *sk) {
    return crypto_kem_keypair(pk, sk);
}

static int single_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return crypto_kem_enc(ct, ss, pk);
}
#endif

typedef struct {
    const char *scheme_name;
    const char *paradigm;
    size_t exchanged_bytes;
    double avg_latency_us;
    uint32_t avg_cycles;
    uint32_t stack_used_bytes;
} mlkem_result_t;

/* Buffer statici condivisi per evitare stack overflow / malloc */
static uint8_t s_pk[MLKEM_MAX_PK_BYTES];
static uint8_t s_sk[MLKEM_MAX_SK_BYTES];
static uint8_t s_ct[MLKEM_MAX_CT_BYTES];
static uint8_t s_ss_sender[MLKEM_MAX_SS_BYTES];
static uint8_t s_gs_auth_data[HANDSHAKE_NONCE_BYTES + MLKEM_MAX_PK_BYTES];
static uint8_t s_response_data[HANDSHAKE_NONCE_BYTES + HANDSHAKE_NONCE_BYTES + MLKEM_MAX_CT_BYTES];

static void benchmark_kem_variant(const mlkem_variant_t *alg, mlkem_result_t *res) {
    res->scheme_name = alg->name;
    res->paradigm = "Lattice (PQC)";
    res->exchanged_bytes = (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES) +
                           (HANDSHAKE_NONCE_BYTES + alg->ct_bytes + PSK_TAG_BYTES);

    if (alg->pk_bytes > MLKEM_MAX_PK_BYTES ||
        alg->sk_bytes > MLKEM_MAX_SK_BYTES ||
        alg->ct_bytes > MLKEM_MAX_CT_BYTES ||
        alg->ss_bytes > MLKEM_MAX_SS_BYTES) {
        printf("[ML-KEM] ERRORE: buffer statici insufficienti per %s\r\n", alg->name);
        return;
    }

    uint8_t psk[SESSION_KEY_BYTES];
    rng_fill(psk, sizeof(psk));

    /* Provisioning coppia chiavi Ground Station (fuori dalla misura boa) */
    alg->keypair(s_pk, s_sk);
    do_not_optimize_buffer(s_pk, alg->pk_bytes);
    do_not_optimize_buffer(s_sk, alg->sk_bytes);

    uint8_t gs_nonce[HANDSHAKE_NONCE_BYTES];
    uint8_t gs_tag_full[32];
    uint8_t expected_tag[32];
    uint8_t buoy_nonce[HANDSHAKE_NONCE_BYTES];
    uint8_t response_tag[32];
    uint8_t prk[32];
    uint8_t session_key[SESSION_KEY_BYTES];

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    const size_t gs_auth_len = HANDSHAKE_NONCE_BYTES + alg->pk_bytes;
    const size_t resp_len = (2 * HANDSHAKE_NONCE_BYTES) + alg->ct_bytes;

    rng_fill(gs_nonce, sizeof(gs_nonce));
    memcpy(s_gs_auth_data, gs_nonce, sizeof(gs_nonce));
    memcpy(s_gs_auth_data + sizeof(gs_nonce), s_pk, alg->pk_bytes);
    mbedtls_md_hmac(md_info, psk, sizeof(psk), s_gs_auth_data, gs_auth_len, gs_tag_full);

    /* Warm-up */
    for (int i = 0; i < MLKEM_WARMUP; i++) {
        mbedtls_md_hmac(md_info, psk, sizeof(psk), s_gs_auth_data, gs_auth_len, expected_tag);
        if (bench_consttime_memcmp(gs_tag_full, expected_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(buoy_nonce, sizeof(buoy_nonce));
            alg->enc(s_ct, s_ss_sender, s_pk);
            memcpy(s_response_data, gs_nonce, sizeof(gs_nonce));
            memcpy(s_response_data + HANDSHAKE_NONCE_BYTES, buoy_nonce, sizeof(buoy_nonce));
            memcpy(s_response_data + 2 * HANDSHAKE_NONCE_BYTES, s_ct, alg->ct_bytes);
            mbedtls_md_hmac(md_info, psk, sizeof(psk), s_response_data, resp_len, response_tag);

            mbedtls_hkdf_extract(md_info, psk, sizeof(psk), s_ss_sender, alg->ss_bytes, prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_MLKEM, strlen(HKDF_LABEL_MLKEM),
                                session_key, sizeof(session_key));
            do_not_optimize_buffer(response_tag, PSK_TAG_BYTES);
            do_not_optimize_buffer(session_key, sizeof(session_key));
        }
    }

#if EMIT_RAW_CSV_SAMPLES
    size_t cap = 0;
    uint32_t *samples = bench_get_sample_cycles_buf(&cap);
    int n_samples = (MLKEM_ITERATIONS <= (int)cap) ? MLKEM_ITERATIONS : (int)cap;
#endif

    hal_stack_paint();
    uint64_t total_cycles = 0;

    for (int i = 0; i < MLKEM_ITERATIONS; i++) {
        uint32_t s_start = hal_read_cycles();

        mbedtls_md_hmac(md_info, psk, sizeof(psk), s_gs_auth_data, gs_auth_len, expected_tag);
        if (bench_consttime_memcmp(gs_tag_full, expected_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(buoy_nonce, sizeof(buoy_nonce));
            alg->enc(s_ct, s_ss_sender, s_pk);
            memcpy(s_response_data, gs_nonce, sizeof(gs_nonce));
            memcpy(s_response_data + HANDSHAKE_NONCE_BYTES, buoy_nonce, sizeof(buoy_nonce));
            memcpy(s_response_data + 2 * HANDSHAKE_NONCE_BYTES, s_ct, alg->ct_bytes);
            mbedtls_md_hmac(md_info, psk, sizeof(psk), s_response_data, resp_len, response_tag);

            mbedtls_hkdf_extract(md_info, psk, sizeof(psk), s_ss_sender, alg->ss_bytes, prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_MLKEM, strlen(HKDF_LABEL_MLKEM),
                                session_key, sizeof(session_key));
            do_not_optimize_buffer(response_tag, PSK_TAG_BYTES);
            do_not_optimize_buffer(session_key, sizeof(session_key));
        }

        uint32_t s_end = hal_read_cycles();
        uint32_t dt = (uint32_t)(s_end - s_start);
        total_cycles += dt;
#if EMIT_RAW_CSV_SAMPLES
        if (i < n_samples) samples[i] = dt;
#endif
    }

    res->stack_used_bytes = hal_stack_used_bytes();
    res->avg_cycles = (uint32_t)(total_cycles / (uint64_t)MLKEM_ITERATIONS);
    res->avg_latency_us = cycles_to_us(res->avg_cycles);

    printf("| %-14s | %-18s | %-12u B | %-14.2f | %-12u | %-9u B |\r\n",
           res->scheme_name,
           res->paradigm,
           (unsigned)res->exchanged_bytes,
           res->avg_latency_us,
           (unsigned)res->avg_cycles,
           (unsigned)res->stack_used_bytes);

#if EMIT_RAW_CSV_SAMPLES
    if (samples) {
        for (int i = 0; i < n_samples; i++) {
            double s_us = cycles_to_us(samples[i]);
            printf("key_management,\"%s\",\"%s\",%u,%d,%.4f,%u,-1.000,%u\r\n",
                   res->scheme_name,
                   res->paradigm,
                   (unsigned)res->exchanged_bytes,
                   i + 1,
                   s_us,
                   (unsigned)res->avg_cycles,
                   (unsigned)res->stack_used_bytes);
        }
    }
#endif
}

void run_all_mlkem_benchmarks(void) {
    printf("\r\n=======================================================================================================\r\n");
    printf(" BENCHMARK: ML-KEM POST-QUANTUM (Reference C / pqm4) — ONE-WAY BUOY OPERATION\r\n");
    printf("=======================================================================================================\r\n");
    printf("| %-14s | %-18s | %-14s | %-14s | %-12s | %-11s |\r\n",
           "Schema", "Paradigma", "Payload (B)", "Tempo (us)", "Cicli/Op", "Stack (B)");
    printf("|----------------|--------------------|----------------|----------------|--------------|-------------|\r\n");

#ifdef HAS_MLKEM_MULTI
    const mlkem_variant_t variants[] = {
        { "ML-KEM-512",  MLKEM512_PK_BYTES,  MLKEM512_SK_BYTES,  MLKEM512_CT_BYTES,  MLKEM512_SS_BYTES,  mlkem512_keypair,  mlkem512_enc },
        { "ML-KEM-768",  MLKEM768_PK_BYTES,  MLKEM768_SK_BYTES,  MLKEM768_CT_BYTES,  MLKEM768_SS_BYTES,  mlkem768_keypair,  mlkem768_enc },
        { "ML-KEM-1024", MLKEM1024_PK_BYTES, MLKEM1024_SK_BYTES, MLKEM1024_CT_BYTES, MLKEM1024_SS_BYTES, mlkem1024_keypair, mlkem1024_enc },
    };
    const size_t n_variants = sizeof(variants) / sizeof(variants[0]);
#else
    const mlkem_variant_t variants[] = {
        {
            infer_mlkem_name(),
            CRYPTO_PUBLICKEYBYTES,
            CRYPTO_SECRETKEYBYTES,
            CRYPTO_CIPHERTEXTBYTES,
            CRYPTO_BYTES,
            single_keypair,
            single_enc
        }
    };
    const size_t n_variants = 1;
#endif

    for (size_t i = 0; i < n_variants; i++) {
        mlkem_result_t res;
        memset(&res, 0, sizeof(res));
        benchmark_kem_variant(&variants[i], &res);
    }
}

#else /* !HAS_MLKEM || !HAS_MBEDTLS */

void run_all_mlkem_benchmarks(void) {
    printf("\r\n=======================================================================================================\r\n");
    printf(" BENCHMARK: ML-KEM POST-QUANTUM — ONE-WAY BUOY OPERATION\r\n");
    printf("=======================================================================================================\r\n");
#ifndef HAS_MLKEM
    printf("[ML-KEM] Libreria ML-KEM non ancora linkata (embedded/lib/mlkem-c-ref o pqm4).\r\n");
#endif
#ifndef HAS_MBEDTLS
    printf("[ML-KEM] Richiede HAS_MBEDTLS=1 per HMAC-SHA256 e HKDF-SHA256 del protocollo One-Way.\r\n");
#endif
}

#endif /* HAS_MLKEM && HAS_MBEDTLS */
