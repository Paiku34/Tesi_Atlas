/* =============================================================================
 * bench_key_management.c — Porting Bare-Metal Key Management Roadmap
 *
 * Allineato a src/bench_key_management.cpp:
 *   1. PSK + KDF (HKDF-SHA256 locale, 0 B scambiati)
 *   2. Symmetric Handshake (Buoy Only, verifica tag GS + risposta + HKDF, 96 B)
 *   3. ECDH X25519 One-Way (PSK Auth, Buoy Only, 128 B)
 *
 * Emette anche i 1000 campioni CSV raw nel formato:
 *   category,scheme,paradigm,exchanged_bytes,sample_id,latency_us,cycles,energy_uj,ram_kb
 * =========================================================================== */

#include "bench_core.h"

#define KM_ITERATIONS  KEY_MGMT_MEASUREMENT_ITERATIONS
#define KM_WARMUP      KEY_MGMT_WARMUP_ITERATIONS
#define X25519_PK_LEN  32

typedef struct {
    const char *scheme_name;
    const char *paradigm;
    size_t exchanged_bytes;
    double avg_latency_us;
    uint32_t avg_cycles;
    uint32_t stack_used_bytes;
} km_summary_t;

#if EMIT_RAW_CSV_SAMPLES
static void emit_km_csv_samples(const km_summary_t *res, const uint32_t *samples, int count) {
    if (!samples) return;
    for (int i = 0; i < count; i++) {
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

#ifdef HAS_MBEDTLS
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ecdh.h"

/* =============================================================================
 * 1. PSK + KDF (HKDF-SHA256 via mbed TLS)
 * =========================================================================== */
static void bench_psk_kdf(km_summary_t *res) {
    res->scheme_name = "PSK + KDF (mbed TLS HKDF)";
    res->paradigm = "Symmetric Pre-Shared";
    res->exchanged_bytes = 0;

    uint8_t psk[SESSION_KEY_BYTES];
    uint8_t session_key[SESSION_KEY_BYTES];
    rng_fill(psk, sizeof(psk));

    const uint8_t salt[8] = "ATLAS_KM";
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    uint64_t operation_counter = 0;

    for (int i = 0; i < KM_WARMUP; i++) {
        uint64_t subkey_id = operation_counter++;
        mbedtls_hkdf(md_info, salt, sizeof(salt), psk, sizeof(psk),
                     (const unsigned char *)&subkey_id, sizeof(subkey_id),
                     session_key, sizeof(session_key));
        do_not_optimize_buffer(session_key, sizeof(session_key));
    }

#if EMIT_RAW_CSV_SAMPLES
    size_t cap = 0;
    uint32_t *samples = bench_get_sample_cycles_buf(&cap);
    int n_samples = (KM_ITERATIONS <= (int)cap) ? KM_ITERATIONS : (int)cap;
#endif

    hal_stack_paint();
    uint64_t total_cycles = 0;

    for (int i = 0; i < KM_ITERATIONS; i++) {
        uint32_t s_start = hal_read_cycles();

        uint64_t subkey_id = operation_counter++;
        mbedtls_hkdf(md_info, salt, sizeof(salt), psk, sizeof(psk),
                     (const unsigned char *)&subkey_id, sizeof(subkey_id),
                     session_key, sizeof(session_key));
        do_not_optimize_buffer(session_key, sizeof(session_key));

        uint32_t s_end = hal_read_cycles();
        uint32_t dt = (uint32_t)(s_end - s_start);
        total_cycles += dt;
#if EMIT_RAW_CSV_SAMPLES
        if (i < n_samples) samples[i] = dt;
#endif
    }

    res->stack_used_bytes = hal_stack_used_bytes();
    res->avg_cycles = (uint32_t)(total_cycles / (uint64_t)KM_ITERATIONS);
    res->avg_latency_us = cycles_to_us(res->avg_cycles);

#if EMIT_RAW_CSV_SAMPLES
    emit_km_csv_samples(res, samples, n_samples);
#endif
}

/* =============================================================================
 * 2. Symmetric Handshake (Buoy Only: verifica challenge GS + risposta + HKDF)
 * =========================================================================== */
static void bench_symmetric_handshake(km_summary_t *res) {
    res->scheme_name = "Symmetric Handshake";
    res->paradigm = "Symmetric Auth, Buoy Only";
    res->exchanged_bytes = (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES) +
                           (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES); /* 96 B */

    uint8_t psk[SESSION_KEY_BYTES];
    rng_fill(psk, sizeof(psk));

    uint8_t nc[HANDSHAKE_NONCE_BYTES];
    uint8_t ns[HANDSHAKE_NONCE_BYTES];
    uint8_t tag[32];
    uint8_t gs_tag[PSK_TAG_BYTES];
    uint8_t expected_gs_tag[32];
    uint8_t session_key[SESSION_KEY_BYTES];
    uint8_t handshake_data[HANDSHAKE_NONCE_BYTES + HANDSHAKE_NONCE_BYTES];
    uint8_t prk[32];

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    /* Challenge pre-generata dalla Ground Station (fuori dalla misura boa) */
    rng_fill(nc, sizeof(nc));
    memcpy(handshake_data, nc, sizeof(nc));
    memset(handshake_data + sizeof(nc), 0, sizeof(ns));
    mbedtls_md_hmac(md_info, psk, sizeof(psk), handshake_data, sizeof(handshake_data), tag);
    memcpy(gs_tag, tag, PSK_TAG_BYTES);

    /* Warm-up */
    for (int i = 0; i < KM_WARMUP; i++) {
        memcpy(handshake_data, nc, sizeof(nc));
        memset(handshake_data + sizeof(nc), 0, sizeof(ns));
        mbedtls_md_hmac(md_info, psk, sizeof(psk), handshake_data, sizeof(handshake_data), expected_gs_tag);
        if (bench_consttime_memcmp(gs_tag, expected_gs_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(ns, sizeof(ns));
            memcpy(handshake_data + HANDSHAKE_NONCE_BYTES, ns, sizeof(ns));
            mbedtls_md_hmac(md_info, psk, sizeof(psk), handshake_data, sizeof(handshake_data), tag);
            mbedtls_hkdf_extract(md_info, handshake_data, sizeof(handshake_data), psk, sizeof(psk), prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_SYMM, strlen(HKDF_LABEL_SYMM),
                                session_key, sizeof(session_key));
            do_not_optimize_buffer(tag, PSK_TAG_BYTES);
            do_not_optimize_buffer(session_key, sizeof(session_key));
        }
    }

#if EMIT_RAW_CSV_SAMPLES
    size_t cap = 0;
    uint32_t *samples = bench_get_sample_cycles_buf(&cap);
    int n_samples = (KM_ITERATIONS <= (int)cap) ? KM_ITERATIONS : (int)cap;
#endif

    hal_stack_paint();
    uint64_t total_cycles = 0;

    for (int i = 0; i < KM_ITERATIONS; i++) {
        uint32_t s_start = hal_read_cycles();

        memcpy(handshake_data, nc, sizeof(nc));
        memset(handshake_data + sizeof(nc), 0, sizeof(ns));
        mbedtls_md_hmac(md_info, psk, sizeof(psk), handshake_data, sizeof(handshake_data), expected_gs_tag);
        if (bench_consttime_memcmp(gs_tag, expected_gs_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(ns, sizeof(ns));
            memcpy(handshake_data + HANDSHAKE_NONCE_BYTES, ns, sizeof(ns));
            mbedtls_md_hmac(md_info, psk, sizeof(psk), handshake_data, sizeof(handshake_data), tag);
            mbedtls_hkdf_extract(md_info, handshake_data, sizeof(handshake_data), psk, sizeof(psk), prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_SYMM, strlen(HKDF_LABEL_SYMM),
                                session_key, sizeof(session_key));
            do_not_optimize_buffer(tag, PSK_TAG_BYTES);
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
    res->avg_cycles = (uint32_t)(total_cycles / (uint64_t)KM_ITERATIONS);
    res->avg_latency_us = cycles_to_us(res->avg_cycles);

#if EMIT_RAW_CSV_SAMPLES
    emit_km_csv_samples(res, samples, n_samples);
#endif
}

/* =============================================================================
 * 3. One-Way Authenticated X25519 (PSK Auth, Buoy Side Only)
 * =========================================================================== */
static void bench_x25519(km_summary_t *res) {
    res->scheme_name = "ECDH X25519 One-Way (PSK Auth)";
    res->paradigm = "Classical ECC, Buoy Only";
    res->exchanged_bytes = (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES) +
                           (HANDSHAKE_NONCE_BYTES + X25519_PK_LEN + PSK_TAG_BYTES); /* 128 B */

    uint8_t psk[SESSION_KEY_BYTES];
    rng_fill(psk, sizeof(psk));

    mbedtls_ecdh_context ctx_gs, ctx_buoy;
    mbedtls_ecdh_init(&ctx_gs);
    mbedtls_ecdh_init(&ctx_buoy);
    mbedtls_ecdh_setup(&ctx_gs, MBEDTLS_ECP_DP_CURVE25519);
    mbedtls_ecdh_setup(&ctx_buoy, MBEDTLS_ECP_DP_CURVE25519);

    uint8_t gs_pub[64], buoy_pub[64];
    size_t gs_pub_len = 0, buoy_pub_len = 0;
    uint8_t shared_secret[32];
    size_t shared_secret_len = 0;

    /* Setup Ground Station (fuori dalla misura boa) */
    mbedtls_ecdh_make_public(&ctx_gs, &gs_pub_len, gs_pub, sizeof(gs_pub), rng_callback, NULL);
    const uint8_t *gs_pk_raw = (gs_pub_len > X25519_PK_LEN)
                               ? (gs_pub + (gs_pub_len - X25519_PK_LEN))
                               : gs_pub;

    uint8_t gs_nonce[HANDSHAKE_NONCE_BYTES];
    uint8_t gs_auth_data[HANDSHAKE_NONCE_BYTES + X25519_PK_LEN];
    uint8_t gs_tag_full[32];
    uint8_t expected_tag[32];
    uint8_t buoy_nonce[HANDSHAKE_NONCE_BYTES];
    uint8_t response_data[HANDSHAKE_NONCE_BYTES + HANDSHAKE_NONCE_BYTES + X25519_PK_LEN];
    uint8_t response_tag[32];
    uint8_t prk[32];
    uint8_t session_key[SESSION_KEY_BYTES];

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    rng_fill(gs_nonce, sizeof(gs_nonce));
    memcpy(gs_auth_data, gs_nonce, sizeof(gs_nonce));
    memcpy(gs_auth_data + sizeof(gs_nonce), gs_pk_raw, X25519_PK_LEN);
    mbedtls_md_hmac(md_info, psk, sizeof(psk), gs_auth_data, sizeof(gs_auth_data), gs_tag_full);

    /* Warm-up */
    for (int i = 0; i < KM_WARMUP; i++) {
        mbedtls_md_hmac(md_info, psk, sizeof(psk), gs_auth_data, sizeof(gs_auth_data), expected_tag);
        if (bench_consttime_memcmp(gs_tag_full, expected_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(buoy_nonce, sizeof(buoy_nonce));
            mbedtls_ecdh_make_public(&ctx_buoy, &buoy_pub_len, buoy_pub, sizeof(buoy_pub), rng_callback, NULL);
            mbedtls_ecdh_read_public(&ctx_buoy, gs_pub, gs_pub_len);
            mbedtls_ecdh_calc_secret(&ctx_buoy, &shared_secret_len, shared_secret, sizeof(shared_secret), rng_callback, NULL);

            const uint8_t *buoy_pk_raw = (buoy_pub_len > X25519_PK_LEN)
                                         ? (buoy_pub + (buoy_pub_len - X25519_PK_LEN))
                                         : buoy_pub;
            memcpy(response_data, gs_nonce, sizeof(gs_nonce));
            memcpy(response_data + HANDSHAKE_NONCE_BYTES, buoy_nonce, sizeof(buoy_nonce));
            memcpy(response_data + 2 * HANDSHAKE_NONCE_BYTES, buoy_pk_raw, X25519_PK_LEN);
            mbedtls_md_hmac(md_info, psk, sizeof(psk), response_data, sizeof(response_data), response_tag);

            mbedtls_hkdf_extract(md_info, psk, sizeof(psk), shared_secret, shared_secret_len, prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_ECDH, strlen(HKDF_LABEL_ECDH),
                                session_key, sizeof(session_key));
            do_not_optimize_buffer(response_tag, PSK_TAG_BYTES);
            do_not_optimize_buffer(session_key, sizeof(session_key));
        }
    }

#if EMIT_RAW_CSV_SAMPLES
    size_t cap = 0;
    uint32_t *samples = bench_get_sample_cycles_buf(&cap);
    int n_samples = (KM_ITERATIONS <= (int)cap) ? KM_ITERATIONS : (int)cap;
#endif

    hal_stack_paint();
    uint64_t total_cycles = 0;

    for (int i = 0; i < KM_ITERATIONS; i++) {
        uint32_t s_start = hal_read_cycles();

        mbedtls_md_hmac(md_info, psk, sizeof(psk), gs_auth_data, sizeof(gs_auth_data), expected_tag);
        if (bench_consttime_memcmp(gs_tag_full, expected_tag, PSK_TAG_BYTES) == 0) {
            rng_fill(buoy_nonce, sizeof(buoy_nonce));
            mbedtls_ecdh_make_public(&ctx_buoy, &buoy_pub_len, buoy_pub, sizeof(buoy_pub), rng_callback, NULL);
            mbedtls_ecdh_read_public(&ctx_buoy, gs_pub, gs_pub_len);
            mbedtls_ecdh_calc_secret(&ctx_buoy, &shared_secret_len, shared_secret, sizeof(shared_secret), rng_callback, NULL);

            const uint8_t *buoy_pk_raw = (buoy_pub_len > X25519_PK_LEN)
                                         ? (buoy_pub + (buoy_pub_len - X25519_PK_LEN))
                                         : buoy_pub;
            memcpy(response_data, gs_nonce, sizeof(gs_nonce));
            memcpy(response_data + HANDSHAKE_NONCE_BYTES, buoy_nonce, sizeof(buoy_nonce));
            memcpy(response_data + 2 * HANDSHAKE_NONCE_BYTES, buoy_pk_raw, X25519_PK_LEN);
            mbedtls_md_hmac(md_info, psk, sizeof(psk), response_data, sizeof(response_data), response_tag);

            mbedtls_hkdf_extract(md_info, psk, sizeof(psk), shared_secret, shared_secret_len, prk);
            mbedtls_hkdf_expand(md_info, prk, sizeof(prk),
                                (const unsigned char *)HKDF_LABEL_ECDH, strlen(HKDF_LABEL_ECDH),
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
    res->avg_cycles = (uint32_t)(total_cycles / (uint64_t)KM_ITERATIONS);
    res->avg_latency_us = cycles_to_us(res->avg_cycles);

    mbedtls_ecdh_free(&ctx_gs);
    mbedtls_ecdh_free(&ctx_buoy);

#if EMIT_RAW_CSV_SAMPLES
    emit_km_csv_samples(res, samples, n_samples);
#endif
}

#else
static void bench_psk_kdf(km_summary_t *res) {
    res->scheme_name = "PSK + KDF (mbed TLS HKDF)";
    res->paradigm = "Symmetric Pre-Shared";
    res->exchanged_bytes = 0;
    printf("[KM] PSK-KDF: mbed TLS non ancora linkata\r\n");
}
static void bench_symmetric_handshake(km_summary_t *res) {
    res->scheme_name = "Symmetric Handshake";
    res->paradigm = "Symmetric Auth, Buoy Only";
    res->exchanged_bytes = (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES) * 2;
    printf("[KM] Handshake: mbed TLS non ancora linkata\r\n");
}
static void bench_x25519(km_summary_t *res) {
    res->scheme_name = "ECDH X25519 One-Way (PSK Auth)";
    res->paradigm = "Classical ECC, Buoy Only";
    res->exchanged_bytes = (HANDSHAKE_NONCE_BYTES + PSK_TAG_BYTES) +
                           (HANDSHAKE_NONCE_BYTES + X25519_PK_LEN + PSK_TAG_BYTES);
    printf("[KM] X25519: mbed TLS non ancora linkata\r\n");
}
#endif

void run_all_key_management_benchmarks(void) {
    printf("\r\n======================================================================================================\r\n");
    printf(" BENCHMARK: KEY MANAGEMENT ROADMAP (PSK -> Symmetric Handshake -> ONE-WAY ECC)\r\n");
    printf(" Tesi: Secure Sonobuoy Telemetry (Bare-Metal Baseline)\r\n");
    printf("======================================================================================================\r\n");

    km_summary_t results[3];
    memset(results, 0, sizeof(results));

    bench_psk_kdf(&results[0]);
    bench_symmetric_handshake(&results[1]);
    bench_x25519(&results[2]);

    printf("| %-30s | %-24s | %-12s | %-14s | %-12s | %-11s |\r\n",
           "Schema", "Paradigma", "Scambiati", "Tempo Medio(us)", "Cicli/Op", "Stack (B)");
    printf("|--------------------------------|--------------------------|--------------|----------------|--------------|-------------|\r\n");
    for (int i = 0; i < 3; i++) {
        printf("| %-30s | %-24s | %-10u B | %-14.2f | %-12u | %-9u B |\r\n",
               results[i].scheme_name,
               results[i].paradigm,
               (unsigned)results[i].exchanged_bytes,
               results[i].avg_latency_us,
               (unsigned)results[i].avg_cycles,
               (unsigned)results[i].stack_used_bytes);
    }
}
