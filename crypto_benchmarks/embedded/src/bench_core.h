/* =============================================================================
 * bench_core.h — Core benchmark engine per ARM Bare-Metal (C puro)
 *
 * Sostituisce integralmente "benchmark_core.hpp" di Linux:
 *  - Niente C++ (std::vector, std::string, chrono, iostream) -> Buffer statici e C99/C11
 *  - Niente perf_event_open() o rdtscp -> hal_read_cycles() (DWT / PMCCNTR hardware)
 *  - Niente getrusage() (RSS) -> hal_stack_used_bytes() (Stack Watermarking)
 *  - Niente fork() / IPC -> Esecuzione sequenziale deterministica
 *  - Niente std::ofstream -> CSV output diretto su UART via printf()
 * =========================================================================== */

#ifndef BENCH_CORE_H
#define BENCH_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "hal/hal.h"
#include "rng_seed.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Frequenza di clock del core per conversione cicli -> tempo */
#ifndef CLOCK_HZ
#define CLOCK_HZ 168000000UL /* Default: 168 MHz (STM32F4) */
#endif

/* Conversione cicli CPU in microsecondi (us) */
static inline double cycles_to_us(uint32_t cycles) {
    return ((double)cycles * 1000000.0) / (double)CLOCK_HZ;
}

/* Barriera anti-ottimizzazione del compilatore (-O3/-Os) */
#define DO_NOT_OPTIMIZE_AWAY(val) do { \
    __asm__ volatile("" : : "g"(val) : "memory"); \
} while(0)

/* Helper barriera per puntatori/buffer */
static inline void do_not_optimize_buffer(const void *p, size_t len) {
    (void)len;
    __asm__ volatile("" : : "r"(p) : "memory");
}

/* Struttura descrittiva di un algoritmo AEAD per il benchmark */
typedef struct {
    const char *name;
    size_t fixed_overhead; /* Es. 28 B (12B nonce + 16B tag) o 32 B */
    int (*init)(void);
    int (*process)(const uint8_t *plaintext, size_t pt_len,
                   uint8_t *ciphertext, size_t *ct_len);
} aead_algorithm_t;

/* Parametri suite AEAD */
#define AEAD_WARMUP_ITERATIONS   100
#define AEAD_BENCH_ITERATIONS    5000 /* 5000 campioni per taglia (come nel codice originale Linux) */
#define MAX_PAYLOAD_SIZE         1024
#define MAX_CIPHERTEXT_SIZE      (MAX_PAYLOAD_SIZE + 64)

/* Parametri suite Key Management (allineati a benchmark_core.hpp) */
#define KEY_MGMT_WARMUP_ITERATIONS       50
#define KEY_MGMT_MEASUREMENT_ITERATIONS  1000

/* Costanti unificate del protocollo Secure Sonobuoy Telemetry (NATO ANEP-96 / ATLAS) */
#define HANDSHAKE_NONCE_BYTES  32 /* Nonce casuale GS e Boa (256 bit, entropia e anti-replay) */
#define PSK_TAG_BYTES          16 /* Tag MAC autenticazione PSK trasmesso su canale (128 bit) */
#define SESSION_KEY_BYTES      32 /* Chiave di sessione simmetrica derivata (256 bit per AEAD) */
#define AEAD_TAG_BYTES         16 /* Tag di autenticazione AEAD standard (128 bit) */

/* Etichette di contesto HKDF (Domain Separation) */
#define HKDF_LABEL_SYMM        "ATLAS_SH"
#define HKDF_LABEL_ECDH        "ATLAS_ECDH"
#define HKDF_LABEL_MLKEM       "ATLAS_MLKEM"

/* Confronto a tempo costante (sostituisce sodium_memcmp su bare-metal) */
static inline int bench_consttime_memcmp(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0) ? 0 : -1;
}

/* Abilita l'emissione seriale dei singoli record CSV raw (1 riga per iterazione)
 * per compatibilita' totale con analyze_benchmarks.py */
#ifndef EMIT_RAW_CSV_SAMPLES
#define EMIT_RAW_CSV_SAMPLES     1
#endif

/* Buffer condiviso per campionamento cicli senza interferenza UART */
#if EMIT_RAW_CSV_SAMPLES
uint32_t *bench_get_sample_cycles_buf(size_t *capacity);
#endif

/* Esegue il benchmark per una lista di payload sizes con output compatibile al CSV originale:
 * Formato CSV: algorithm,payload_bytes,added_bytes,sample_id,latency_us,cycles_per_op,cycles_per_byte,energy_uj,ram_kb
 */
void run_aead_benchmark(const aead_algorithm_t *algo,
                        const size_t *packet_sizes,
                        size_t num_sizes,
                        int iterations);

/* Stampa header del CSV bulk encryption (se non gia' stampato) */
void print_bulk_csv_header(void);

/* Stampa header del CSV key management */
void print_key_mgmt_csv_header(void);

#ifdef __cplusplus
}
#endif

#endif /* BENCH_CORE_H */
