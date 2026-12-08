/* =============================================================================
 * hal_cortexm.c — Implementazione HAL per ARM Cortex-M (M4 / M7)
 *
 * Compilato solo quando il target è ARMv7-M (flag -mcpu=cortex-m4 o m7).
 * Se il target è Cortex-A, questo file produce funzioni vuote (weak).
 * =========================================================================== */
#include "hal/hal.h"

#if defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7EM__)
/* =========================================================================
 * Cortex-M4 / M7 — implementazione reale
 * ========================================================================= */

/* Registri DWT */
#define DWT_CTRL    (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT  (*(volatile uint32_t *)0xE0001004u)
#define DEMCR       (*(volatile uint32_t *)0xE000EDFCu)
#define TRCENA_BIT  (1u << 24)
#define CYCCNTENA   (1u << 0)

/* Registri NXP S32K144 (SCG, PCC, PORTC, LPUART1, SIM) */
#define SCG_FIRCDIV     (*(volatile uint32_t *)0x40064304u)
#define PCC_PORTC       (*(volatile uint32_t *)0x4006512Cu)
#define PCC_LPUART1     (*(volatile uint32_t *)0x400651ACu)
#define PORTC_PCR6      (*(volatile uint32_t *)0x4004B018u)
#define PORTC_PCR7      (*(volatile uint32_t *)0x4004B01Cu)
#define LPUART1_BAUD    (*(volatile uint32_t *)0x4006B010u)
#define LPUART1_STAT    (*(volatile uint32_t *)0x4006B014u)
#define LPUART1_CTRL    (*(volatile uint32_t *)0x4006B018u)
#define LPUART1_DATA    (*(volatile uint32_t *)0x4006B01Cu)
#define SIM_UIDH        (*(volatile uint32_t *)0x40048054u)
#define SIM_UIDMH       (*(volatile uint32_t *)0x40048058u)
#define SIM_UIDML       (*(volatile uint32_t *)0x4004805Cu)
#define SIM_UIDL        (*(volatile uint32_t *)0x40048060u)

void hal_system_init(void) {
    /* S32K144 parte di default con FIRC a 48 MHz.
     * Abilitiamo FIRCDIV2 = FIRC / 1 (48 MHz) per alimentare LPUART1. */
    SCG_FIRCDIV = (1u << 8); /* FIRCDIV2 = 001 (div by 1) */
}

void hal_cycles_init(void) {
    /* Abilita il trace (necessario per DWT) */
    DEMCR |= TRCENA_BIT;
    /* Reset contatore */
    DWT_CYCCNT = 0u;
    /* Abilita contatore cicli */
    DWT_CTRL |= CYCCNTENA;
}

void hal_uart_init(void) {
    /* Su S32K144EVB-Q100 la seriale OpenSDA USB è su LPUART1 (PTC6=RX, PTC7=TX, ALT2) */
    PCC_PORTC |= (1u << 30); /* CGC = 1 */
    PCC_LPUART1 = (3u << 24) | (1u << 30); /* PCS = 3 (FIRCDIV2_CLK = 48 MHz), CGC = 1 */

    PORTC_PCR6 = (2u << 8); /* MUX = ALT2 (LPUART1_RX) */
    PORTC_PCR7 = (2u << 8); /* MUX = ALT2 (LPUART1_TX) */

    LPUART1_CTRL = 0u; /* Disabilita TX/RX durante configurazione */

    /* OSR = 15 (16x oversampling), SBR = 48000000 / (16 * UART_BAUD) */
    uint32_t sbr = 48000000u / (16u * (uint32_t)UART_BAUD);
    LPUART1_BAUD = (15u << 24) | (sbr & 0x1FFFu);

    LPUART1_CTRL = (1u << 19) | (1u << 18); /* TE = 1, RE = 1 */
}

void hal_uart_putc(char c) {
    while ((LPUART1_STAT & (1u << 23)) == 0u) {} /* Attendi TDRE */
    LPUART1_DATA = (uint32_t)(uint8_t)c;
}

void hal_uart_write(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        hal_uart_putc(buf[i]);
    }
}

int hal_entropy_collect(uint8_t *out, size_t len) {
    /* S32K144 non ha TRNG hardware: combiniamo Unique ID a 128-bit (SIM_UID) e DWT_CYCCNT
     * per fornire un seed deterministico-variabile al CTR-DRBG dei benchmark. */
    uint32_t uid[4] = { SIM_UIDL, SIM_UIDML, SIM_UIDMH, SIM_UIDH };
    for (size_t i = 0; i < len; i++) {
        uint32_t mix = uid[i & 3u] ^ DWT_CYCCNT ^ (uint32_t)(i * 0x9E3779B9u);
        out[i] = (uint8_t)(mix ^ (mix >> 8) ^ (mix >> 16) ^ (mix >> 24));
    }
    return 0;
}

/* ---- Stack Watermarking ---- */

/* Simboli definiti dal linker script */
extern uint32_t _estack;
extern uint32_t _Min_Stack_Size;

#define STACK_FILL_PATTERN 0xDEADBEEFu

void hal_stack_paint(void) {
    /* Calcola il fondo dello stack */
    uint32_t stack_bottom = (uint32_t)&_estack - (uint32_t)&_Min_Stack_Size;
    volatile uint32_t *p = (volatile uint32_t *)stack_bottom;

    /* Leggi SP corrente — non sovrascrivere lo stack in uso! */
    register uint32_t sp_now;
    __asm volatile("mov %0, sp" : "=r"(sp_now));

    /* Riempi dal fondo fino a 64 byte sotto lo SP corrente */
    while ((uint32_t)p < sp_now - 64u) {
        *p++ = STACK_FILL_PATTERN;
    }
}

uint32_t hal_stack_used_bytes(void) {
    uint32_t stack_bottom = (uint32_t)&_estack - (uint32_t)&_Min_Stack_Size;
    volatile uint32_t *p = (volatile uint32_t *)stack_bottom;

    /* Cerca il primo word che non è più il pattern → inizio dello stack usato */
    while ((uint32_t)p < (uint32_t)&_estack && *p == STACK_FILL_PATTERN) {
        p++;
    }
    return (uint32_t)&_estack - (uint32_t)p;
}

#else
/* =========================================================================
 * NON Cortex-M: funzioni weak vuote (Cortex-A compila hal_cortexa.c)
 * ========================================================================= */
__attribute__((weak)) void hal_system_init(void) {}
__attribute__((weak)) void hal_cycles_init(void) {}
__attribute__((weak)) void hal_uart_init(void) {}
__attribute__((weak)) void hal_uart_putc(char c) { (void)c; }
__attribute__((weak)) void hal_uart_write(const char *buf, size_t len) { (void)buf; (void)len; }
__attribute__((weak)) int  hal_entropy_collect(uint8_t *out, size_t len) { (void)out; (void)len; return -1; }
__attribute__((weak)) void hal_stack_paint(void) {}
__attribute__((weak)) uint32_t hal_stack_used_bytes(void) { return 0; }

#endif /* __ARM_ARCH_7M__ || __ARM_ARCH_7EM__ */
