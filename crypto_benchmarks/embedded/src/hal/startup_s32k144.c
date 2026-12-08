/* =============================================================================
 * startup_s32k144.c — Startup bare-metal minimo per NXP S32K144 (Cortex-M4F)
 *
 * Funzioni:
 *   1. Vector table (.isr_vector) e Flash Configuration Field (.flash_config)
 *   2. Disabilitazione WDOG (attivo di default al reset su S32K144)
 *   3. Abilitazione FPU (CPACR) per -mfloat-abi=hard
 *   4. Inizializzazione .data e .bss, poi salto a main()
 * =========================================================================== */
#include <stdint.h>

#if defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7EM__)

extern uint32_t _estack;
extern uint32_t _etext;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;

extern int main(void);

void Reset_Handler(void);
void Default_Handler(void) {
    while (1) {}
}

/* Flash Configuration Field a 0x400: Flash sbloccata, boot normale */
__attribute__((section(".flash_config"), used))
const uint32_t s32k144_flash_config[4] = {
    0xFFFFFFFFu,
    0xFFFFFFFFu,
    0xFFFFFFFFu,
    0xFFFFFFFEu
};

/* Vector Table minima Cortex-M4 */
__attribute__((section(".isr_vector"), used))
const void * const isr_vector_table[16] = {
    &_estack,           /* 0: Initial Stack Pointer */
    Reset_Handler,      /* 1: Reset */
    Default_Handler,    /* 2: NMI */
    Default_Handler,    /* 3: HardFault */
    Default_Handler,    /* 4: MemManage */
    Default_Handler,    /* 5: BusFault */
    Default_Handler,    /* 6: UsageFault */
    0, 0, 0, 0,         /* 7-10: Reserved */
    Default_Handler,    /* 11: SVCall */
    Default_Handler,    /* 12: DebugMon */
    0,                  /* 13: Reserved */
    Default_Handler,    /* 14: PendSV */
    Default_Handler     /* 15: SysTick */
};

void Reset_Handler(void) {
    /* 1. Disabilita Watchdog (WDOG base 0x40052000) */
    volatile uint32_t *WDOG_CS    = (volatile uint32_t *)0x40052000u;
    volatile uint32_t *WDOG_CNT   = (volatile uint32_t *)0x40052004u;
    volatile uint32_t *WDOG_TOVAL = (volatile uint32_t *)0x40052008u;

    *WDOG_CNT   = 0xD928C520u; /* Unlock 32-bit */
    *WDOG_TOVAL = 0x0000FFFFu;
    *WDOG_CS    = 0x00002100u; /* Disabilita WDOG (EN=0), LPO clock, update ok */

    /* 2. Abilita FPU (CP10 e CP11 full access in SCB->CPACR) */
    volatile uint32_t *CPACR = (volatile uint32_t *)0xE000ED88u;
    *CPACR |= (0xFu << 20);
    __asm volatile ("dsb");
    __asm volatile ("isb");

    /* 3. Copia .data da Flash a RAM */
    uint32_t *src = &_etext;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }

    /* 4. Azzera .bss */
    dst = &_sbss;
    while (dst < &_ebss) {
        *dst++ = 0u;
    }

    /* 5. Avvia applicazione */
    (void)main();
    while (1) {}
}

#endif /* __ARM_ARCH_7M__ || __ARM_ARCH_7EM__ */
