# =============================================================================
#  CMakeLists.txt — Sonobuoy Crypto Benchmark (Bare-Metal ARM)
#  Porting da Linux/x86 a Cortex-M / Cortex-A bare-metal
#  Compilazione: cmake -DCMAKE_TOOLCHAIN_FILE=toolchain-arm-none-eabi-m4.cmake ..
# =============================================================================
cmake_minimum_required(VERSION 3.10)
project(SonobuoyCryptoBench_BareMetal C ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Os -Wall -Wextra -Wno-unused-parameter")

# =============================================================================
# CONFIGURAZIONE TARGET (da adattare al tuo hardware)
# =============================================================================
if(NOT DEFINED TARGET_CLOCK_HZ)
    set(TARGET_CLOCK_HZ 48000000)
    message(STATUS "TARGET_CLOCK_HZ non definito, default S32K144 FIRC: ${TARGET_CLOCK_HZ} Hz")
endif()
add_definitions(-DCLOCK_HZ=${TARGET_CLOCK_HZ})

if(NOT DEFINED UART_BAUD)
    set(UART_BAUD 115200)
endif()
add_definitions(-DUART_BAUD=${UART_BAUD})

# =============================================================================
# 1. ASCON-C (Stand-Alone, variante bare-metal)
# =============================================================================
if(NOT DEFINED ASCON_VARIANT)
    set(ASCON_VARIANT "bi32_armv7m")
    message(STATUS "ASCON_VARIANT non definito, default: ${ASCON_VARIANT}")
endif()

set(ASCON_BASE "${CMAKE_CURRENT_SOURCE_DIR}/lib/ascon-c")
set(ASCON_DIR  "${ASCON_BASE}/crypto_aead/asconaead128/${ASCON_VARIANT}")
set(ASCON_TESTS_DIR "${ASCON_BASE}/tests")

if(NOT EXISTS "${ASCON_DIR}/aead.c")
    message(WARNING "Variante ascon-c '${ASCON_VARIANT}' non trovata in ${ASCON_DIR}")
endif()

file(GLOB ASCON_SRCS "${ASCON_DIR}/*.c" "${ASCON_DIR}/*.S" "${ASCON_DIR}/*.s")

# =============================================================================
# 2. MBED TLS (compilazione statica — sostituisce OpenSSL + Libsodium)
# =============================================================================
if(NOT DEFINED MBEDTLS_DIR)
    set(MBEDTLS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/mbedtls")
endif()

set(MBEDTLS_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/config/mbedtls_config.h")

if(EXISTS "${MBEDTLS_DIR}/library")
    file(GLOB MBEDTLS_SRCS "${MBEDTLS_DIR}/library/*.c")
    set(MBEDTLS_DEF "HAS_MBEDTLS=1")
    message(STATUS "mbed TLS trovata in: ${MBEDTLS_DIR}")
else()
    set(MBEDTLS_SRCS "")
    set(MBEDTLS_DEF "")
    message(WARNING "mbed TLS NON trovata. Clona con: git clone https://github.com/Mbed-TLS/mbedtls.git ${MBEDTLS_DIR}")
endif()

# =============================================================================
# 3. ML-KEM tramite pqm4 (Cortex-M4 Assembly ottimizzato)
# =============================================================================
if(NOT DEFINED PQM4_DIR)
    set(PQM4_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/pqm4")
endif()

if(NOT DEFINED PQM4_IMPL)
    set(PQM4_IMPL "m4f")
endif()

set(PQM4_COMMON_DIR "${PQM4_DIR}/common")
set(PQM4_KEM_DIR "${PQM4_DIR}/crypto_kem/ml-kem-768/${PQM4_IMPL}")

if(EXISTS "${PQM4_KEM_DIR}/kem.c")
    file(GLOB MLKEM_SRCS
        "${PQM4_KEM_DIR}/*.c"
        "${PQM4_KEM_DIR}/*.S"
        "${PQM4_KEM_DIR}/*.s"
        "${PQM4_COMMON_DIR}/fips202.c"
        "${PQM4_COMMON_DIR}/keccakf1600.S"
        "${PQM4_COMMON_DIR}/sha2.c"
        "${PQM4_COMMON_DIR}/aes.c"
    )
    set(HAS_MLKEM TRUE)
    add_definitions(-DHAS_MLKEM=1)
    message(STATUS "pqm4 ML-KEM trovata in: ${PQM4_KEM_DIR}")
else()
    set(MLKEM_SRCS "")
    set(HAS_MLKEM FALSE)
    message(WARNING "pqm4 ML-KEM non trovata in: ${PQM4_KEM_DIR}")
endif()

# =============================================================================
# SORGENTI BASE COMUNI (HAL, UART, Core benchmark, RNG)
# =============================================================================
set(COMMON_SRCS
    src/bench_core.c
    src/hal/hal_cortexm.c
    src/hal/startup_s32k144.c
    src/uart_retarget.c
    src/rng_seed.c
)

if(NOT DEFINED LINKER_SCRIPT)
    set(LINKER_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/linker/cortexm4_example.ld")
endif()

# Macro helper per configurare ciascun eseguibile (.elf, .bin, .hex, size report)
function(add_embedded_benchmark TARGET_NAME MAIN_SRC EXTRA_SRCS EXTRA_DEFS)
    add_executable(${TARGET_NAME} ${MAIN_SRC} ${COMMON_SRCS} ${EXTRA_SRCS})
    
    target_include_directories(${TARGET_NAME} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${ASCON_DIR}
        ${ASCON_TESTS_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/config
    )
    
    if(EXISTS "${MBEDTLS_DIR}/include")
        target_include_directories(${TARGET_NAME} PRIVATE ${MBEDTLS_DIR}/include)
    endif()

    if(HAS_MLKEM)
        target_include_directories(${TARGET_NAME} PRIVATE
            ${PQM4_KEM_DIR}
            ${PQM4_COMMON_DIR}
        )
    endif()

    target_compile_definitions(${TARGET_NAME} PRIVATE
        MBEDTLS_CONFIG_FILE="${MBEDTLS_CONFIG_FILE}"
        ${EXTRA_DEFS}
    )

    set_target_properties(${TARGET_NAME} PROPERTIES
        LINK_FLAGS "-T\"${LINKER_SCRIPT}\" -Wl,--gc-sections -Wl,-Map=${TARGET_NAME}.map"
    )

    add_custom_command(TARGET ${TARGET_NAME} POST_BUILD
        COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:${TARGET_NAME}> ${TARGET_NAME}.bin
        COMMAND ${CMAKE_OBJCOPY} -O ihex   $<TARGET_FILE:${TARGET_NAME}> ${TARGET_NAME}.hex
        COMMAND ${CMAKE_SIZE}    $<TARGET_FILE:${TARGET_NAME}>
        COMMENT "Report dimensioni e file .bin/.hex per ${TARGET_NAME}"
    )
endfunction()

# =============================================================================
# 1. ESEGUIBILE: bench_ascon (Stand-alone ascon-c, NO mbedtls)
# =============================================================================
add_embedded_benchmark(bench_ascon
    src/main_ascon.c
    "src/bench_aead.c;${ASCON_SRCS}"
    ""
)

# =============================================================================
# 2. ESEGUIBILE: bench_mbedtls_aead (AES-256-GCM + ChaCha20-Poly1305)
# =============================================================================
add_embedded_benchmark(bench_mbedtls_aead
    src/main_mbedtls_aead.c
    "src/bench_aead.c;${ASCON_SRCS};${MBEDTLS_SRCS}"
    "${MBEDTLS_DEF}"
)

# =============================================================================
# 3. ESEGUIBILE: bench_key_management (PSK-KDF + Handshake + X25519 One-Way)
# =============================================================================
add_embedded_benchmark(bench_key_management
    src/main_key_management.c
    "src/bench_key_management.c;${MBEDTLS_SRCS}"
    "${MBEDTLS_DEF}"
)

# =============================================================================
# 4. ESEGUIBILE: bench_mlkem (ML-KEM-512/768/1024 One-Way Post-Quantum)
# =============================================================================
add_embedded_benchmark(bench_mlkem
    src/main_mlkem.c
    "src/bench_mlkem.c;${MLKEM_SRCS};${MBEDTLS_SRCS}"
    "${MBEDTLS_DEF}"
)

# =============================================================================
# 5. ESEGUIBILE: bench_all (Suite unificata completa)
# =============================================================================
add_embedded_benchmark(bench_all
    src/main.c
    "src/bench_aead.c;src/bench_key_management.c;src/bench_mlkem.c;${ASCON_SRCS};${MBEDTLS_SRCS};${MLKEM_SRCS}"
    "${MBEDTLS_DEF}"
)