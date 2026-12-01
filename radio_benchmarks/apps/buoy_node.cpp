#include "serial_port.hpp"
#include "radio_packet.hpp"
#include "crypto_engine.hpp"

#include <iostream>
#include <fstream>
#include <vector>
#include <chrono>
#include <thread>
#include <iomanip>
#include <numeric>
#include <algorithm>
#include <cstring>
#include <sodium.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR(d) _mkdir(d)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define MKDIR(d) mkdir(d, 0777)
#endif

#ifdef __linux__
#include <sys/resource.h>
#endif

using namespace radio;

static void ensure_directory_exists(const std::string& path) {
    if (path.empty()) return;
    std::string current;
    for (char c : path) {
        if (c == '/' || c == '\\') {
            if (!current.empty()) {
                MKDIR(current.c_str());
            }
        }
        current += c;
    }
    MKDIR(path.c_str());
}

struct TelemetryResult {
    std::string algo_name;
    size_t payload_bytes;
    double e2e_latency_ms;
    bool ack_received;
    size_t frame_bytes;
    double overhead_pct;
    double goodput_bps;
    int retries;
};

struct KemResult {
    std::string kem_name;
    bool ack_received;
    size_t ciphertext_bytes;
    size_t shared_secret_bytes;
    size_t total_handshake_bytes;
    int retries;
};

struct RsaMetricsResult {
    std::string algo_name;
    size_t payload_bytes;
    size_t ciphertext_bytes;
    size_t frame_bytes;
    size_t ciphertext_expansion_bytes;
    double ciphertext_inflation_ratio;
    double ciphertext_inflation_pct;
    double avg_encrypt_time_ms;
    double min_encrypt_time_ms;
    double max_encrypt_time_ms;
    int samples;
};

static int adaptive_timeout_ms(size_t frame_bytes, int base_timeout_ms = 400) {
    // A 57600 baud, 1 byte ~= 0.17 ms
    double tx_time_ms = (static_cast<double>(frame_bytes) * 10.0 / 57600.0) * 1000.0;
    int estimated_ms = static_cast<int>(tx_time_ms * 2.5) + base_timeout_ms;
    return std::max(base_timeout_ms, estimated_ms);
}

static bool wait_for_ack(SerialPort& serial, uint32_t expected_seq, int timeout_ms, double& out_e2e_ms,
                         const std::chrono::steady_clock::time_point& t_start, bool check_seq = true) {
    uint8_t in_magic = 0;
    auto ack_start = std::chrono::steady_clock::now();
    while (std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - ack_start).count() < timeout_ms) {
        if (serial.read_byte(in_magic, 100) && in_magic == MAGIC_ACK) {
            AckPacket ack;
            ack.magic = in_magic;
            if (serial.read_exact(reinterpret_cast<uint8_t*>(&ack) + 1, sizeof(AckPacket) - 1, 300)) {
                if (ack.status_code == 0 && (!check_seq || ack.seq_num == expected_seq)) {
                    out_e2e_ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - t_start).count();
                    return true;
                }
            } else {
                serial.flush();
            }
        }
    }
    return false;
}

void run_telemetry_burst(SerialPort& serial,
                         CryptoEngine& crypto,
                         CryptoAlgorithm algo,
                         const std::string& algo_name,
                         size_t payload_size,
                         int num_packets,
                         std::vector<TelemetryResult>& results,
                         uint32_t& seq_counter,
                         int max_retries = 0,
                         RsaMetricsResult* out_rsa_metrics = nullptr) {

    std::cout << "  > Test " << algo_name << " | Payload: " << payload_size << " B | " << num_packets << " pacchetti...\n";
    std::vector<uint8_t> dummy_payload(payload_size);
    for (size_t i = 0; i < payload_size; ++i) {
        dummy_payload[i] = static_cast<uint8_t>((i + 1) & 0xFF);
    }

    std::vector<double> enc_times_ms;
    size_t recorded_ct_bytes = 0;
    size_t recorded_frame_bytes = 0;

    for (int p = 0; p < num_packets; ++p) {
        uint32_t current_seq = ++seq_counter;

        bool ack_ok = false;
        double e2e_latency_ms = -1.0;
        int retries_used = 0;
        size_t frame_bytes = 0;
        double overhead_pct = 0.0;

        // Avvio misura E2E completa (include eventuali ritrasmissioni fino all'ACK)
        auto t_e2e_start = std::chrono::steady_clock::now();

        for (int r = 0; r <= max_retries; ++r) {
            std::vector<uint8_t> ciphertext;
            uint8_t tag[AEAD_TAG_LEN];
            auto t_enc_start = std::chrono::steady_clock::now();
            bool ok = crypto.encrypt(algo, current_seq, dummy_payload.data(), dummy_payload.size(), ciphertext, tag);
            auto t_enc_end = std::chrono::steady_clock::now();

            if (!ok) {
                std::cerr << "    [ERR] Cifratura fallita per seq " << current_seq << "\n";
                break;
            }

            if (r == 0) {
                double enc_ms = std::chrono::duration<double, std::milli>(t_enc_end - t_enc_start).count();
                enc_times_ms.push_back(enc_ms);
                recorded_ct_bytes = ciphertext.size();
            }

            TelemetryHeader header{MAGIC_TELEMETRY, static_cast<uint8_t>(algo), current_seq, static_cast<uint16_t>(ciphertext.size())};
            size_t tag_len = is_aead_algorithm(algo) ? AEAD_TAG_LEN : 0;

            std::vector<uint8_t> frame(sizeof(header) + ciphertext.size() + tag_len);
            std::memcpy(frame.data(), &header, sizeof(header));
            std::memcpy(frame.data() + sizeof(header), ciphertext.data(), ciphertext.size());
            if (tag_len > 0) {
                std::memcpy(frame.data() + sizeof(header) + ciphertext.size(), tag, tag_len);
            }

            frame_bytes = frame.size();
            if (r == 0) {
                recorded_frame_bytes = frame_bytes;
            }
            overhead_pct = ((static_cast<double>(frame_bytes) - payload_size) / payload_size) * 100.0;

            serial.write_exact(frame.data(), frame.size());

            int to_ms = adaptive_timeout_ms(frame_bytes, 400);
            if (wait_for_ack(serial, current_seq, to_ms, e2e_latency_ms, t_e2e_start, true)) {
                ack_ok = true;
                break;
            }
            if (r < max_retries) {
                retries_used++;
            }
        }

        double goodput_bps = (ack_ok && e2e_latency_ms > 0) ? (payload_size * 8.0 / (e2e_latency_ms / 1000.0)) : 0.0;
        results.push_back({algo_name, payload_size, e2e_latency_ms, ack_ok, frame_bytes, overhead_pct, goodput_bps, retries_used});

        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    if (out_rsa_metrics && !enc_times_ms.empty()) {
        double sum_ms = std::accumulate(enc_times_ms.begin(), enc_times_ms.end(), 0.0);
        auto minmax_it = std::minmax_element(enc_times_ms.begin(), enc_times_ms.end());
        size_t expansion_b = (recorded_ct_bytes > payload_size) ? (recorded_ct_bytes - payload_size) : 0;
        double inflation_ratio = (payload_size > 0) ? (static_cast<double>(recorded_ct_bytes) / payload_size) : 0.0;
        double inflation_pct = (payload_size > 0)
            ? ((static_cast<double>(recorded_ct_bytes) - payload_size) / payload_size) * 100.0
            : 0.0;

        *out_rsa_metrics = {
            algo_name,
            payload_size,
            recorded_ct_bytes,
            recorded_frame_bytes,
            expansion_b,
            inflation_ratio,
            inflation_pct,
            sum_ms / static_cast<double>(enc_times_ms.size()),
            *minmax_it.first,
            *minmax_it.second,
            static_cast<int>(enc_times_ms.size())
        };
    }
}

// -----------------------------------------------------------------------------
// Test KEM Handshake autenticato con PSK - Flusso puro a 2 messaggi (+ ACK)
// I retry dei KEM sono guidati dalla Ground Station (che re-invia la Challenge)
// -----------------------------------------------------------------------------
void run_kem_handshake_test(SerialPort& serial,
                            CryptoEngine& crypto,
                            KemAlgorithm algo,
                            const std::string& kem_name,
                            int num_handshakes,
                            std::vector<KemResult>& kem_results,
                            int max_retries = 0) {

    std::cout << "\n>>> INIZIO KEM HANDSHAKE SU CANALE RADIO: " << kem_name << " <<<\n";

    for (int h = 0; h < num_handshakes; ++h) {
        bool ack_ok = false;
        int retries_used = 0;
        size_t ct_bytes = 0;
        size_t ss_bytes = 0;
        size_t total_hs_bytes = 0;

        for (int r = 0; r <= max_retries; ++r) {
            // Step 1: Ricevi la Challenge GS (Downlink: 50 Byte)
            KemChallengeHeader chlng;
            uint8_t magic = 0;
            bool got_challenge = false;

            auto t_wait_chlng = std::chrono::steady_clock::now();
            while (std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - t_wait_chlng).count() < 4500) {
                if (serial.read_byte(magic, 100) && magic == MAGIC_KEM_CHLNG) {
                    chlng.magic = magic;
                    if (serial.read_exact(reinterpret_cast<uint8_t*>(&chlng) + 1, sizeof(KemChallengeHeader) - 1, 500)) {
                        if (chlng.kem_id == static_cast<uint8_t>(algo)) {
                            if (chlng.hs_index == static_cast<uint16_t>(h)) {
                                got_challenge = true;
                                break;
                            } else if (chlng.hs_index > static_cast<uint16_t>(h) &&
                                       chlng.hs_index < static_cast<uint16_t>(num_handshakes)) {
                                // GS gia avanzata: riallinea l'indice marcando i tentativi saltati come falliti
                                while (h < static_cast<int>(chlng.hs_index)) {
                                    std::cout << "  [TIMEOUT Handshake " << (h + 1) << "/" << num_handshakes << "]\n";
                                    kem_results.push_back({kem_name, false, 0, 0, 0, 0});
                                    h++;
                                }
                                got_challenge = true;
                                break;
                            }
                        }
                    } else {
                        serial.flush();
                    }
                }
            }

            if (!got_challenge) {
                std::cerr << "  [WARN] Timeout attesa Challenge GS per " << kem_name << "\n";
                if (r < max_retries) retries_used++;
                continue;
            }

            // Step 2: Verifica autenticità della Challenge GS tramite PSK
            uint8_t challenge_data[1 + sizeof(uint16_t) + HANDSHAKE_NONCE_BYTES];
            challenge_data[0] = chlng.kem_id;
            std::memcpy(challenge_data + 1, &chlng.hs_index, sizeof(uint16_t));
            std::memcpy(challenge_data + 1 + sizeof(uint16_t), chlng.gs_nonce, HANDSHAKE_NONCE_BYTES);

            if (!crypto.verify_psk_mac(challenge_data, sizeof(challenge_data), chlng.auth_tag)) {
                std::cerr << "  [AUTH_FAIL] Challenge GS non valida (MAC PSK errato)!\n";
                serial.flush();
                if (r < max_retries) retries_used++;
                continue;
            }

            // Step 3: Incapsulamento KEM
            std::vector<uint8_t> ciphertext;
            std::vector<uint8_t> shared_secret;
            if (!crypto.kem_encapsulate(algo, ciphertext, shared_secret)) {
                std::cerr << "  [ERR] KEM encapsulate fallito per " << kem_name << "\n";
                break;
            }

            // Genera Nonce Boa (32B) e calcola MAC PSK sulla risposta
            uint8_t buoy_nonce[HANDSHAKE_NONCE_BYTES];
            randombytes_buf(buoy_nonce, sizeof(buoy_nonce));

            std::vector<uint8_t> auth_input;
            auth_input.reserve(HANDSHAKE_NONCE_BYTES * 2 + ciphertext.size());
            auth_input.insert(auth_input.end(), chlng.gs_nonce, chlng.gs_nonce + HANDSHAKE_NONCE_BYTES);
            auth_input.insert(auth_input.end(), buoy_nonce, buoy_nonce + HANDSHAKE_NONCE_BYTES);
            auth_input.insert(auth_input.end(), ciphertext.begin(), ciphertext.end());

            uint8_t response_tag[PSK_TAG_BYTES];
            crypto.compute_psk_mac(auth_input.data(), auth_input.size(), response_tag);

            // Step 4: Assembla e trasmette il frame di risposta
            KemResponseHeader resp_hdr;
            resp_hdr.magic = MAGIC_KEM_RESP;
            resp_hdr.kem_id = static_cast<uint8_t>(algo);
            resp_hdr.hs_index = static_cast<uint16_t>(h);
            resp_hdr.ct_len = static_cast<uint16_t>(ciphertext.size());
            std::memcpy(resp_hdr.buoy_nonce, buoy_nonce, HANDSHAKE_NONCE_BYTES);

            std::vector<uint8_t> frame(sizeof(resp_hdr) + ciphertext.size() + PSK_TAG_BYTES);
            std::memcpy(frame.data(), &resp_hdr, sizeof(resp_hdr));
            std::memcpy(frame.data() + sizeof(resp_hdr), ciphertext.data(), ciphertext.size());
            std::memcpy(frame.data() + sizeof(resp_hdr) + ciphertext.size(), response_tag, PSK_TAG_BYTES);

            ct_bytes = ciphertext.size();
            ss_bytes = shared_secret.size();
            total_hs_bytes = sizeof(KemChallengeHeader) + frame.size(); // Challenge (52B) + Response

            auto t_tx = std::chrono::steady_clock::now();
            serial.write_exact(frame.data(), frame.size());

            // Step 5: Attendi ACK finale dalla GS
            double dummy_rtt = 0.0;
            int to_ms = adaptive_timeout_ms(frame.size(), 3500);
            if (wait_for_ack(serial, static_cast<uint32_t>(h), to_ms, dummy_rtt, t_tx, true)) {
                ack_ok = true;
                // FIX: Aggiorna le session keys SOLO quando l'handshake e confermato dall'ACK della GS
                const char* label = (algo == KemAlgorithm::X25519) ? HKDF_LABEL_ECDH : HKDF_LABEL_MLKEM;
                crypto.derive_session_keys(label, shared_secret.data(), shared_secret.size());
                break;
            }
            if (r < max_retries) {
                retries_used++;
            }
        }

        if (ack_ok) {
            std::cout << "  [OK Handshake " << (h + 1) << "/" << num_handshakes << "] "
                      << "CT: " << ct_bytes << " B | Total HS: " << total_hs_bytes << " B"
                      << " | Retries: " << retries_used << "\n";
        } else {
            std::cout << "  [TIMEOUT Handshake " << (h + 1) << "/" << num_handshakes << "]\n";
        }

        kem_results.push_back({kem_name, ack_ok, ct_bytes, ss_bytes, total_hs_bytes, retries_used});
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

int main(int argc, char* argv[]) {
    std::string device = "/dev/ttyUSB0";
    int baudrate = 57600;
    std::string prov_dir = "provisioning";
    std::string data_dir = "data";
    int max_retries = 0;

    if (argc > 1) device = argv[1];
    if (argc > 2) baudrate = std::stoi(argv[2]);
    if (argc > 3) prov_dir = argv[3];
    if (argc > 4) data_dir = argv[4];
    if (argc > 5) max_retries = std::stoi(argv[5]);

    std::string csv_out = data_dir + "/radio_telemetry_results.csv";
    std::string kem_csv_out = data_dir + "/radio_kem_results.csv";
    std::string rsa_csv_out = data_dir + "/radio_rsa_metrics.csv";

    // Crea automaticamente la directory data se non esiste
    ensure_directory_exists(data_dir);

    std::cout << "========================================================\n";
    std::cout << "  ZENO ATLAS - BOA TELEMETRY NODE (Raspberry Pi)\n";
    std::cout << "  Device: " << device << " (" << baudrate << " baud)\n";
    std::cout << "  Provisioning dir: " << prov_dir << "\n";
    std::cout << "  Max Retries: " << max_retries << "\n";
    std::cout << "========================================================\n\n";

    SerialPort serial;
    if (!serial.open_device(device, baudrate)) {
        std::cerr << "Impossibile aprire il dispositivo " << device << "\n";
        return 1;
    }

    CryptoEngine crypto;
    if (!crypto.load_provisioning(prov_dir, false)) {
        std::cerr << "[FATAL] Fallimento caricamento provisioning per la Boa!\n"
                  << "        Esegui prima './generate_keys " << prov_dir << "'\n";
        return 1;
    }

    uint32_t seq_counter = 1000;
    std::vector<TelemetryResult> results;
    std::vector<KemResult> kem_results;
    std::vector<RsaMetricsResult> rsa_results;

    const std::vector<size_t> payloads = {8, 16, 32, 53, 64, 128, 256};
    const int PACKETS_PER_RUN = 100;
    const int HANDSHAKES_PER_RUN = 50;

    // Sincronizzazione iniziale con la Ground Station (ritenta finche la GS non risponde)
    std::cout << "[SYNC] In attesa di aggancio con la Ground Station (avvia ground_station su Zeno)...\n";
    bool synced = false;
    while (!synced) {
        uint8_t start_sig = MAGIC_START;
        serial.write_exact(&start_sig, 1);
        double dummy = 0.0;
        if (wait_for_ack(serial, 0, 1000, dummy, std::chrono::steady_clock::now(), false)) {
            std::cout << "[SYNC] Ground Station agganciata con successo! Inizio test...\n";
            synced = true;
            break;
        }
        std::cout << "  ... Ground Station non ancora pronta, ritento tra 1s ...\n";
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    // 1. KEM Handshake Suite
    const std::vector<std::pair<KemAlgorithm, std::string>> kem_algos = {
        {KemAlgorithm::X25519,      "X25519 (Libsodium)"},
        {KemAlgorithm::ML_KEM_512,  "ML-KEM-512 (liboqs)"},
        {KemAlgorithm::ML_KEM_768,  "ML-KEM-768 (liboqs)"},
        {KemAlgorithm::ML_KEM_1024, "ML-KEM-1024 (liboqs)"}
    };

    for (const auto& ka : kem_algos) {
        run_kem_handshake_test(serial, crypto, ka.first, ka.second, HANDSHAKES_PER_RUN, kem_results, max_retries);
    }

    // 2. AEAD Telemetry Suite
    const std::vector<std::pair<CryptoAlgorithm, std::string>> algos = {
        {CryptoAlgorithm::BASELINE_CLEAR,   "Baseline (In Chiaro)"},
        {CryptoAlgorithm::ASCON_128,        "Ascon-AEAD128 (ascon-c)"},
        {CryptoAlgorithm::AES_256_GCM,      "AES-256-GCM (OpenSSL)"},
        {CryptoAlgorithm::CHACHA20_SODIUM,  "ChaCha20-Poly1305 (Libsodium)"},
        {CryptoAlgorithm::CHACHA20_OPENSSL, "ChaCha20-Poly1305 (OpenSSL)"}
    };

    for (const auto& alg : algos) {
        std::cout << "\n--- AVVIO TEST TELEMETRIA: " << alg.second << " ---\n";
        for (size_t sz : payloads) {
            run_telemetry_burst(serial, crypto, alg.first, alg.second, sz, PACKETS_PER_RUN, results, seq_counter, max_retries);
        }
    }

    // 3. RSA Public-Key Telemetry Comparison Suite (solo payload TDM 420 bit = 53 B)
    constexpr size_t TDM_PAYLOAD_BYTES = 53; // 10 samples x 3 canali x 14 bit = 420 bit -> 53 B
    const std::vector<std::pair<CryptoAlgorithm, std::string>> rsa_algos = {
        {CryptoAlgorithm::RSA_1024_E3, "RSA-1024 (e=3, OpenSSL)"},
        {CryptoAlgorithm::RSA_2048_E3, "RSA-2048 (e=3, OpenSSL)"},
        {CryptoAlgorithm::RSA_3072_E3, "RSA-3072 (e=3, OpenSSL)"}
    };

    for (const auto& alg : rsa_algos) {
        std::cout << "\n--- AVVIO TEST TELEMETRIA ASIMMETRICA: " << alg.second << " ---\n";
        RsaMetricsResult rsa_metric{};
        run_telemetry_burst(serial, crypto, alg.first, alg.second, TDM_PAYLOAD_BYTES, PACKETS_PER_RUN, results, seq_counter, max_retries, &rsa_metric);
        if (rsa_metric.samples > 0) {
            rsa_results.push_back(rsa_metric);
        }
    }

    // Esportazione CSV Telemetria (solo metriche di rete / E2E)
    ensure_directory_exists(data_dir);
    {
        std::ofstream out(csv_out);
        if (!out) {
            std::cerr << "[ERRORE FATALE] Impossibile creare il file CSV telemetria: " << csv_out << "\n";
        } else {
            out << "Algorithm,Payload_B,E2E_Latency_ms,Success,Frame_B,Overhead_pct,Goodput_bps,Retries\n";
            for (const auto& r : results) {
                out << r.algo_name << "," << r.payload_bytes << ","
                    << (r.ack_received ? std::to_string(r.e2e_latency_ms) : "TIMEOUT") << ","
                    << (r.ack_received ? 1 : 0) << ","
                    << r.frame_bytes << ","
                    << std::setprecision(2) << r.overhead_pct << ","
                    << std::setprecision(1) << r.goodput_bps << ","
                    << r.retries << "\n";
            }
            std::cout << "[OK] Salvato CSV telemetria in: " << csv_out << "\n";
        }
    }

    // Esportazione CSV KEM (lato boa: esito, dimensioni e retries; latenza E2E registrata su GS)
    if (!kem_results.empty()) {
        std::ofstream out(kem_csv_out);
        if (!out) {
            std::cerr << "[ERRORE FATALE] Impossibile creare il file CSV KEM: " << kem_csv_out << "\n";
        } else {
            out << "KEM_Algorithm,Success,Ciphertext_B,SharedSecret_B,Total_Handshake_B,Retries\n";
            for (const auto& r : kem_results) {
                out << r.kem_name << ","
                    << (r.ack_received ? 1 : 0) << ","
                    << r.ciphertext_bytes << ","
                    << r.shared_secret_bytes << ","
                    << r.total_handshake_bytes << ","
                    << r.retries << "\n";
            }
            std::cout << "[OK] Salvato CSV KEM in: " << kem_csv_out << "\n";
        }
    }

    // Esportazione CSV Metriche RSA (tempi medi di cifratura e ciphertext inflation)
    if (!rsa_results.empty()) {
        std::ofstream out(rsa_csv_out);
        if (!out) {
            std::cerr << "[ERRORE FATALE] Impossibile creare il file CSV metriche RSA: " << rsa_csv_out << "\n";
        } else {
            out << "Algorithm,Payload_B,Ciphertext_B,Frame_B,Ciphertext_Expansion_B,Ciphertext_Inflation_Ratio,Ciphertext_Inflation_pct,Avg_Encrypt_Time_ms,Min_Encrypt_Time_ms,Max_Encrypt_Time_ms,Samples\n";
            out << std::fixed;
            for (const auto& r : rsa_results) {
                out << r.algo_name << ","
                    << r.payload_bytes << ","
                    << r.ciphertext_bytes << ","
                    << r.frame_bytes << ","
                    << r.ciphertext_expansion_bytes << ","
                    << std::setprecision(4) << r.ciphertext_inflation_ratio << ","
                    << std::setprecision(2) << r.ciphertext_inflation_pct << ","
                    << std::setprecision(4) << r.avg_encrypt_time_ms << ","
                    << std::setprecision(4) << r.min_encrypt_time_ms << ","
                    << std::setprecision(4) << r.max_encrypt_time_ms << ","
                    << r.samples << "\n";
            }
            std::cout << "[OK] Salvato CSV metriche RSA in: " << rsa_csv_out << "\n";
        }
    }

    std::cout << "\n[OK] Campagna completata con successo!\n"
              << "     File generati: " << csv_out << ", " << kem_csv_out << " e " << rsa_csv_out << "\n";
    return 0;
}