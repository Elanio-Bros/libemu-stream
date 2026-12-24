#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/evp.h>
#include <openssl/x509.h>

namespace emustream::crypto {

struct ServerCredentials {
    std::string cert_pem;
    std::string key_pem;
    std::string unique_id;
};

struct PairedClient {
    std::string uuid;
    std::string name;
    std::string cert_pem;
};

std::string hex_encode(const uint8_t* data, size_t len, bool uppercase = false);
std::string hex_encode(const std::vector<uint8_t>& data, bool uppercase = false);
std::string hex_encode(std::string_view data, bool uppercase = false);
std::vector<uint8_t> hex_decode(std::string_view hex);

std::vector<uint8_t> random_bytes(size_t len);
std::string generate_uuid_v4();
std::string generate_hex_id_16();

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
std::array<uint8_t, 32> sha256(std::string_view data);
std::array<uint8_t, 16> gen_pairing_aes_key(const std::array<uint8_t, 16>& salt, std::string_view pin);

bool load_or_generate_credentials(const std::string& state_dir, ServerCredentials& out_creds);
bool load_paired_clients(const std::string& state_dir, std::string& unique_id, std::vector<PairedClient>& out_clients);
bool save_paired_clients(const std::string& state_dir, const std::string& unique_id, const std::vector<PairedClient>& clients);

X509* parse_x509_pem(std::string_view pem);
EVP_PKEY* parse_pkey_pem(std::string_view pem);
std::string x509_to_pem(X509* cert);
std::vector<uint8_t> x509_signature(X509* cert);

std::vector<uint8_t> rsa_sign_sha256(EVP_PKEY* pkey, const uint8_t* data, size_t len);
bool rsa_verify_sha256(X509* cert, const uint8_t* data, size_t len, const uint8_t* sig, size_t sig_len);

bool aes_ecb_encrypt(const uint8_t key[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out);
bool aes_ecb_decrypt(const uint8_t key[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out);

bool aes_cbc_encrypt_pkcs7(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out);

bool aes_gcm_encrypt(const uint8_t key[16], const uint8_t* iv, size_t iv_len,
                     const uint8_t* plaintext, size_t len,
                     uint8_t* out_ciphertext, uint8_t out_tag[16]);

bool aes_gcm_decrypt(const uint8_t key[16], const uint8_t* iv, size_t iv_len,
                     const uint8_t tag[16],
                     const uint8_t* ciphertext, size_t len,
                     std::vector<uint8_t>& out_plaintext);

} // namespace emustream::crypto
