#include "crypto_util.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#include <nlohmann/json.hpp>
#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

namespace fs = std::filesystem;

namespace emustream::crypto {

std::string hex_encode(const uint8_t* data, size_t len, bool uppercase) {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    const char* lut = uppercase ? kUpper : kLower;
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = lut[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = lut[data[i] & 0xF];
    }
    return out;
}

std::string hex_encode(const std::vector<uint8_t>& data, bool uppercase) {
    return hex_encode(data.data(), data.size(), uppercase);
}

std::string hex_encode(std::string_view data, bool uppercase) {
    return hex_encode(reinterpret_cast<const uint8_t*>(data.data()), data.size(), uppercase);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<uint8_t> hex_decode(std::string_view hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            break;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<uint8_t> random_bytes(size_t len) {
    std::vector<uint8_t> buf(len);
    if (len > 0)
        RAND_bytes(buf.data(), static_cast<int>(len));
    return buf;
}

std::string generate_uuid_v4() {
    auto b = random_bytes(16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char buf[40];
    std::snprintf(buf, sizeof(buf),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(buf);
}

std::string generate_hex_id_16() {
    return hex_encode(random_bytes(8), true);
}

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> digest{};
    SHA256(data, len, digest.data());
    return digest;
}

std::array<uint8_t, 32> sha256(std::string_view data) {
    return sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::array<uint8_t, 16> gen_pairing_aes_key(const std::array<uint8_t, 16>& salt, std::string_view pin) {
    std::vector<uint8_t> buf;
    buf.reserve(salt.size() + pin.size());
    buf.insert(buf.end(), salt.begin(), salt.end());
    buf.insert(buf.end(), pin.begin(), pin.end());
    auto h = sha256(buf.data(), buf.size());
    std::array<uint8_t, 16> key{};
    std::memcpy(key.data(), h.data(), 16);
    return key;
}

static bool read_file_str(const fs::path& p, std::string& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f.is_open()) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return !out.empty();
}

static bool write_file_str(const fs::path& p, const std::string& data) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
    return f.good();
}

static bool generate_self_signed(std::string& out_cert_pem, std::string& out_key_pem) {
    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;

    X509* x509 = X509_new();
    if (!x509) {
        EVP_PKEY_free(pkey);
        return false;
    }

    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(x509), 60L * 60L * 24L * 365L * 20L);
    X509_set_pubkey(x509, pkey);

    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("NVIDIA GameStream Client"), -1, -1, 0);
    X509_set_issuer_name(x509, name);

    if (X509_sign(x509, pkey, EVP_sha256()) == 0) {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return false;
    }

    BIO* cert_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(cert_bio, x509);
    char* cert_ptr = nullptr;
    long cert_len = BIO_get_mem_data(cert_bio, &cert_ptr);
    out_cert_pem.assign(cert_ptr, static_cast<size_t>(cert_len));
    BIO_free(cert_bio);

    BIO* key_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    char* key_ptr = nullptr;
    long key_len = BIO_get_mem_data(key_bio, &key_ptr);
    out_key_pem.assign(key_ptr, static_cast<size_t>(key_len));
    BIO_free(key_bio);

    X509_free(x509);
    EVP_PKEY_free(pkey);
    return true;
}

bool load_or_generate_credentials(const std::string& state_dir, ServerCredentials& out_creds) {
    fs::path dir = state_dir.empty() ? fs::path("emu_stream_state") : fs::path(state_dir);
    std::error_code ec;
    fs::create_directories(dir, ec);

    fs::path cert_path = dir / "server.crt";
    fs::path key_path  = dir / "server.key";

    if (!read_file_str(cert_path, out_creds.cert_pem) || !read_file_str(key_path, out_creds.key_pem)) {
        if (!generate_self_signed(out_creds.cert_pem, out_creds.key_pem))
            return false;
        write_file_str(cert_path, out_creds.cert_pem);
        write_file_str(key_path, out_creds.key_pem);
    }

    std::vector<PairedClient> ignored;
    load_paired_clients(state_dir, out_creds.unique_id, ignored);
    if (out_creds.unique_id.empty()) {
        out_creds.unique_id = generate_uuid_v4();
        save_paired_clients(state_dir, out_creds.unique_id, ignored);
    }
    return true;
}

bool load_paired_clients(const std::string& state_dir, std::string& unique_id, std::vector<PairedClient>& out_clients) {
    out_clients.clear();
    fs::path dir = state_dir.empty() ? fs::path("emu_stream_state") : fs::path(state_dir);
    fs::path state_path = dir / "paired_clients.json";
    std::string raw;
    if (!read_file_str(state_path, raw))
        return false;

    try {
        auto j = nlohmann::json::parse(raw);
        if (j.contains("unique_id") && j["unique_id"].is_string())
            unique_id = j["unique_id"].get<std::string>();
        if (j.contains("clients") && j["clients"].is_array()) {
            for (const auto& item : j["clients"]) {
                PairedClient c;
                c.uuid = item.value("uuid", "");
                c.name = item.value("name", "Moonlight");
                c.cert_pem = item.value("cert_pem", "");
                if (!c.cert_pem.empty())
                    out_clients.push_back(std::move(c));
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool save_paired_clients(const std::string& state_dir, const std::string& unique_id, const std::vector<PairedClient>& clients) {
    fs::path dir = state_dir.empty() ? fs::path("emu_stream_state") : fs::path(state_dir);
    fs::path state_path = dir / "paired_clients.json";

    nlohmann::json j;
    j["unique_id"] = unique_id;
    j["clients"] = nlohmann::json::array();
    for (const auto& c : clients) {
        j["clients"].push_back({
            {"uuid", c.uuid},
            {"name", c.name},
            {"cert_pem", c.cert_pem}
        });
    }
    return write_file_str(state_path, j.dump(2));
}

X509* parse_x509_pem(std::string_view pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) return nullptr;
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return cert;
}

EVP_PKEY* parse_pkey_pem(std::string_view pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) return nullptr;
    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return key;
}

std::string x509_to_pem(X509* cert) {
    if (!cert) return {};
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return {};
    PEM_write_bio_X509(bio, cert);
    char* ptr = nullptr;
    long len = BIO_get_mem_data(bio, &ptr);
    std::string out(ptr, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
}

std::vector<uint8_t> x509_signature(X509* cert) {
    if (!cert) return {};
    const ASN1_BIT_STRING* asn1_sig = nullptr;
    X509_get0_signature(&asn1_sig, nullptr, cert);
    if (!asn1_sig || !asn1_sig->data || asn1_sig->length <= 0)
        return {};
    return std::vector<uint8_t>(asn1_sig->data, asn1_sig->data + asn1_sig->length);
}

std::vector<uint8_t> rsa_sign_sha256(EVP_PKEY* pkey, const uint8_t* data, size_t len) {
    if (!pkey) return {};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    std::vector<uint8_t> sig;
    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_DigestSignUpdate(ctx, data, len) == 1) {
        size_t sig_len = 0;
        if (EVP_DigestSignFinal(ctx, nullptr, &sig_len) == 1) {
            sig.resize(sig_len);
            if (EVP_DigestSignFinal(ctx, sig.data(), &sig_len) == 1) {
                sig.resize(sig_len);
            } else {
                sig.clear();
            }
        }
    }
    EVP_MD_CTX_free(ctx);
    return sig;
}

bool rsa_verify_sha256(X509* cert, const uint8_t* data, size_t len, const uint8_t* sig, size_t sig_len) {
    if (!cert) return false;
    EVP_PKEY* pub = X509_get0_pubkey(cert);
    if (!pub) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pub) == 1 &&
               EVP_DigestVerifyUpdate(ctx, data, len) == 1 &&
               EVP_DigestVerifyFinal(ctx, sig, sig_len) == 1);
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool aes_ecb_encrypt(const uint8_t key[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    out.resize(((len + 15) / 16) * 16);
    int out1 = 0, out2 = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key, nullptr) == 1);
    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        ok = (EVP_EncryptUpdate(ctx, out.data(), &out1, in, static_cast<int>(len)) == 1 &&
              EVP_EncryptFinal_ex(ctx, out.data() + out1, &out2) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) out.resize(static_cast<size_t>(out1 + out2));
    return ok;
}

bool aes_ecb_decrypt(const uint8_t key[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    out.resize(((len + 15) / 16) * 16);
    int out1 = 0, out2 = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key, nullptr) == 1);
    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        ok = (EVP_DecryptUpdate(ctx, out.data(), &out1, in, static_cast<int>(len)) == 1 &&
              EVP_DecryptFinal_ex(ctx, out.data() + out1, &out2) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) out.resize(static_cast<size_t>(out1 + out2));
    return ok;
}

bool aes_cbc_encrypt_pkcs7(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len, std::vector<uint8_t>& out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    out.resize(len + 32);
    int out1 = 0, out2 = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key, iv) == 1);
    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx, 1);
        ok = (EVP_EncryptUpdate(ctx, out.data(), &out1, in, static_cast<int>(len)) == 1 &&
              EVP_EncryptFinal_ex(ctx, out.data() + out1, &out2) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) out.resize(static_cast<size_t>(out1 + out2));
    return ok;
}

bool aes_gcm_encrypt(const uint8_t key[16], const uint8_t* iv, size_t iv_len,
                     const uint8_t* plaintext, size_t len,
                     uint8_t* out_ciphertext, uint8_t out_tag[16]) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int out1 = 0, out2 = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv_len), nullptr) == 1 &&
               EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1);
    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        ok = (EVP_EncryptUpdate(ctx, out_ciphertext, &out1, plaintext, static_cast<int>(len)) == 1 &&
              EVP_EncryptFinal_ex(ctx, out_ciphertext + out1, &out2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out_tag) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool aes_gcm_decrypt(const uint8_t key[16], const uint8_t* iv, size_t iv_len,
                     const uint8_t tag[16],
                     const uint8_t* ciphertext, size_t len,
                     std::vector<uint8_t>& out_plaintext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    out_plaintext.resize(len + 16);
    int out1 = 0, out2 = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv_len), nullptr) == 1 &&
               EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1);
    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        ok = (EVP_DecryptUpdate(ctx, out_plaintext.data(), &out1, ciphertext, static_cast<int>(len)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1 &&
              EVP_DecryptFinal_ex(ctx, out_plaintext.data() + out1, &out2) == 1);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok) out_plaintext.resize(static_cast<size_t>(out1 + out2));
    return ok;
}

} // namespace emustream::crypto
