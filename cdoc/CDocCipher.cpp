// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "CDocCipher.h"
#include "CDocReader.h"
#include "CDoc2.h"
#include "Crypto.h"
#include "ExclusiveFile.h"
#include "Io.h"
#include "Lock.h"
#include "NetworkBackend.h"
#include "PKCS11Backend.h"
#include "Recipient.h"
#include "Utils.h"
#include "utils/memory.h"
#ifdef _WIN32
#include "WinBackend.h"
#endif

#include <sstream>
#include <map>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>

using namespace std;
using namespace libcdoc;

struct CipherInfo {
    enum Mode {
        ENCRYPT,
        DECRYPT
    };
    /* Current mode (encrypt/decrypt) */
    Mode mode;
    /* Encryption recipients */
    const std::vector<libcdoc::RcptInfo>& enc_rcpts;
    /* Decryption recipient */
    const RcptInfo& dec_rcpt;

    CipherInfo(Mode m, const std::vector<libcdoc::RcptInfo>& enc, const RcptInfo& dec) : mode(m), enc_rcpts(enc), dec_rcpt(dec) {}
    const libcdoc::RcptInfo* getRcpt(unsigned int lock_idx) const {
        if (mode == ENCRYPT) {
            if (lock_idx >= enc_rcpts.size()) return nullptr;
            if (enc_rcpts[lock_idx].lock_idx != lock_idx) return nullptr;
            return &enc_rcpts[lock_idx];
        } else {
            if (dec_rcpt.lock_idx != lock_idx) return nullptr;
            return &dec_rcpt;
        }
    }
};

struct ToolPKCS11 : public libcdoc::PKCS11Backend {
    /* Shared cipher info */
    const CipherInfo& c_info;

    ToolPKCS11(const std::string& library, const CipherInfo& info) : PKCS11Backend(library), c_info(info) {}

    libcdoc::result_t connectToKey(int idx, bool priv) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (!priv) {
            return useSecretKey(long(rcpt->p11.slot), rcpt->secret, rcpt->p11.key_id, rcpt->p11.key_label);
        } else {
            return usePrivateKey(long(rcpt->p11.slot), rcpt->secret, rcpt->p11.key_id, rcpt->p11.key_label);
        }
    }
};

#ifdef _WIN32
struct ToolWin : public libcdoc::WinBackend {
    /* Shared cipher info */
    const CipherInfo& c_info;

    ToolWin(const std::string& provider, const CipherInfo& info) : libcdoc::WinBackend(provider), c_info(info) {}

    result_t connectToKey(int idx, bool priv) {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        return useKey(rcpt->p11.key_label, std::string(rcpt->secret.cbegin(), rcpt->secret.cend()));
    }
};
#endif

struct ToolCrypto : public libcdoc::CryptoBackend {
    /* Shared cipher info */
    const CipherInfo& c_info;

    /* Link to PKCS11 backend if needed */
    std::unique_ptr<libcdoc::PKCS11Backend> p11;
#ifdef _WIN32
    /* Link to NCRYPT backend if needed */
    std::unique_ptr<libcdoc::WinBackend> ncrypt;
#endif

    ToolCrypto(const CipherInfo& info) : c_info(info) {}

    bool connectLibrary(const std::string& library) {
        p11 = std::make_unique<ToolPKCS11>(library, c_info);
        return true;
    }

    bool connectNCrypt() {
#ifdef _WIN32
        ncrypt = std::make_unique<ToolWin>("", c_info);
        return true;
#else
        return false;
#endif
    }

    libcdoc::result_t decryptRSA(std::vector<uint8_t>& dst, const std::vector<uint8_t> &data, bool oaep, unsigned int idx) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (rcpt->isPKCS11()) {
            if (!p11) return libcdoc::CRYPTO_ERROR;
            return p11->decryptRSA(dst, data, oaep, idx);
        }
        if (rcpt->secret.empty()) return libcdoc::CRYPTO_ERROR;
        const uint8_t *p = rcpt->secret.data();

        auto key = make_unique_ptr<EVP_PKEY_free>(d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, rcpt->secret.size()));
        if (!key) return libcdoc::CRYPTO_ERROR;

        // Note: EVP_PKEY_* functions return 1 on success, 0 on a (possibly
        // recoverable) failure such as RSA padding mismatch, and a negative
        // value on fatal errors. Anything other than 1 must be treated as
        // failure - returning 0 as success would leak partial/garbage
        // plaintext and create a Bleichenbacher-style padding oracle for
        // PKCS#1 v1.5 (CDoc1) decryption.

        if (!oaep) {
            // If oaep is false, dst must be pre-allocated to the expected length.
            // This is required to apply the implicit-rejection countermeasure on padding failure.
            if (dst.empty()) {
                LOG_ERROR("ToolCrypto::decryptRSA: dst must be pre-allocated for PKCS#1 v1.5 decryption");
                return libcdoc::CRYPTO_ERROR;
            }
            // Implicit-rejection-aware decrypt. Returns OK on padding success
            // AND on padding failure (with synthetic output). Only fatal errors
            // (e.g. ct size mismatch with modulus) are surfaced as CRYPTO_ERROR.
            return libcdoc::Crypto::decryptRSAv15_implicitReject(dst, key.get(), data, dst.size());
        }

        auto ctx = make_unique_ptr<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(key.get(), nullptr));
        if (!ctx) return libcdoc::CRYPTO_ERROR;

        if (EVP_PKEY_decrypt_init(ctx.get()) != 1)
            return libcdoc::CRYPTO_ERROR;

        if (oaep) {
            if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) != 1 ||
                EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) != 1 ||
                EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) != 1) {
                return libcdoc::CRYPTO_ERROR;
            }
        }

        // First call queries the maximum output size.
        size_t outlen = 0;
        if (EVP_PKEY_decrypt(ctx.get(), nullptr, &outlen, data.data(), data.size()) != 1)
            return libcdoc::CRYPTO_ERROR;

        dst.resize(outlen);
        if (EVP_PKEY_decrypt(ctx.get(), dst.data(), &outlen, data.data(), data.size()) != 1) {
            // Wipe any partial plaintext that may have been written before
            // padding verification failed; it could otherwise be observed by
            // callers and used to mount a padding-oracle attack.
            libcdoc::cleanse(dst);
            dst.clear();
            return libcdoc::CRYPTO_ERROR;
        }
        dst.resize(outlen);

        return libcdoc::OK;
    }

    libcdoc::result_t deriveECDH1(std::vector<uint8_t>& dst, const std::vector<uint8_t> &public_key, unsigned int idx) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        /* This only happens in decryption mode */
        if (rcpt->secret.empty()) return libcdoc::CRYPTO_ERROR;
        const uint8_t *p = rcpt->secret.data();

        auto key = make_unique_ptr<EVP_PKEY_free>(d2i_PrivateKey(EVP_PKEY_EC, nullptr, &p, rcpt->secret.size()));
        if (!key) return libcdoc::CRYPTO_ERROR;

        auto ctx = make_unique_ptr<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(key.get(), nullptr));
        if (!ctx) return libcdoc::CRYPTO_ERROR;

        EVP_PKEY *params_raw = nullptr;
        // EVP functions return 1 on success, 0 or negative on failure; use
        // != 1 (not < 0) so that a 0 return is also treated as an error.
        if ((EVP_PKEY_paramgen_init(ctx.get()) != 1) ||
            (EVP_PKEY_CTX_set_ec_param_enc(ctx.get(), OPENSSL_EC_NAMED_CURVE) != 1) ||
            (EVP_PKEY_paramgen(ctx.get(), &params_raw) != 1))
            return libcdoc::CRYPTO_ERROR;
        auto params = make_unique_ptr<EVP_PKEY_free>(params_raw);

        p = public_key.data();
        auto pubkey = make_unique_ptr<EVP_PKEY_free>(d2i_PublicKey(EVP_PKEY_EC, &params_raw, &p, long(public_key.size())));
        if (!pubkey) return libcdoc::CRYPTO_ERROR;
        // d2i_PublicKey consumed the params reference on success.
        params.release();

        size_t dlen = 0;
        if ((EVP_PKEY_derive_init(ctx.get()) != 1) ||
            (EVP_PKEY_derive_set_peer(ctx.get(), pubkey.get()) != 1) ||
            (EVP_PKEY_derive(ctx.get(), nullptr, &dlen) != 1))
            return libcdoc::CRYPTO_ERROR;

        dst.resize(dlen);
        if (EVP_PKEY_derive(ctx.get(), dst.data(), &dlen) != 1)
            return libcdoc::CRYPTO_ERROR;
        dst.resize(dlen);

        return libcdoc::OK;
    }

    libcdoc::result_t deriveConcatKDF(std::vector<uint8_t>& dst, const std::vector<uint8_t> &publicKey, const std::string &digest,
                        const std::vector<uint8_t> &algorithmID, const std::vector<uint8_t> &partyUInfo, const std::vector<uint8_t> &partyVInfo, unsigned int idx) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (rcpt->isPKCS11()) {
            if (!p11) return libcdoc::CRYPTO_ERROR;
            return p11->deriveConcatKDF(dst, publicKey, digest, algorithmID, partyUInfo, partyVInfo, idx);
        }
        return libcdoc::CryptoBackend::deriveConcatKDF(dst, publicKey, digest, algorithmID, partyUInfo, partyVInfo, idx);
    }

    libcdoc::result_t deriveHMACExtract(std::vector<uint8_t>& dst, const std::vector<uint8_t> &publicKey, const std::vector<uint8_t> &salt, unsigned int idx) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (rcpt->isPKCS11()) {
            if (!p11) return libcdoc::CRYPTO_ERROR;
            return p11->deriveHMACExtract(dst, publicKey, salt, idx);
        }
        return libcdoc::CryptoBackend::deriveHMACExtract(dst, publicKey, salt, idx);
    }

    libcdoc::result_t extractHKDF(std::vector<uint8_t>& kek, const std::vector<uint8_t>& salt, const std::vector<uint8_t>& pw_salt, int32_t kdf_iter, unsigned int idx) override {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (rcpt->isPKCS11()) {
            if (!p11) return libcdoc::CRYPTO_ERROR;
            return p11->extractHKDF(kek, salt, pw_salt, kdf_iter, idx);
        }
        return libcdoc::CryptoBackend::extractHKDF(kek, salt, pw_salt, kdf_iter, idx);
    }

    libcdoc::result_t getSecret(std::vector<uint8_t>& secret, unsigned int idx) override final {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        secret = rcpt->secret;
        return secret.empty() ? INVALID_PARAMS : libcdoc::OK;
    }

    libcdoc::result_t sign(std::vector<uint8_t>& dst, HashAlgorithm algorithm, const std::vector<uint8_t> &digest, int idx) {
        const libcdoc::RcptInfo *rcpt = c_info.getRcpt(idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (rcpt->isPKCS11()) {
            if (!p11) return libcdoc::CRYPTO_ERROR;
            return p11->sign(dst, algorithm, digest, idx);
        }
        return libcdoc::NOT_IMPLEMENTED;
    }
};

struct ToolNetwork : public libcdoc::NetworkBackend {
    ToolCrypto *crypto;

    int rcpt_idx = -1;

    std::map<std::string, std::vector<std::vector<uint8_t>>> certs;

    // When set, the SID/MID authentication session is cached in this file
    // (see authenticateForShares below).
    std::string session_file;

    explicit ToolNetwork(ToolCrypto *_crypto) : crypto(_crypto) {
    }

    // The SID/MID protocol allows reusing the authentication session for
    // up to 24 hours: with a session file configured, a fresh matching
    // session is loaded from it instead of asking the user to confirm a
    // new authentication, and every new session is saved there.
    libcdoc::result_t authenticateForShares(const std::string& url, const std::string& rcpt_id,
        const std::string& phone, SessionData& session) override final {
        if (!session_file.empty()) {
            libcdoc::NetworkBackend::SessionCache cache;
            if (cache.load(session_file, url, rcpt_id, phone)) {
                session = std::move(cache.session);
                LOG_INFO("Using cached SID/MID authentication session {}", session_file);
                return libcdoc::OK;
            }
        }
        libcdoc::result_t rv = NetworkBackend::authenticateForShares(url, rcpt_id, phone, session);
        if (rv == libcdoc::OK && !session_file.empty()) {
            libcdoc::NetworkBackend::SessionCache cache;
            cache.url = url;
            cache.rcpt_id = rcpt_id;
            cache.phone = phone;
            cache.created = (int64_t) time(nullptr);
            cache.session = session;
            if (!cache.save(session_file))
                LOG_WARN("Cannot save SID/MID authentication session to {}", session_file);
        }
        return rv;
    }

    libcdoc::result_t getClientTLSCertificate(std::vector<uint8_t>& dst) override final {
        const RcptInfo *rcpt = crypto->c_info.getRcpt(rcpt_idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (!crypto->p11) {
            LOG_ERROR("Key server authentication needs a PKCS11 key (--library)");
            return libcdoc::CONFIGURATION_ERROR;
        }
        return crypto->p11->getCertificate(dst, long(rcpt->p11.slot), rcpt->secret, rcpt->p11.key_id, rcpt->p11.key_label);
    }

    libcdoc::result_t getPeerTLSCertificates(std::vector<std::vector<uint8_t>> &dst, const std::string& url) override final {
        if (certs.contains(url)) {
            dst = certs.at(url);
        }
        return libcdoc::OK;
    }

    libcdoc::result_t signTLS(std::vector<uint8_t>& dst, libcdoc::CryptoBackend::HashAlgorithm algorithm, const std::vector<uint8_t> &digest) override final {
        const RcptInfo *rcpt = crypto->c_info.getRcpt(rcpt_idx);
        if (!rcpt) return libcdoc::INTERNAL_ERROR;
        if (!crypto->p11) return libcdoc::CONFIGURATION_ERROR;
        return crypto->p11->sign(dst, algorithm, digest, rcpt_idx);
    }

};

int CDocCipher::writer_push(CDocWriter& writer, const vector<Recipient>& rcpts, const vector<string>& files, bool allow_pathnames)
{
    for (const libcdoc::Recipient& rcpt : rcpts) {
        int64_t result = writer.addRecipient(rcpt);
        if (result != libcdoc::OK) return result;
    }
    int64_t result = writer.beginEncryption();
    if (result != libcdoc::OK) return result;
    FileListSource src({}, files, allow_pathnames);
    std::string name;
    int64_t size;
    while ((result = src.next(name, size)) == OK) {
        int result = writer.addFile(name, size);
        if (result != libcdoc::OK) return result;
        while (!src.isEof()) {
            uint8_t b[256];
            int64_t len = src.read(b, 256);
            if (len < 0) {
                LOG_ERROR("IO error: {}", name);
                return int(len);
            }
            int64_t nbytes = writer.writeData(b, len);
            if (nbytes < 0) return (int) nbytes;
        }
    }
    if (result != END_OF_STREAM) return int(result);
    return writer.finishEncryption();
}

#define PUSH true

static bool
fill_recipients_from_rcpt_info(ToolConf& conf, ToolCrypto& crypto, std::vector<libcdoc::Recipient>& rcpts, std::vector<libcdoc::RcptInfo>& recipients)
{
    for (auto idx = 0; idx < recipients.size(); idx++) {
        auto& rcpt = recipients[idx];
        rcpt.lock_idx = int(idx);
        // Generate the labels if needed
        string label;
        if (!conf.gen_label) label = rcpt.label;

        Recipient key;
        if (rcpt.type == RcptInfo::Type::CERT) {
            if (!conf.servers.empty()) {
                key = libcdoc::Recipient::makeCertificate(std::move(label), rcpt.cert, conf.servers[0].ID);
            } else {
                key = libcdoc::Recipient::makeCertificate(std::move(label), rcpt.cert);
            }
        } else if (rcpt.type == RcptInfo::Type::SKEY) {
            key = libcdoc::Recipient::makeSymmetric(std::move(label), 0);
            if (conf.gen_label)
                key.setLabelValue(CDoc2::Label::LABEL, rcpt.label);
            LOG_DBG("Creating symmetric key:");
        } else if (rcpt.type == RcptInfo::Type::PKEY) {
            if (!conf.servers.empty()) {
                key = libcdoc::Recipient::makePublicKey(std::move(label), rcpt.secret, conf.servers[0].ID);
            } else {
                key = libcdoc::Recipient::makePublicKey(std::move(label), rcpt.secret);
            }
            LOG_DBG("Creating public key:");
        } else if (rcpt.type == RcptInfo::Type::P11_SYMMETRIC) {
            key = libcdoc::Recipient::makeSymmetric(std::move(label), 0);
            if (conf.gen_label)
                key.setLabelValue(CDoc2::Label::LABEL, rcpt.label);
        } else if (rcpt.type == RcptInfo::Type::P11_PKI) {
            std::vector<uint8_t> val;
            ToolPKCS11* p11 = dynamic_cast<ToolPKCS11*>(crypto.p11.get());
            int result = p11->getPublicKey(val, long(rcpt.p11.slot), rcpt.secret, rcpt.p11.key_id, rcpt.p11.key_label);
            if (result != libcdoc::OK) {
                LOG_ERROR("No such public key: {}", rcpt.p11.key_label);
                continue;
            }
            LOG_TRACE("Public key: {}", toHex(val));
            if (!conf.servers.empty()) {
                key = libcdoc::Recipient::makePublicKey(std::move(label), val, conf.servers[0].ID);
            } else {
                key = libcdoc::Recipient::makePublicKey(std::move(label), val);
            }
        } else if (rcpt.type == RcptInfo::Type::PASSWORD) {
            LOG_DBG("Creating password key:");
            key = libcdoc::Recipient::makeSymmetric(std::move(label), 600000);
            if (conf.gen_label)
                key.setLabelValue(CDoc2::Label::LABEL, rcpt.label);
#ifdef HAS_KEYSHARES
        } else if (rcpt.type == RcptInfo::Type::SHARE) {
            if (conf.servers.empty()) {
                // S4: a share recipient without --server indexed servers[0]
                // out of bounds.
                LOG_ERROR("Keyshare recipient '{}' requires a share server (--server ID URL)", rcpt.label);
                continue;
            }
            LOG_DBG("Creating keyshare recipient:");
            key = libcdoc::Recipient::makeShare(std::move(label), conf.servers[0].ID, "PNOEE-" + rcpt.id);
#endif
        }

        rcpts.push_back(std::move(key));
    }
    return true;
}

namespace {
struct EncryptionOutput {
    std::filesystem::path path;
    std::ofstream stream;
    bool opened;
    bool complete = false;

    explicit EncryptionOutput(const std::string& name)
        : path(encodeName(name)), stream(path, std::ios::binary), opened(stream.is_open()) {}

    ~EncryptionOutput()
    {
        stream.close();
        if (opened && !complete) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
            if (ec) LOG_ERROR("Cannot remove incomplete container {}: {}", decodeName(path), ec.message());
        }
    }
};
}

int CDocCipher::Encrypt(ToolConf& conf, std::vector<libcdoc::RcptInfo>& recipients)
{
    CipherInfo cipher(CipherInfo::ENCRYPT, recipients, {});

    ToolCrypto crypto(cipher);
    ToolNetwork network(&crypto);
    network.session_file = conf.session_file;
    network.certs = std::move(conf.accept_certs);

    if (!conf.library.empty()) {
        crypto.connectLibrary(conf.library);
    }
    for (const auto& rcpt : recipients) {
        if (rcpt.type == RcptInfo::NCRYPT) {
            crypto.connectNCrypt();
        }
    }

    vector<libcdoc::Recipient> rcpts;
    fill_recipients_from_rcpt_info(conf, crypto, rcpts, recipients);

    if (rcpts.empty()) {
        LOG_ERROR("No key for encryption was found");
        return 1;
    }

    EncryptionOutput output(conf.out);
    if (!output.stream) return OUTPUT_STREAM_ERROR;
    unique_ptr<CDocWriter> writer(CDocWriter::createWriter(conf.cdocVersion, output.stream, &conf, &crypto, &network));
    if (!writer) return WRONG_ARGUMENTS;

    int result;
    bool allow_pathnames = conf.getBoolean(libcdoc::Configuration::ALLOW_PATHNAMES, false);
    if (PUSH) {
        result = writer_push(*writer, rcpts, conf.input_files, allow_pathnames);
    } else {
        libcdoc::FileListSource src({}, conf.input_files, allow_pathnames);
        result = writer->encrypt(src, rcpts);
    }
    if (result != OK) {
        LOG_ERROR("Encryption failed: error {}", result);
        cerr << writer->getLastErrorStr() << endl;
        return result;
    }
    writer.reset();
    output.stream.close();
    if (output.stream.fail()) return OUTPUT_STREAM_ERROR;
    output.complete = true;
    LOG_INFO("File encrypted successfully: {}", conf.out);
    return OK;
}

// --label is the label as written, or the "label" value of a machine-readable one (data:,label=...)
static bool
matchesLabel(const Lock& lock, const std::string& label)
{
    if (lock.label == label) return true;
    auto parsed = Lock::parseLabel(lock.label);
    auto it = parsed.find(std::string(CDoc2::Label::LABEL));
    return it != parsed.end() && it->second == label;
}

int CDocCipher::Decrypt(ToolConf& conf, RcptInfo& recipient)
{
    CipherInfo cipher(CipherInfo::DECRYPT, {}, recipient);

    ToolCrypto crypto(cipher);
    ToolNetwork network(&crypto);
    network.session_file = conf.session_file;
    network.certs = std::move(conf.accept_certs);

    if (!conf.library.empty())
        crypto.connectLibrary(conf.library);

    // The reader applies the configured FILENAME_MODE (default strict):
    // non-conformant containers fail unless the caller asked for --safe or
    // --lenient. The sink below still flattens and repairs every name, so
    // what reaches disk is confined regardless of the mode.
    unique_ptr<CDocReader> rdr(CDocReader::createReader(conf.input_files[0], &conf, &crypto, &network));
    if (!rdr) {
        LOG_ERROR("Cannot create reader (invalid file?)");
        return 1;
    }
    LOG_DBG("Reader created");

    int lock_idx = -1;
    const vector<Lock>& locks = rdr->getLocks();
    if (!recipient.label.empty()) {
        LOG_DBG("Looking for lock by label");
        for (unsigned int i = 0; i < locks.size(); i++) {
            if (matchesLabel(locks[i], recipient.label)) {
                lock_idx = i;
                break;
            }
        }
    } else if (recipient.lock_idx >= 0) {
        if (recipient.lock_idx >= (int)locks.size()) {
            LOG_ERROR("Label index is out of range");
            return 1;
        }
        lock_idx = recipient.lock_idx;
    } else if (crypto.p11) {
        vector<uint8_t> cert_bytes;
        ToolPKCS11* p11 = dynamic_cast<ToolPKCS11*>(crypto.p11.get());
        int64_t result = p11->getCertificate(cert_bytes, long(recipient.p11.slot), recipient.secret, recipient.p11.key_id, recipient.p11.key_label);
        if (result != libcdoc::OK) {
            LOG_ERROR("Certificate reading from SC card failed. Key label: {}", recipient.p11.key_label);
            return 1;
        }
        LOG_DBG("Got certificate from P11 module");
        result = rdr->getLockForCert(cert_bytes);
        if (result < 0) {
            LOG_ERROR("No lock for certificate {}", recipient.p11.key_label);
            return 1;
        }
        lock_idx = (int) result;
    }
    if (lock_idx < 0) {
        LOG_ERROR("Lock not found: {}", recipient.label);
        return 1;
    }
    LOG_INFO("Found matching lock: {}", recipient.label);
    recipient.lock_idx = lock_idx;
    network.rcpt_idx = lock_idx;

    return Decrypt(rdr, lock_idx, conf.out, conf.allow_overwrite);
}

int CDocCipher::Decrypt(const unique_ptr<CDocReader>& rdr, unsigned int lock_idx, const string& base_pathname, bool allow_overwrite)
{
    // N18: the FMK is key material; store it in a SecureTarget (self-cleaning)
    // and explicitly cleanse after the reader has consumed it.
    libcdoc::SecureTarget fmk;
    LOG_DBG("Fetching FMK, idx=", lock_idx);
    int result = rdr->getFMK(fmk.getTarget(), lock_idx);
    LOG_DBG("Got FMK");
    if (result != libcdoc::OK) {
        LOG_ERROR("Error on extracting FMK: {} {}", result, rdr->getLastErrorStr());
        return 1;
    }
    filesystem::path base_path(std::u8string(reinterpret_cast<const char8_t*>(base_pathname.data()), base_pathname.size()));

    /* Do pull */
    result = rdr->beginDecryption(fmk);
    // The reader has consumed the FMK; cleanse it immediately.
    fmk.cleanse();
    if (result != libcdoc::OK) {
        LOG_ERROR("Error while decrypting files: {} {}", result, rdr->getLastErrorStr());
        return 1;
    }
    std::string name;
    int64_t size;
    // Names already extracted in this run (case-folded): a container entry
    // must never silently overwrite an earlier entry.
    std::map<std::string, size_t> seen;
    // Files created during this run: needed for delete-on-abort (spec
    // §5.3.2) and to protect the run's own output from overwriting.
    std::vector<filesystem::path> created;
    auto delete_created = [&created]() {
        for (auto it = created.rbegin(); it != created.rend(); ++it) {
            std::error_code ec;
            filesystem::remove(*it, ec);
        }
        created.clear();
    };
    // Per the CDoc2 standard the payload integrity test result is the main
    // error: every extraction exit runs finishDecryption() (which drains
    // the payload and verifies the AEAD tag) and prefers its status over
    // the local error. Integrity failures and name policy aborts also
    // remove the files written during the run (spec §5.3.2); plain
    // output-side errors keep whatever was extracted. WORKFLOW_ERROR from
    // finishDecryption() means no verdict is available (no active
    // decryption: never began or already finished) and does not mask the
    // local error.
    auto finish_with = [&](libcdoc::result_t local) -> int {
        libcdoc::result_t fr = rdr->finishDecryption();
        if (fr != libcdoc::OK && fr != libcdoc::WORKFLOW_ERROR) {
            delete_created();
            return int(fr);
        }
        if (local == libcdoc::DATA_FORMAT_ERROR) delete_created();
        return int(local);
    };
    result = rdr->nextFile(name, size);
    while (result == libcdoc::OK) {
        LOG_DBG("Got file: {} {}", name, size);

        // Flatten to a repaired basename: directory components are dropped
        // and every hazard is repaired rather than trusted (see
        // Filename-handling-proposal.md §6).
        std::string safeName = libcdoc::repairFilename(libcdoc::baseNameOf(name));
        // Unique output name: rename on in-run clashes and - unless
        // overwriting is explicitly allowed - on collisions with files
        // already on disk. The existence probe honours the filesystem's
        // own case/normalization folding (APFS NFC/NFD, NTFS case).
        std::string uniqueName = libcdoc::uniqueExtractedFilename(
            seen, safeName, base_path, allow_overwrite, created);
        if (uniqueName != safeName)
            LOG_WARN("Renamed clashing entry '{}' -> '{}'", safeName, uniqueName);
        filesystem::path fpath = base_path / filesystem::path(libcdoc::encodeName(uniqueName));

        // Defence in depth: ensure the lexically-resolved target stays
        // under base_path, even if a previously-extracted entry placed a
        // symlink there. All three failures are the same path-confinement
        // gate as the escape rejection below and must route through
        // finish_with(): the payload integrity verdict still has to run
        // (CDOC2 §5.3.2) and the run's output is removed on abort.
        std::error_code ec;
        filesystem::path canonicalBase = filesystem::weakly_canonical(base_path, ec);
        if (ec) {
            LOG_ERROR("Cannot canonicalise base path {}: {}",
                      base_path.string(), ec.message());
            return finish_with(libcdoc::DATA_FORMAT_ERROR);
        }
        filesystem::path canonicalTarget = filesystem::weakly_canonical(fpath, ec);
        if (ec) {
            LOG_ERROR("Cannot canonicalise target path {}: {}",
                      fpath.string(), ec.message());
            return finish_with(libcdoc::DATA_FORMAT_ERROR);
        }
        if (canonicalTarget.parent_path() != canonicalBase) {
            LOG_ERROR("Refusing entry '{}': target {} escapes base {}",
                      name, canonicalTarget.string(), canonicalBase.string());
            return finish_with(libcdoc::DATA_FORMAT_ERROR);
        }

        // Exclusive, no-follow creation (ExclusiveOutputFile: std::ios::noreplace
        // where available, O_CREAT|O_EXCL|O_NOFOLLOW otherwise): the
        // existence probe in uniqueExtractedFilename() and this open are
        // separate operations, and a dangling symlink slips through both
        // filesystem::exists() (it follows links) and weakly_canonical()
        // (an unresolvable leaf is left as-is) and would redirect a plain
        // open outside base_path. The create refuses any existing entry -
        // including symlinks - atomically. When overwriting is explicitly
        // allowed the previous entry is removed first: remove() unlinks a
        // symlink itself (it never follows it), so the replacement file is
        // still created exclusively and the write cannot be redirected.
        if (allow_overwrite) {
            std::error_code rec;
            filesystem::remove(fpath, rec);
        }
        libcdoc::ExclusiveOutputFile ofs;
        // A failure here means the name is occupied after all (race or
        // planted link): fail the whole extraction instead of picking
        // another name.
        if (!ofs.open(fpath)) {
            LOG_ERROR("Cannot exclusively create file {}", fpath.string());
            return finish_with(libcdoc::OUTPUT_STREAM_ERROR);
        }
        created.push_back(fpath);
        int64_t n_copied = 0;
        while (n_copied < size) {
            uint8_t b[4096];
            int64_t n_to_read = min<int64_t>((size - n_copied), 4096);
            int64_t n_read = rdr->readData(b, n_to_read);
            if (n_read < 0) {
                LOG_ERROR("Cannot read {} from container: {}", name, rdr->getLastErrorStr());
                return finish_with(n_read);
            } else if (n_read == 0) {
                break;
            }
            ofs.write((const char *) b, n_read);
            if (ofs.bad()) {
                LOG_ERROR("Cannot write to  {}", fpath.string());
                return finish_with(libcdoc::OUTPUT_STREAM_ERROR);
            }
            n_copied += n_read;
        }
        if (n_copied != size) {
            LOG_ERROR("Cannot extract full {}: {}", name, rdr->getLastErrorStr());
            return finish_with(libcdoc::IO_ERROR);
        }        
        result = rdr->nextFile(name, size);
    }
    if (result != libcdoc::END_OF_STREAM) {
        LOG_ERROR("Error while decrypting files: {} {}", result, rdr->getLastErrorStr());
        return finish_with(result);
    }
    if (int rv = finish_with(libcdoc::OK); rv != 0)
        return rv;
    /*
    FileListConsumer fileWriter(base_pathname);
    result = rdr->decrypt(fmk, &fileWriter);
    if (result != libcdoc::OK) {
        LOG_ERROR("Error on decrypting files: {} {}", result, rdr->getLastErrorStr());
        return 1;
    }
    */
    LOG_INFO("File decrypted successfully");
    return 0;
}

int
CDocCipher::ReEncrypt(ToolConf& conf, RcptInfo& dec_info, std::vector<libcdoc::RcptInfo>& enc_info)
{
    /* First we decrypt FMK, then write recipients */
    CipherInfo cipher(CipherInfo::DECRYPT, enc_info, dec_info);

    ToolCrypto crypto(cipher);
    ToolNetwork network(&crypto);
    network.session_file = conf.session_file;
    network.certs = conf.accept_certs;

    if (!conf.library.empty()) {
        crypto.connectLibrary(conf.library);
    }

    unique_ptr<CDocReader> rdr(CDocReader::createReader(conf.input_files[0], &conf, &crypto, &network));
    if (!rdr) {
        LOG_ERROR("Cannot create reader (invalid file?)");
        return 1;
    }
    LOG_DBG("Reader created");

    const vector<Lock>& locks = rdr->getLocks();

    int lock_idx = -1;
    if (!dec_info.label.empty()) {
        for (unsigned int i = 0; i < locks.size(); i++) {
            if (matchesLabel(locks[i], dec_info.label)) {
                lock_idx = i;
                break;
            }
        }
    } else if (dec_info.lock_idx >= 0) {
        if (dec_info.lock_idx >= locks.size()) {
            LOG_ERROR("Label index is out of range");
            return 1;
        }
        lock_idx = dec_info.lock_idx;
    } else if (crypto.p11) {
        vector<uint8_t> cert_bytes;
        ToolPKCS11* p11 = dynamic_cast<ToolPKCS11*>(crypto.p11.get());
        int64_t result = p11->getCertificate(cert_bytes, long(dec_info.p11.slot), dec_info.secret, dec_info.p11.key_id, dec_info.p11.key_label);
        if (result != libcdoc::OK) {
            LOG_ERROR("Certificate reading from SC card failed. Key label: {}", dec_info.p11.key_label);
            return 1;
        }
        LOG_DBG("Got certificate from P11 module");
        result = rdr->getLockForCert(cert_bytes);
        if (result < 0) {
            LOG_ERROR("No lock for certificate {}", dec_info.p11.key_label);
            return 1;
        }
        lock_idx = (int) result;
    }
    if (lock_idx < 0) {
        LOG_ERROR("Lock not found: {}", dec_info.label);
        return 1;
    }
    dec_info.lock_idx = lock_idx;
    network.rcpt_idx = lock_idx;

    vector<libcdoc::Recipient> rcpts;
    fill_recipients_from_rcpt_info(conf, crypto, rcpts, enc_info);

    if (rcpts.empty()) {
        LOG_ERROR("No key for encryption was found");
        return 1;
    }

    // Payload integrity takes precedence over local errors (CDOC2 §5.3.2):
    // every extraction exit runs finishDecryption() and reports its status
    // as the main error. WORKFLOW_ERROR means no verdict (no active
    // decryption) and
    // does not mask the local error.
    auto finish_with = [&](libcdoc::result_t local) -> int {
        libcdoc::result_t fr = rdr->finishDecryption();
        return int((fr != libcdoc::OK && fr != libcdoc::WORKFLOW_ERROR) ? fr : local);
    };

    unique_ptr<CDocWriter> wrtr(CDocWriter::createWriter(conf.cdocVersion, conf.out, &conf, &crypto, &network));
    if (!wrtr) {
        LOG_ERROR("Cannot create writer");
        return 1;
    }

    // From here on the output file exists (createWriter created/truncated
    // it). Every failure exit must destroy the writer and remove the
    // partial container - an aborted re-encryption must not leave a
    // truncated but valid-looking file behind (the delete-on-abort rule of
    // CDOC2 §5.3.2 applied to the output side, cf. Decrypt).
    auto abort_with = [&](int ret) -> int {
        wrtr.reset();
        // Never remove the input container when the caller passed the same
        // path as the output: its content was already truncated at writer
        // creation, but the file is the user's input.
        if (conf.out == conf.input_files[0]) return ret;
        std::error_code ec;
        if (!filesystem::remove(filesystem::path(libcdoc::encodeName(conf.out)), ec) && ec)
            LOG_WARN("Cannot remove partial output {}: {}", conf.out, ec.message());
        return ret;
    };

    // Begin
    // N18: the FMK is key material; store it in a SecureTarget (self-cleaning)
    // and explicitly cleanse after the reader has consumed it.
    libcdoc::SecureTarget fmk;
    LOG_DBG("Fetching FMK, idx={}", lock_idx);
    int64_t result = rdr->getFMK(fmk.getTarget(), lock_idx);
    LOG_DBG("Got FMK");
    if (result != libcdoc::OK) {
        LOG_ERROR("Error on extracting FMK: {} {}", result, rdr->getLastErrorStr());
        return abort_with(1);
    }
    for (const libcdoc::Recipient& rcpt : rcpts) {
        int64_t result = wrtr->addRecipient(rcpt);
        if (result != libcdoc::OK) {
            LOG_ERROR("Error adding recipient: {} {}", result, wrtr->getLastErrorStr());
            return abort_with(1);
        }
    }

    result = rdr->beginDecryption(fmk);
    // The reader has consumed the FMK; cleanse it immediately.
    fmk.cleanse();
    if (result != libcdoc::OK) {
        LOG_ERROR("Error while decrypting files: {} {}", result, rdr->getLastErrorStr());
        return abort_with(1);
    }

    /* Now switch to encryption */
    cipher.mode = CipherInfo::ENCRYPT;

    result = wrtr->beginEncryption();
    if (result != libcdoc::OK) {
        LOG_ERROR("Error starting encryption: {} {}", result, wrtr->getLastErrorStr());
        // Decryption has already started: route through finish_with() so
        // the payload integrity verdict still runs and takes precedence
        // (CDOC2 §5.3.2).
        return abort_with(finish_with(result));
    }

    std::string name;
    int64_t size;
    result = rdr->nextFile(name, size);
    while (result == libcdoc::OK) {
        LOG_DBG("Got file: {} {}", name, size);
        result = wrtr->addFile(name, size);
        if (result != libcdoc::OK) {
            LOG_ERROR("Error adding file: {} {}", result, wrtr->getLastErrorStr());
            return abort_with(finish_with(result));
        }
        int64_t n_copied = 0;
        while (n_copied < size) {
            uint8_t b[4096];
            int64_t n_to_read = min<int64_t>((size - n_copied), 4096);
            int64_t n_read = rdr->readData(b, n_to_read);
            if (n_read < 0) {
                LOG_ERROR("Cannot read {} from container: {}", name, rdr->getLastErrorStr());
                return abort_with(finish_with(n_read));
            } else if (n_read == 0) {
                break;
            }
            int64_t nbytes = wrtr->writeData(b, n_read);
            if (nbytes < 0) {
                LOG_ERROR("Error writing data: {} {}", result, wrtr->getLastErrorStr());
                return abort_with(finish_with(nbytes));
            }
            n_copied += n_read;
        }
        if (n_copied != size) {
            LOG_ERROR("Cannot extract full {}: {}", name, rdr->getLastErrorStr());
            return abort_with(finish_with(libcdoc::IO_ERROR));
        }
        result = rdr->nextFile(name, size);
    }
    if (result != libcdoc::END_OF_STREAM) {
        LOG_ERROR("Error while decrypting files: {} {}", result, rdr->getLastErrorStr());
        return abort_with(finish_with(result));
    }
    if (int rv = finish_with(libcdoc::OK); rv != 0)
        return abort_with(rv);
    result = wrtr->finishEncryption();
    if (result != libcdoc::OK) {
        LOG_ERROR("Error finalizing encryption: ({}) {}", result, wrtr->getLastErrorStr());
        return abort_with(1);
    }
    return 0;
}

void CDocCipher::Locks(const char* file)
{
    unique_ptr<CDocReader> rdr(CDocReader::createReader(file, nullptr, nullptr, nullptr));
    if (!rdr) {
        LOG_ERROR("{} is not a valid CDoc file", file);
        return;
    }

    restoreFlags rf(cout);
    int lock_id = 1;
    for (const Lock& lock : rdr->getLocks()) {
        map<string, string> parsed_label(Lock::parseLabel(lock.label));
        if (parsed_label.empty()) {
            // Human-readable label
            cout << lock_id << ": " << lock.label << endl;
        } else {
            // Machine generated label
            // Find the longest field
            int maxFieldLength = 0;
            for (map<string, string>::const_reference pair : parsed_label) {
                if (pair.first.size() > maxFieldLength) {
                    maxFieldLength = static_cast<int>(pair.first.size());
                }
            }

            // Output the fields with their values
            cout << lock_id << ":" << lock.label << endl;
            for (map<string, string>::const_reference pair : parsed_label) {
                cout << "  " << setw(maxFieldLength + 1) << left << pair.first << ": " << pair.second << endl;
            }

            cout << endl;
        }

        lock_id++;
    }
}
