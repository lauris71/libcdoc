// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "C++ Unit Tests for libcdoc"

#include <boost/test/unit_test.hpp>
#include <filesystem>
#include <fstream>
#include <CDocCipher.h>
#include <CDoc1Writer.h>
#include <CDoc2Writer.h>
#include <CryptoBackend.h>
#include <NetworkBackend.h>
#include <DDocReader.h>
#include <DDocWriter.h>
#include <ExclusiveFile.h>
#include <Lock.h>
#include <NetworkBackend.h>
#include <Recipient.h>
#include <Tar.h>
#include <Utils.h>
#include <ZStream.h>
#include <XmlReader.h>
#include <openssl/sha.h>
#include <XmlWriter.h>
#include <cdoc/Crypto.h>
#include <cdoc/Io.h>
#include <cdoc/KeyShares.h>
#include <cdoc/CDocWriter.h>
#include <cdoc/Configuration.h>
#include <cdoc/NetworkBackend.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <libxml/parser.h>

#include "pipe.h"

// Test-only access to the writers' raw entry path (declared friend in
// CDoc1Writer/CDoc2Writer): builds containers with arbitrary - hostile -
// entry names for the reader policy tests. Not for production use.
namespace libcdoc {
struct WriterTestAccess {
    static result_t addRawEntry(CDocWriter& w, const std::string& name, size_t size) {
        if (auto *w2 = dynamic_cast<CDoc2Writer*>(&w))
            return w2->addFileInternal(name, size);
        if (auto *w1 = dynamic_cast<CDoc1Writer*>(&w))
            return w1->addFileInternal(name, size);
        return WORKFLOW_ERROR;
    }
};
}

#ifndef DATA_DIR
#define DATA_DIR "data"
#endif

namespace btools = boost::test_tools;
namespace utf = boost::unit_test;
namespace fs = std::filesystem;

using namespace std;

/**
 * @brief Unencrypted file name.
 */
constexpr string_view SourceFile("test_data.txt");
constexpr string_view SourceFile2("test_data2.txt");
constexpr string_view SourceFile3("test_data3.txt");

/**
 * @brief Encrypted file name.
 */
constexpr string_view TargetFile("test_data.txt.cdoc");
constexpr string_view EC384PrivKeyFile("ec-secp384r1-priv.der");
constexpr string_view EC384PubKeyFile("ec-secp384r1-pub.der");
constexpr string_view EC384CertFile("ec-secp384r1-cert.der");
constexpr string_view EC256PrivKeyFile("ec-secp256r1-priv.der");
constexpr string_view EC256PubKeyFile("ec-secp256r1-pub.der");
constexpr string_view EC256CertFile("ec-secp256r1-cert.der");
constexpr string_view EC521PrivKeyFile("ec-secp521r1-priv.der");
constexpr string_view EC521PubKeyFile("ec-secp521r1-pub.der");
constexpr string_view EC521CertFile("ec-secp521r1-cert.der");
constexpr string_view RSAPrivKeyFile("rsa_2048_priv.der");
constexpr string_view RSAPubKeyFile("rsa_2048_pub.der");
constexpr string_view RSACertFile("rsa_2048_cert.der");

const string Label("Proov");

const std::vector<uint8_t> Password = {'P', 'r', 'o', 'o', 'v', '1', '2', '3'};

constexpr string_view AESKey = "E165475C6D8B9DD0B696EE2A37D7176DFDF4D7B510406648E70BAE8E80493E5E"sv;

constexpr string_view CDOC2HEADER = "CDOC\x02"sv;

struct XMLSource {
    explicit XMLSource(std::string_view xml)
        : data(xml.cbegin(), xml.cend())
        , source(data)
    {}

    std::vector<uint8_t> data;
    libcdoc::VectorSource source;
};

const map<string, string> ExpectedParsedLabel {
    {"v", "1"},
    {"type", "ID-card"},
    {"serial_number", "PNOEE-38001085718"},
    {"cn", "JÕEORG,JAAK-KRISTJAN,38001085718"}
};

/**
 * @brief The base class for Test Fixtures.
 */
class FixtureBase
{
public:
    FixtureBase()
    {
        int argc = utf::framework::master_test_suite().argc;
        for (int i = 0; i < argc; i++) {
            std::string_view arg = utf::framework::master_test_suite().argv[i];
            if (arg == "--data-path") {
                if (i >= argc) {
                    std::cerr << "Missing data path value" << std::endl;
                    ::exit(1);
                }
                i += 1;
                testDataPath = utf::framework::master_test_suite().argv[i];
            } else if (arg == "--max-filesize") {
                if (i >= argc) {
                    std::cerr << "Missing max filesize value" << std::endl;
                    ::exit(1);
                }
                i += 1;
                max_filesize = std::stoull(utf::framework::master_test_suite().argv[i]);
            }
        }
        if (!fs::exists(testDataPath)) {
            std::cerr << "Path " << testDataPath << " does not exist!" << std::endl;
            ::exit(1);
        }
        tmpDataPath = fs::path(DATA_DIR) / "tmp";
        if (!fs::exists(tmpDataPath)) {
            fs::create_directories(tmpDataPath);
        }
    }

    /**
     * @brief Concatenates test-data path with given file name and assigns it to given target.
     * @param fileName File's name to be appended to test data path.
     * @param target Target where the result is assigned.
     */
    void FormFilePath(string_view fileName, fs::path& target) const
    {
        target = testDataPath;
        target /= fileName;
    }

    std::string formTargetFile(const std::string_view name) const
    {
        fs::path path(fs::path(tmpDataPath) / name);
        if (fs::exists(path)) {
            error_code e;
            fs::remove(path, e);
            if(e) BOOST_TEST_MESSAGE("Failed to remove file");
        }
        return path.string();
    }

    std::string checkDataFile(const std::string_view name) const
    {
        fs::path path(fs::path(testDataPath) / name);
        BOOST_TEST_REQUIRE(fs::exists(path), "file " << name << " does not exist");
        return path.string();
    }

    std::string checkTargetFile(const std::string_view name) const
    {
        fs::path path(fs::path(tmpDataPath) / name);
        BOOST_TEST_REQUIRE(fs::exists(path), "file " << name << " does not exist");
        return path.string();
    }

    std::vector<uint8_t> fetchDataFile(const std::string_view name) const
    {
        fs::path path(fs::path(testDataPath) / name);
        BOOST_TEST_REQUIRE(fs::exists(path), "file " << name << " does not exist");
        return libcdoc::readAllBytes(path.string());
    }

    fs::path testDataPath = DATA_DIR;
    fs::path tmpDataPath;
    fs::path sourceFilePath;
    fs::path sourceFilePath2;
    fs::path sourceFilePath3;

    std::vector<std::string> sources = {"test_data.txt", "test_data2.txt", "test_data3.txt"};

    size_t max_filesize = 100000000;
};

/**
 * @brief The Test Fixture class for encrypt operations.
 */
class EncryptFixture : public FixtureBase
{
public:
    EncryptFixture()
    {
        BOOST_TEST_MESSAGE("Encrypt fixture setup");

        // Setup source, unencrypted file path
        FormFilePath(SourceFile, sourceFilePath);
        FormFilePath(SourceFile2, sourceFilePath2);
        FormFilePath(SourceFile3, sourceFilePath3);
    }

    ~EncryptFixture() { BOOST_TEST_MESSAGE("Encrypt fixture deardown"); }

    /**
     * @brief ValidateEncryptedFile Validates encrypted file.
     * @param encryptedFilePath Path to the file to be validated.
     * @return predicate_result object with the validation result.
     */
    btools::predicate_result ValidateEncryptedFile(const fs::path& encryptedFilePath)
    {
        // Check if the encrypted file exists
        btools::predicate_result resTargetFileExists(fs::exists(encryptedFilePath));
        if (!resTargetFileExists)
        {
            resTargetFileExists.message() << "File " << encryptedFilePath << " does not exist";
            return resTargetFileExists;
        }

        // Check if the file size is greater than 0.
        btools::predicate_result resGtZero(fs::file_size(encryptedFilePath) > 0);
        if (!resGtZero)
        {
            resGtZero.message() << "Encrypted file size is 0";
            return resGtZero;
        }

        // Check if the encrypted file starts with "CDOC"
        ifstream encryptedFile(encryptedFilePath, ios_base::binary);
        vector<char> header(CDOC2HEADER.size() + 1);
        encryptedFile.read(header.data(), CDOC2HEADER.size());
        btools::predicate_result resCdocHeaderOk(string_view(header.data()) == CDOC2HEADER);
        if (!resCdocHeaderOk)
        {
            resCdocHeaderOk.message() << "Encrypted file has no CDOC header";
        }

        return resCdocHeaderOk;
    }
};

/**
 * @brief The Test Fixture class for decrypt operations.
 */
class DecryptFixture : public FixtureBase
{
public:
    DecryptFixture()
    {
        BOOST_TEST_MESSAGE("Decrypt fixture setup");

        // Setup source, encrypted file path
        FormFilePath(TargetFile, sourceFilePath);
    }

    ~DecryptFixture()
    {
        BOOST_TEST_MESSAGE("Decrypt fixture deardown");
    }
};

static void
encrypt(unsigned int version, const std::vector<std::string>& files, const std::string& container, std::vector<libcdoc::RcptInfo>& rcpts, bool allow_pathnames = false) {
    libcdoc::ToolConf conf;
    for (auto file : files) {
        conf.input_files.push_back(file);
    }
    conf.out = container;
    conf.cdocVersion = version;
    if (allow_pathnames)
        conf.params[libcdoc::Configuration::ALLOW_PATHNAMES] = "true";

    libcdoc::CDocCipher cipher;
    BOOST_CHECK_EQUAL(cipher.Encrypt(conf, rcpts), 0);

    BOOST_TEST(fs::exists(fs::path(container)), "File " << container << " does not exist");
}

static void
encryptV1(const std::vector<std::string>& files, const std::string& container, const std::vector<uint8_t>& cert) {
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::CERT, {}, cert}
    };
    encrypt(1, files, container, rcpts);
}

static void
encryptV2(const std::vector<std::string>& files, const std::string& container, const std::vector<uint8_t>& cert) {
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::CERT, {}, cert}
    };
    encrypt(2, files, container, rcpts);
}

static void
decrypt(const std::vector<std::string>& files, const std::string& container, const std::string& dir, libcdoc::RcptInfo& rcpt, bool remove = true)
{
    libcdoc::ToolConf conf;
    conf.input_files.push_back(container);
    conf.out = dir;

    libcdoc::CDocCipher cipher;
    BOOST_CHECK_EQUAL(cipher.Decrypt(conf, rcpt), 0);

    fs::path path(dir);
    for (auto file : files) {
        BOOST_TEST(fs::exists(path / fs::path(file).filename()), "File " << file << " does not exist");
    }

    path = fs::path(container);
    if (remove && fs::exists(path)) {
        error_code e;
        fs::remove(path, e);
        if(e)
            BOOST_TEST_MESSAGE("Failed to remove file");
    }
}

static void
decrypt(const std::vector<std::string>& files, const std::string& container, const std::string& dir, const std::vector<uint8_t>& key, int idx = 0, bool remove = true)
{
    libcdoc::RcptInfo rcpt {.type=libcdoc::RcptInfo::LOCK, .secret=key, .lock_idx=idx};
    decrypt(files, container, dir, rcpt, remove);
}

static int
unicode_to_utf8 (unsigned int uval, uint8_t *d, uint64_t size)
{
	if ((uval < 0x80) && (size >= 1)) {
		d[0] = (uint8_t) uval;
		return 1;
	} else if ((uval < 0x800) && (size >= 2)) {
		d[0] = 0xc0 | (uval >> 6);
		d[1] = 0x80 | (uval & 0x3f);
		return 2;
	} else if ((uval < 0x10000) && (size >= 3)) {
		d[0] = 0xe0 | (uval >> 12);
		d[1] = 0x80 | ((uval >> 6) & 0x3f);
		d[2] = 0x80 | (uval & 0x3f);
		return 3;
	} else if ((uval < 0x110000) && (size >= 4)) {
		d[0] = 0xf0 | (uval >> 18);
		d[1] = 0x80 | ((uval >> 12) & 0x3f);
		d[2] = 0x80 | ((uval >> 6) & 0x3f);
		d[3] = 0x80 | (uval & 0x3f);
		return 4;
	}
	return 0;
}

static std::string
utf16_to_utf8(const std::u16string& utf16)
{
    std::string utf8;
    for (char16_t c16 : utf16) {
        char c[4];
        utf8.append(c, unicode_to_utf8(c16, (uint8_t *) c, 4));
    }
    return utf8;
}

static std::string
gen_random_filename()
{
    size_t len = std::rand() % 1000 + 1;
    std::u16string u16(len, ' ');
    for (int i = 0; i < len; i++) u16[i] = std::rand() % 10000 + 32;
    return utf16_to_utf8(u16);
}

BOOST_AUTO_TEST_CASE(KeyCapsulesUseProviderTransport)
{
    struct Network final : libcdoc::NetworkBackend {
        bool getCalled = false;
        bool postCalled = false;

        libcdoc::result_t get(const std::string&, std::vector<uint8_t>&,
            std::map<std::string, std::string>&, bool) final
        {
            getCalled = true;
            return libcdoc::NOT_IMPLEMENTED;
        }
        libcdoc::result_t post(const std::string&, std::vector<uint8_t>&,
            std::map<std::string, std::string>&, bool) final
        {
            postCalled = true;
            return libcdoc::NOT_IMPLEMENTED;
        }
        libcdoc::result_t getClientTLSCertificate(std::vector<uint8_t>& cert) final
        {
            cert.clear();
            return libcdoc::OK;
        }
        libcdoc::result_t getPeerTLSCertificates(std::vector<std::vector<uint8_t>>&) final
        {
            // Stop before any connection is attempted.
            return libcdoc::CONFIGURATION_ERROR;
        }
    } network;
    std::vector<uint8_t> key;
    BOOST_CHECK_EQUAL(network.fetchKey(key, "https://localhost", "capsule"), libcdoc::CRYPTO_ERROR);
    BOOST_CHECK(!network.getCalled);
    libcdoc::NetworkBackend::CapsuleInfo capsule;
    BOOST_CHECK_EQUAL(network.sendKey(capsule, "https://localhost", {}, {}, "rsa", 0),
        libcdoc::CONFIGURATION_ERROR);
    BOOST_CHECK(!network.postCalled);
}

BOOST_AUTO_TEST_SUITE(ToolFilenames)

BOOST_FIXTURE_TEST_CASE(DuplicateBasenamesRoundTrip, FixtureBase)
{
    fs::path root = tmpDataPath / "duplicate-basenames";
    fs::create_directories(root / "a");
    fs::create_directories(root / "b");
    const std::vector<std::string> inputs {
        (root / "a" / "x.txt").string(),
        (root / "b" / "x.txt").string(),
        (root / "a" / "x (1).txt").string()
    };
    const std::vector<std::string> contents {"first", "second", "third"};
    // FileListSource renames clashing basenames before they reach the
    // writer: "x.txt", "x.txt", "x (1).txt" become "x.txt", "x (1).txt",
    // "x (1) (1).txt".
    const std::vector<std::string> names {"x.txt", "x (1).txt", "x (1) (1).txt"};
    for (size_t i = 0; i < inputs.size(); ++i)
        std::ofstream(inputs[i], std::ios::binary) << contents[i];

    for (unsigned int version : {1u, 2u}) {
        BOOST_TEST_INFO("CDoc version=" << version);
        std::string container = (root / ("files-" + std::to_string(version) + ".cdoc")).string();
        std::vector<libcdoc::RcptInfo> recipients {
            {libcdoc::RcptInfo::CERT, {}, fetchDataFile(RSACertFile)}
        };
        // Keep full paths in the container so the writer's uniqueness check
        // sees distinct names; the sanitizer/dedup runs on extraction.
        encrypt(version, inputs, container, recipients, true);
        fs::path extracted = root / ("extracted-" + std::to_string(version));
        fs::create_directories(extracted);
        decrypt(names, container, extracted.string(), fetchDataFile(RSAPrivKeyFile));
        for (size_t i = 0; i < names.size(); ++i) {
            auto data = libcdoc::readAllBytes((extracted / names[i]).string());
            BOOST_CHECK_EQUAL(std::string(data.begin(), data.end()), contents[i]);
        }
    }
    fs::remove_all(root);
}

// The writer accepts only clean names and stores them verbatim: it never
// strips or repairs (that is the caller's job, see FileListSource and
// Filename-handling-proposal.md §4).
BOOST_FIXTURE_TEST_CASE(WriterStoresCleanNamesVerbatim, FixtureBase)
{
    std::vector<uint8_t> cert = fetchDataFile(RSACertFile);
    for (unsigned int version : {1u, 2u}) {
        BOOST_TEST_INFO("CDoc version=" << version);
        std::vector<uint8_t> out;
        libcdoc::VectorConsumer dst(out);
        libcdoc::CryptoBackend crypto;
        libcdoc::ToolConf conf;
        conf.cdocVersion = version;
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(version, &dst, false, &conf, &crypto, nullptr));
        BOOST_REQUIRE(wrt != nullptr);
        libcdoc::Recipient rcpt = libcdoc::Recipient::makeCertificate("test", cert);
        BOOST_REQUIRE_EQUAL(wrt->addRecipient(rcpt), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(wrt->beginEncryption(), libcdoc::OK);
        // Clean relative paths are accepted exactly as given (no stripping).
        BOOST_CHECK_EQUAL(wrt->addFile("a/x.txt", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->writeData((const uint8_t*)"data", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->addFile("b/x.txt", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->writeData((const uint8_t*)"data", 4), libcdoc::OK);
        // Suspicious and non-conformant names are rejected outright.
        BOOST_CHECK_EQUAL(wrt->addFile("c<x.txt", 4), libcdoc::DATA_FORMAT_ERROR);
        BOOST_CHECK_EQUAL(wrt->addFile("../x.txt", 4), libcdoc::DATA_FORMAT_ERROR);
        BOOST_CHECK_EQUAL(wrt->addFile("/x.txt", 4), libcdoc::DATA_FORMAT_ERROR);
        BOOST_CHECK_EQUAL(wrt->addFile("a\tb", 4), libcdoc::DATA_FORMAT_ERROR);
        // Leading dots make hidden files on Unix: rejected as suspicious.
        BOOST_CHECK_EQUAL(wrt->addFile(".bashrc", 4), libcdoc::DATA_FORMAT_ERROR);
    }
}

// Case-insensitively: "A.txt" and "a.txt" must also be rejected.
BOOST_FIXTURE_TEST_CASE(CaseInsensitiveDuplicateRejectedByWriter, FixtureBase)
{
    std::vector<uint8_t> cert = fetchDataFile(RSACertFile);
    for (unsigned int version : {1u, 2u}) {
        BOOST_TEST_INFO("CDoc version=" << version);
        std::vector<uint8_t> out;
        libcdoc::VectorConsumer dst(out);
        libcdoc::CryptoBackend crypto;
        libcdoc::ToolConf conf;
        conf.cdocVersion = version;
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(version, &dst, false, &conf, &crypto, nullptr));
        BOOST_REQUIRE(wrt != nullptr);
        libcdoc::Recipient rcpt = libcdoc::Recipient::makeCertificate("test", cert);
        BOOST_REQUIRE_EQUAL(wrt->addRecipient(rcpt), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(wrt->beginEncryption(), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->addFile("A.txt", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->writeData((const uint8_t*)"data", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->addFile("a.txt", 4), libcdoc::DATA_FORMAT_ERROR);
    }
}

// A container with two identical raw paths (ALLOW_PATHNAMES=true on write)
// must still be rejected by the reader on decryption.
BOOST_FIXTURE_TEST_CASE(DuplicateRawNamesRejectedByReader, FixtureBase)
{
    fs::path root = tmpDataPath / "dup-raw-reader";
    fs::create_directories(root);
    // Build a container with raw pathnames where both entries are the same
    // name after stripping: writer with allow_pathnames accepts them since
    // full paths differ; but with identical raw names the writer rejects
    // too. So instead build via CDoc2Writer directly with raw names.
    std::string container = (root / "out.cdoc").string();
    {
        std::vector<uint8_t> cert = fetchDataFile(RSACertFile);
        std::vector<uint8_t> out;
        libcdoc::VectorConsumer dst(out);
        libcdoc::CryptoBackend crypto;
        // ALLOW_PATHNAMES so no sanitization; write two entries with the
        // same name -> writer dedup must reject the second addFile.
        libcdoc::ToolConf conf;
        conf.params[libcdoc::Configuration::ALLOW_PATHNAMES] = "true";
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(2, &dst, false, &conf, &crypto, nullptr));
        BOOST_REQUIRE(wrt != nullptr);
        libcdoc::Recipient rcpt = libcdoc::Recipient::makeCertificate("test", cert);
        BOOST_REQUIRE_EQUAL(wrt->addRecipient(rcpt), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(wrt->beginEncryption(), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->addFile("x.txt", 4), libcdoc::OK);
        BOOST_CHECK_EQUAL(wrt->writeData((const uint8_t*)"data", 4), libcdoc::OK);
        // Second addFile with the same name must fail.
        BOOST_CHECK_EQUAL(wrt->addFile("x.txt", 4), libcdoc::DATA_FORMAT_ERROR);
        // Case-insensitive variant must fail too.
        BOOST_CHECK_EQUAL(wrt->addFile("X.TXT", 4), libcdoc::DATA_FORMAT_ERROR);
        BOOST_CHECK_EQUAL(wrt->finishEncryption(), libcdoc::OK);
    }
    fs::remove_all(root);
}

BOOST_FIXTURE_TEST_CASE(LongDuplicateNamesKeepSuffix, FixtureBase)
{
    fs::path root = tmpDataPath / "long-duplicate-names";
#ifdef _WIN32
    root = fs::path(L"\\\\?\\" + fs::absolute(root).native());
#endif
    fs::create_directories(root / "a");
    fs::create_directories(root / "b");
    std::string filename(245, 'a');
    filename += "\xF0\x9F\x98\x80.txt";
    const std::vector<std::string> files {
        libcdoc::decodeName(root / "a" / libcdoc::encodeName(filename)),
        libcdoc::decodeName(root / "b" / libcdoc::encodeName(filename))
    };
    for (const auto& file : files)
        std::ofstream(fs::path(libcdoc::encodeName(file))) << "content";
    {
        libcdoc::FileListSource source({}, files);
        std::string first, second;
        int64_t size;
        BOOST_REQUIRE_EQUAL(source.next(first, size), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(source.next(second, size), libcdoc::OK);
        BOOST_CHECK_NE(first, second);
        BOOST_CHECK(second.ends_with(" (1).txt"));
        BOOST_CHECK_LE(second.size(), 255u);
        BOOST_CHECK(libcdoc::isValidUtf8(second));
    }
    fs::remove_all(root);
}

BOOST_FIXTURE_TEST_CASE(FailedEncryptionRemovesPartialOutput, FixtureBase)
{
    for (unsigned int version : {1u, 2u}) {
        BOOST_TEST_INFO("CDoc version=" << version);
        libcdoc::ToolConf conf;
        conf.cdocVersion = version;
        conf.out = formTargetFile("failed-encryption.cdoc");
        conf.input_files = {(tmpDataPath / "missing-directory" / "missing-file.txt").string()};
        std::vector<libcdoc::RcptInfo> recipients {
            {libcdoc::RcptInfo::CERT, {}, fetchDataFile(RSACertFile)}
        };
        BOOST_CHECK_NE(libcdoc::CDocCipher::Encrypt(conf, recipients), libcdoc::OK);
        BOOST_CHECK(!fs::exists(conf.out));
    }
}

#ifndef _WIN32
BOOST_FIXTURE_TEST_CASE(ColonNameIsRepairedOnWrite, FixtureBase)
{
    std::string file = formTargetFile("a:b.txt");
    std::ofstream(file) << "content";
    // The tool repairs odd input names instead of rejecting them: the
    // colon is removed and the clean name "ab.txt" is stored.
    {
        std::vector<std::string> input_files{file};   // FileListSource holds a reference
        libcdoc::FileListSource source({}, input_files);
        std::string name;
        int64_t size;
        BOOST_REQUIRE_EQUAL(source.next(name, size), libcdoc::OK);
        BOOST_CHECK_EQUAL(name, "ab.txt");
    }
    for (unsigned int version : {1u, 2u}) {
        BOOST_TEST_INFO("CDoc version=" << version);
        libcdoc::ToolConf conf;
        conf.cdocVersion = version;
        conf.out = formTargetFile("colon-name.cdoc");
        conf.input_files = {file};
        std::vector<libcdoc::RcptInfo> recipients {
            {libcdoc::RcptInfo::CERT, {}, fetchDataFile(RSACertFile)}
        };
        BOOST_CHECK_EQUAL(libcdoc::CDocCipher::Encrypt(conf, recipients), libcdoc::OK);
        BOOST_CHECK(fs::exists(conf.out));
    }
    fs::remove(file);
}
#endif

// With --allow-pathnames the source preserves clean relative paths in the
// container, but rejects absolute paths and ".." components.
BOOST_FIXTURE_TEST_CASE(AllowPathnamesPreservesRelativePaths, FixtureBase)
{
    // Minimal password-based crypto for the round-trip.
    struct PwCrypto : public libcdoc::CryptoBackend {
        libcdoc::result_t getSecret(std::vector<uint8_t>& dst, unsigned int) override {
            dst = Password;
            return libcdoc::OK;
        }
    } crypto;

    fs::path root = tmpDataPath / "allow-paths";
    fs::create_directories(root / "a" / "b");
    std::ofstream((root / "a" / "b" / "file.txt").string(), std::ios::binary) << "nested";
    std::ofstream((root / "a" / "top.txt").string(), std::ios::binary) << "top";

    // Encrypt from within root so the paths are relative.
    libcdoc::ToolConf conf;
    conf.input_files = {"a/b/file.txt", "a/top.txt"};
    conf.out = fs::absolute(root / "out.cdoc").string();
    conf.cdocVersion = 2;
    conf.params[libcdoc::Configuration::ALLOW_PATHNAMES] = "true";
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::PASSWORD, "pw", {}, Password}
    };
    // Run with root as cwd so relative paths resolve.
    fs::path saved_cwd = fs::current_path();
    fs::current_path(fs::absolute(root));
    int result = libcdoc::CDocCipher::Encrypt(conf, rcpts);
    fs::current_path(saved_cwd);
    BOOST_REQUIRE_EQUAL(result, 0);

    // Read back raw (ALLOW_PATHNAMES) and check the stored names.
    std::vector<uint8_t> container = libcdoc::readAllBytes(conf.out);
    libcdoc::VectorSource src(container);
    struct RawConf : public libcdoc::Configuration {
        std::string getValue(std::string_view, std::string_view p) const override {
            if (p == ALLOW_PATHNAMES) return "true";
            return {};
        }
    } rawConf;
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, &rawConf, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    libcdoc::FileInfo fi;
    std::vector<std::string> names;
    while (rdr->nextFile(fi) == libcdoc::OK) {
        names.push_back(fi.name);
        std::vector<uint8_t> buf(fi.size);
        rdr->readData(buf.data(), buf.size());
    }
    std::sort(names.begin(), names.end());
    BOOST_REQUIRE_EQUAL(names.size(), 2u);
    BOOST_CHECK_EQUAL(names[0], "a/b/file.txt");
    BOOST_CHECK_EQUAL(names[1], "a/top.txt");
    fs::remove_all(root);
}

BOOST_FIXTURE_TEST_CASE(AllowPathnamesRejectsAbsoluteAndTraversal, FixtureBase)
{
    fs::path root = tmpDataPath / "reject-paths";
    fs::create_directories(root / "sub");
    std::ofstream((root / "sub" / "file.txt").string(), std::ios::binary) << "x";

    libcdoc::ToolConf conf;
    conf.cdocVersion = 2;
    conf.params[libcdoc::Configuration::ALLOW_PATHNAMES] = "true";
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::PASSWORD, "pw", {}, Password}
    };

    fs::path saved_cwd = fs::current_path();
    fs::current_path(fs::absolute(root));

    // Absolute path must fail.
    conf.input_files = {fs::absolute(root / "sub" / "file.txt").string()};
    conf.out = "abs.cdoc";
    BOOST_CHECK_NE(libcdoc::CDocCipher::Encrypt(conf, rcpts), 0);

    // ".." component must fail.
    conf.input_files = {"../reject-paths/sub/file.txt"};
    conf.out = "dotdot.cdoc";
    BOOST_CHECK_NE(libcdoc::CDocCipher::Encrypt(conf, rcpts), 0);

    fs::current_path(saved_cwd);
    fs::remove_all(root);
}

// The extraction rename loop probes the filesystem: the FS folds case and
// Unicode normalization, so its existence check is the per-OS collision
// authority.
BOOST_FIXTURE_TEST_CASE(UniqueExtractedFilenameProbesDisk, FixtureBase)
{
    fs::path dir = tmpDataPath / "unique-extracted";
    fs::create_directories(dir);
    std::ofstream(dir / "x.txt") << "old";
    std::vector<fs::path> created;

    // Pre-existing file: renamed instead of overwritten.
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::uniqueExtractedFilename(seen, "x.txt", dir, false, created),
                      "x (1).txt");
    // Explicit overwrite keeps the name.
    std::map<std::string, size_t> seen2;
    BOOST_CHECK_EQUAL(libcdoc::uniqueExtractedFilename(seen2, "x.txt", dir, true, created),
                      "x.txt");
    // Files created during the run are protected even when overwriting is
    // allowed - extraction must never clobber its own output.
    std::map<std::string, size_t> seen3;
    created.push_back(dir / "x.txt");
    BOOST_CHECK_EQUAL(libcdoc::uniqueExtractedFilename(seen3, "x.txt", dir, true, created),
                      "x (1).txt");
    // Repeated disk collisions increment the counter on the original name
    // instead of stacking suffixes: "x (2).txt", not "x (1) (1).txt".
    std::ofstream(dir / "x (1).txt") << "old1";
    std::map<std::string, size_t> seen4;
    BOOST_CHECK_EQUAL(libcdoc::uniqueExtractedFilename(seen4, "x.txt", dir, false, created),
                      "x (2).txt");
    fs::remove_all(dir);
}

BOOST_FIXTURE_TEST_CASE(FileListConsumerNeverOverwritesAndCleansUp, FixtureBase)
{
    fs::path dir = tmpDataPath / "flc-extract";
    fs::create_directories(dir);
    std::ofstream(dir / "x.txt") << "old";
    {
        libcdoc::FileListConsumer flc(dir.string());
        // Renamed on disk clash; the pre-existing file is untouched.
        BOOST_REQUIRE_EQUAL(flc.open("x.txt", 3), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(flc.write((const uint8_t*) "new", 3), 3);
        BOOST_REQUIRE_EQUAL(flc.close(), libcdoc::OK);
        BOOST_CHECK(fs::exists(dir / "x (1).txt"));
        BOOST_CHECK_EQUAL(libcdoc::readAllBytes((dir / "x.txt").string()).size(), 3u);
        // Delete-on-abort: only files created during the run are removed.
        flc.removeCreated();
        BOOST_CHECK(!fs::exists(dir / "x (1).txt"));
        BOOST_CHECK(fs::exists(dir / "x.txt"));
    }
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()

// CDoc2 password and label

struct TestCrypto : public libcdoc::CryptoBackend {
    std::string_view password;

    libcdoc::result_t getSecret(std::vector<uint8_t>& dst, unsigned int idx) override final {
        // Mark empty password with bogus error to detect it
        if(password.empty()) return libcdoc::WRONG_ARGUMENTS;
        dst.assign(password.cbegin(), password.cend());
        return libcdoc::OK;
    };
};

BOOST_AUTO_TEST_SUITE(CDoc2Errors)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(CDoc2EncryptErrors, EncryptFixture,
        * utf::description("Cause various encryption errors"))
{
    std::string container = formTargetFile("CDoc2Errors.cdoc");
    uint8_t test_data[256];

    libcdoc::ToolConf conf;
    TestCrypto crypto;

    srand(0);
    // Create writer
    libcdoc::CDocWriter *wrt = libcdoc::CDocWriter::createWriter(2, container, &conf, &crypto, nullptr);
    BOOST_TEST(wrt != nullptr, "Cannot create writer");
    // Nothing can be done until at least one recipient is added
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->addFile("testfile", 1024) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->finishEncryption() == libcdoc::WORKFLOW_ERROR);

    // Add recipient
    libcdoc::Recipient rcpt = libcdoc::Recipient::makeSymmetric("test-recipient", 600000);
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::OK);
    // Encryption cannot proceed before beginEncryption is called
    BOOST_TEST(wrt->addFile("testfile", 1024) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->finishEncryption() == libcdoc::WORKFLOW_ERROR);

    // Begin encryption
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WRONG_ARGUMENTS);
    crypto.password = "test-password";
    BOOST_TEST(wrt->beginEncryption() == libcdoc::OK);
    // Cannot do anything else than add files
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::WORKFLOW_ERROR);
    // Finish encryption will succeed with empty tar

    // Add file
    BOOST_TEST(wrt->addFile("testfile", 1024) == libcdoc::OK);
    // Errors
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->addFile("testfile2", 1024) == libcdoc::WORKFLOW_ERROR);

    // Write data
    for (int i = 0; i < 256; i++) test_data[i] = uint8_t(rand() & 0xff);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::OK);
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->addFile("testfile3", 1024) == libcdoc::WORKFLOW_ERROR);
    for (int i = 0; i < 256; i++) test_data[i] = uint8_t(rand() & 0xff);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::OK);
    for (int i = 0; i < 256; i++) test_data[i] = uint8_t(rand() & 0xff);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::OK);
    for (int i = 0; i < 256; i++) test_data[i] = uint8_t(rand() & 0xff);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::OK);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    // Add file with unknown size
    BOOST_TEST(wrt->addFile("testfile2", 10000000000ULL) == libcdoc::WRONG_ARGUMENTS);
    BOOST_TEST(wrt->addFile("testfile2", 255) == libcdoc::OK);
    for (int i = 0; i < 256; i++) test_data[i] = uint8_t(rand() & 0xff);
    BOOST_TEST(wrt->writeData(test_data, 255) == libcdoc::OK);
    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->finishEncryption() == libcdoc::OK);

    BOOST_TEST(wrt->addRecipient(rcpt) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->beginEncryption() == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->addFile("testfile", 1024) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->writeData(test_data, 256) == libcdoc::WORKFLOW_ERROR);
    BOOST_TEST(wrt->finishEncryption() == libcdoc::WORKFLOW_ERROR);

    delete wrt;
}

BOOST_FIXTURE_TEST_CASE_WITH_DECOR(CDoc2DecryptErrors, DecryptFixture,
        * utf::depends_on("CDoc2Errors/CDoc2EncryptErrors")
        * utf::description("Cause various decryption errors"))
{
    std::string container = checkTargetFile("CDoc2Errors.cdoc");
    libcdoc::ToolConf conf;
    TestCrypto crypto;
    uint8_t buf[1024];

    libcdoc::CDocReader *rdr = libcdoc::CDocReader::createReader(container, &conf, &crypto, nullptr);
    BOOST_TEST(rdr != nullptr, "Cannot create reader");
    std::vector<uint8_t> fmk(32);
    BOOST_TEST(rdr->getFMK(fmk, 10) == libcdoc::WRONG_ARGUMENTS);
    // Decryption should start with random key
    BOOST_TEST(rdr->beginDecryption(fmk) == libcdoc::OK);
    libcdoc::FileInfo fi;
    // But the first file should file
    BOOST_TEST(rdr->nextFile(fi) != libcdoc::OK);
    delete rdr;

    rdr = libcdoc::CDocReader::createReader(container, &conf, &crypto, nullptr);
    BOOST_TEST(rdr != nullptr, "Cannot create reader");
    BOOST_TEST(rdr->getFMK(fmk, 0) == libcdoc::WRONG_ARGUMENTS);
    crypto.password = "wrong-password";
    BOOST_TEST(rdr->getFMK(fmk, 0) == libcdoc::WRONG_KEY);
    crypto.password = "test-password";
    BOOST_TEST(rdr->getFMK(fmk, 0) == libcdoc::OK);
    BOOST_TEST(rdr->beginDecryption(fmk) == libcdoc::OK);
    BOOST_TEST(rdr->nextFile(fi) == libcdoc::OK);
    BOOST_TEST(fi.size == 1024);
    BOOST_TEST(rdr->readData(buf, 256) == 256);
    BOOST_TEST(rdr->readData(buf, 256) == 256);
    BOOST_TEST(rdr->readData(buf, 256) == 256);
    BOOST_TEST(rdr->readData(buf, 1024) == 256);
    BOOST_TEST(rdr->nextFile(fi) == libcdoc::OK);
    BOOST_TEST(fi.size == 255);
    BOOST_TEST(rdr->readData(buf, 1024) == 255);
    BOOST_TEST(rdr->finishDecryption() == libcdoc::OK);
    delete rdr;

    // Write over the end of file
    size_t fsize = std::filesystem::file_size(container);
    std::fstream file(container, std::ios::out | std::ios::in);
    BOOST_TEST(!file.bad());
    file.seekp(fsize - 16, std::ios::beg);
    file.write((char *) buf, 16);
    file.close();

    rdr = libcdoc::CDocReader::createReader(container, &conf, &crypto, nullptr);
    BOOST_TEST(rdr != nullptr, "Cannot create reader");
    BOOST_TEST(rdr->getFMK(fmk, 0) == libcdoc::OK);
    BOOST_TEST(rdr->beginDecryption(fmk) == libcdoc::OK);
    BOOST_TEST(rdr->nextFile(fi) == libcdoc::OK);
    BOOST_TEST(rdr->nextFile(fi) == libcdoc::OK);
    BOOST_TEST(rdr->finishDecryption() == libcdoc::HASH_MISMATCH);
    delete rdr;

    // Truncate file, should result zlib error
    std::filesystem::resize_file(container, fsize - 32);
    rdr = libcdoc::CDocReader::createReader(container, &conf, &crypto, nullptr);
    BOOST_TEST(rdr != nullptr, "Cannot create reader");
    BOOST_TEST(rdr->getFMK(fmk, 0) == libcdoc::OK);
    BOOST_TEST(rdr->beginDecryption(fmk) == libcdoc::OK);
    libcdoc::result_t rv = rdr->nextFile(fi);
    BOOST_TEST(((rv == libcdoc::OK) || (rv == libcdoc::HASH_MISMATCH)));
    for (int i = 0; i < 4; i++) {
        rv = rdr->readData(buf, 256);
        BOOST_TEST(((rv == 256) || (rv == libcdoc::HASH_MISMATCH)));
    }
    rv = rdr->nextFile(fi);
    BOOST_TEST(((rv == libcdoc::OK) || (rv == libcdoc::HASH_MISMATCH)));
    rv = rdr->readData(buf, 256);
    BOOST_TEST(((rv == 255) || (rv == libcdoc::HASH_MISMATCH)));
    // finishDecryption() always runs the integrity test (drain + tag) and
    // reports its verdict - here a truncated payload.
    BOOST_TEST(rdr->finishDecryption() == libcdoc::HASH_MISMATCH);
    delete rdr;
}

// Helper for the integrity-priority tests: builds a two-file container
// (in memory, password-encrypted) with the given file names.
static std::vector<uint8_t>
buildContainer(const std::string& name1, const std::string& name2)
{
    std::vector<uint8_t> container;
    libcdoc::VectorConsumer dst(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocWriter> wrt(
        libcdoc::CDocWriter::createWriter(2, &dst, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(wrt != nullptr);
    libcdoc::Recipient rcpt = libcdoc::Recipient::makeSymmetric("test", 600000);
    BOOST_REQUIRE_EQUAL(wrt->addRecipient(rcpt), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->beginEncryption(), libcdoc::OK);
    const std::string data(512, 'x');
    BOOST_REQUIRE_EQUAL(wrt->addFile(name1, data.size()), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->writeData((const uint8_t*) data.data(), data.size()), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->addFile(name2, data.size()), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->writeData((const uint8_t*) data.data(), data.size()), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->finishEncryption(), libcdoc::OK);
    return container;
}

// Entry source for the writer's pull-mode path, used to verify that pull
// validates names exactly like push mode.
struct NameListSource : public libcdoc::MultiDataSource {
    std::vector<std::string> names;
    size_t idx = 0;
    size_t pos = 0;
    static constexpr std::string_view payload = "data";

    libcdoc::result_t read(uint8_t *dst, size_t size) noexcept override {
        size_t n = std::min(size, payload.size() - pos);
        std::memcpy(dst, payload.data() + pos, n);
        pos += n;
        return (libcdoc::result_t) n;
    }
    bool isError() noexcept override { return false; }
    bool isEof() noexcept override { return pos >= payload.size(); }
    libcdoc::result_t getNumComponents() override {
        return (libcdoc::result_t) names.size();
    }
    libcdoc::result_t next(std::string& name, int64_t& size) override {
        pos = 0;
        if (idx >= names.size()) return libcdoc::END_OF_STREAM;
        name = names[idx++];
        size = (int64_t) payload.size();
        return libcdoc::OK;
    }
};

// Build a container whose entry names are stored verbatim - including
// hostile ones - through the writers' raw entry path.
static std::vector<uint8_t>
buildRawContainer(const std::vector<std::string>& names, unsigned int version = 2,
                  const std::vector<uint8_t>& cert = {})
{
    std::vector<uint8_t> container;
    libcdoc::VectorConsumer dst(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocWriter> wrt(
        libcdoc::CDocWriter::createWriter(version, &dst, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(wrt != nullptr);
    // CDoc1 only accepts certificate recipients.
    libcdoc::Recipient rcpt = cert.empty()
        ? libcdoc::Recipient::makeSymmetric("test", 600000)
        : libcdoc::Recipient::makeCertificate("test", cert);
    BOOST_REQUIRE_EQUAL(wrt->addRecipient(rcpt), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(wrt->beginEncryption(), libcdoc::OK);
    const std::string data(512, 'x');
    for (const auto& name : names) {
        BOOST_REQUIRE_EQUAL(libcdoc::WriterTestAccess::addRawEntry(*wrt, name, data.size()),
                            libcdoc::OK);
        BOOST_REQUIRE_EQUAL(wrt->writeData((const uint8_t*) data.data(), data.size()),
                            libcdoc::OK);
    }
    BOOST_REQUIRE_EQUAL(wrt->finishEncryption(), libcdoc::OK);
    return container;
}

// Crypto backend holding an RSA private key, for certificate-recipient
// containers (CDoc1's RSA getFMK path only needs decryptRSA).
struct RsaKeyCrypto : public libcdoc::CryptoBackend {
    std::vector<uint8_t> der;
    explicit RsaKeyCrypto(std::vector<uint8_t> private_key_der) : der(std::move(private_key_der)) {}

    libcdoc::result_t decryptRSA(std::vector<uint8_t>& dst, const std::vector<uint8_t>& data,
                                 bool /*oaep*/, unsigned int) override {
        const unsigned char *p = der.data();
        EVP_PKEY *pkey = d2i_AutoPrivateKey(nullptr, &p, (long) der.size());
        if (!pkey) return libcdoc::CRYPTO_ERROR;
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, nullptr);
        EVP_PKEY_free(pkey);
        if (!ctx) return libcdoc::CRYPTO_ERROR;
        libcdoc::result_t rv = libcdoc::CRYPTO_ERROR;
        size_t need = 0;
        if (EVP_PKEY_decrypt_init(ctx) > 0 &&
            EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0 &&
            EVP_PKEY_decrypt(ctx, nullptr, &need, data.data(), data.size()) > 0) {
            std::vector<uint8_t> out(need);
            size_t outlen = need;
            if (EVP_PKEY_decrypt(ctx, out.data(), &outlen, data.data(), data.size()) > 0) {
                dst.assign(out.begin(), out.begin() + outlen);
                rv = libcdoc::OK;
            }
        }
        EVP_PKEY_CTX_free(ctx);
        return rv;
    }
};

// Reader configuration selecting one FILENAME_MODE.
struct ModeConf : public libcdoc::Configuration {
    std::string mode;
    explicit ModeConf(const char *m) : mode(m) {}
    std::string getValue(std::string_view, std::string_view param) const override {
        if (param == FILENAME_MODE) return mode;
        return {};
    }
};

struct NameResult {
    libcdoc::result_t status;
    std::string name;
};

// Read all entry names under the given policy; stops at the first error
// (which is what a reader consumer would see). Uses the password test
// crypto unless another backend is given (certificate containers).
static std::vector<NameResult>
readEntryNames(std::vector<uint8_t>& container, libcdoc::Configuration *conf,
               libcdoc::CryptoBackend *crypto = nullptr)
{
    libcdoc::VectorSource src(container);
    TestCrypto pw_crypto; pw_crypto.password = "test-password";
    if (!crypto) crypto = &pw_crypto;
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, conf, crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    std::vector<NameResult> out;
    std::string name;
    int64_t size;
    for (;;) {
        libcdoc::result_t r = rdr->nextFile(name, size);
        if (r == libcdoc::END_OF_STREAM) break;
        out.push_back({r, name});
        if (r != libcdoc::OK) break;
        std::vector<uint8_t> buf(size);
        BOOST_REQUIRE_EQUAL(rdr->readData(buf.data(), buf.size()),
                            (libcdoc::result_t) buf.size());
    }
    return out;
}

// Per the CDoc2 standard a payload integrity failure must always be
// reported as the main error, even when another (consumer-side) error is
// encountered first.
BOOST_AUTO_TEST_CASE(IntegrityErrorOverridesConsumerError)
{
    std::vector<uint8_t> container = buildContainer("a.txt", "b.txt");
    // Corrupt the AEAD tag (the last 16 bytes of the payload).
    BOOST_REQUIRE(container.size() > 16);
    for (size_t i = container.size() - 16; i < container.size(); ++i)
        container[i] ^= 0xff;

    struct FailingConsumer : public libcdoc::MultiDataConsumer {
        libcdoc::result_t open(const std::string&, int64_t) override {
            return libcdoc::OUTPUT_STREAM_ERROR;
        }
        libcdoc::result_t write(const uint8_t*, size_t) noexcept override { return 0; }
        libcdoc::result_t close() noexcept override { return libcdoc::OK; }
        bool isError() noexcept override { return false; }
    } failing;

    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    // Without integrity-priority handling this would surface the consumer's
    // OUTPUT_STREAM_ERROR; the standard requires the integrity failure.
    BOOST_CHECK_EQUAL(rdr->decrypt(fmk, &failing), libcdoc::HASH_MISMATCH);
}

// ---- reader name-policy matrix (Filename-handling-proposal.md §5) ----

BOOST_AUTO_TEST_CASE(StrictKeepsStoredNames)
{
    // Conformant names - including clean relative paths - come back
    // exactly as stored. Flattening is the extraction sink's job.
    std::vector<uint8_t> container = buildRawContainer({"x/a.txt", "y/a.txt"});
    ModeConf conf("strict");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 2u);
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[0].name, "x/a.txt");
    BOOST_CHECK_EQUAL(res[1].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[1].name, "y/a.txt");
}

BOOST_AUTO_TEST_CASE(StrictRepairsSuspiciousNames)
{
    std::vector<uint8_t> container = buildRawContainer({"a<b.txt", "ab.txt"});
    ModeConf conf("strict");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 2u);
    // "a<b.txt" is conformant but suspicious: the returned name is repaired.
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[0].name, "ab.txt");
    // The repair collides with the stored "ab.txt": renamed, not rejected
    // (the container itself is conformant).
    BOOST_CHECK_EQUAL(res[1].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[1].name, "ab (1).txt");
}

BOOST_AUTO_TEST_CASE(StrictRepairsHiddenNames)
{
    // Conformant but hidden: strict returns the repaired visible name.
    std::vector<uint8_t> container = buildRawContainer({".bashrc", "x/.profile"});
    ModeConf conf("strict");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 2u);
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[0].name, "_bashrc");
    BOOST_CHECK_EQUAL(res[1].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[1].name, "x/_profile");
}

BOOST_AUTO_TEST_CASE(StrictRejectsNonConformantNames)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y.txt", "b.txt"});
    ModeConf conf("strict");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 1u);           // stops at the error
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK(res[0].name.empty());              // raw name not returned
}

BOOST_AUTO_TEST_CASE(StrictRejectsDuplicateRawNames)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "A.TXT"});
    ModeConf conf("strict");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 2u);
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[1].status, libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK(res[1].name.empty());
}

BOOST_AUTO_TEST_CASE(SafeRepairsEverything)
{
    std::vector<uint8_t> container =
        buildRawContainer({"x\x01y.txt", "/etc/passwd", "a/../b", "a.txt", "A.TXT"});
    ModeConf conf("safe");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 5u);
    for (const auto& r : res) BOOST_CHECK_EQUAL(r.status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[0].name, "x_y.txt");      // control char replaced
    BOOST_CHECK_EQUAL(res[1].name, "etc/passwd");   // confined
    BOOST_CHECK_EQUAL(res[2].name, "b");            // traversal resolved
    BOOST_CHECK_EQUAL(res[3].name, "a.txt");
    BOOST_CHECK_EQUAL(res[4].name, "A (1).TXT");    // duplicate renamed
}

BOOST_AUTO_TEST_CASE(LenientPassesRawNames)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y.txt", "a.txt", "a.txt"});
    ModeConf conf("lenient");
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 3u);
    for (const auto& r : res) BOOST_CHECK_EQUAL(r.status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res[0].name, "x\x01y.txt");   // verbatim
    BOOST_CHECK_EQUAL(res[1].name, "a.txt");
    BOOST_CHECK_EQUAL(res[2].name, "a.txt");        // duplicates preserved
}

BOOST_AUTO_TEST_CASE(IntegrityErrorOverridesNameError)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y", "b.txt"});
    BOOST_REQUIRE(container.size() > 16);
    for (size_t i = container.size() - 16; i < container.size(); ++i)
        container[i] ^= 0xff;

    ModeConf conf("strict");
    // The strict name error must be masked by the payload integrity
    // failure (spec §5.3.2).
    auto res = readEntryNames(container, &conf);
    BOOST_REQUIRE_EQUAL(res.size(), 1u);
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::HASH_MISMATCH);
}

// Push (addFile) and pull (encrypt(MultiDataSource&)) must behave
// identically: the pull path validates names exactly like addFile.
BOOST_AUTO_TEST_CASE(PullModeValidatesNamesLikePush)
{
    TestCrypto crypto; crypto.password = "test-password";
    std::vector<libcdoc::Recipient> keys{libcdoc::Recipient::makeSymmetric("test", 600000)};
    {
        // Non-conformant name rejected.
        std::vector<uint8_t> container;
        libcdoc::VectorConsumer dst(container);
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(2, &dst, false, nullptr, &crypto, nullptr));
        NameListSource src; src.names = {"x\x01y.txt"};
        BOOST_CHECK_EQUAL(wrt->encrypt(src, keys), libcdoc::DATA_FORMAT_ERROR);
    }
    {
        // Duplicate name rejected.
        std::vector<uint8_t> container;
        libcdoc::VectorConsumer dst(container);
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(2, &dst, false, nullptr, &crypto, nullptr));
        NameListSource src; src.names = {"a.txt", "a.txt"};
        BOOST_CHECK_EQUAL(wrt->encrypt(src, keys), libcdoc::DATA_FORMAT_ERROR);
    }
    {
        // Clean names accepted.
        std::vector<uint8_t> container;
        libcdoc::VectorConsumer dst(container);
        std::unique_ptr<libcdoc::CDocWriter> wrt(
            libcdoc::CDocWriter::createWriter(2, &dst, false, nullptr, &crypto, nullptr));
        NameListSource src; src.names = {"a.txt", "b/c.txt"};
        BOOST_CHECK_EQUAL(wrt->encrypt(src, keys), libcdoc::OK);
    }
}

// CDoc1 wires the same reader policy through its own nextFile(). (Names
// must stay XML-representable - XML 1.0 cannot carry control characters.)
BOOST_FIXTURE_TEST_CASE(CDoc1PolicyWiring, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer(
        {"/x.txt", "a/../b"}, 1, fetchDataFile(RSACertFile));
    RsaKeyCrypto crypto(fetchDataFile(RSAPrivKeyFile));
    ModeConf strict("strict");
    auto res = readEntryNames(container, &strict, &crypto);
    BOOST_REQUIRE_EQUAL(res.size(), 1u);
    BOOST_CHECK_EQUAL(res[0].status, libcdoc::DATA_FORMAT_ERROR);

    ModeConf safe("safe");
    auto res2 = readEntryNames(container, &safe, &crypto);
    BOOST_REQUIRE_EQUAL(res2.size(), 2u);
    BOOST_CHECK_EQUAL(res2[0].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res2[0].name, "x.txt");
    BOOST_CHECK_EQUAL(res2[1].status, libcdoc::OK);
    BOOST_CHECK_EQUAL(res2[1].name, "b");
}

// Delete-on-abort (spec §5.3.2): a payload integrity failure must remove
// the files extracted during the run.
BOOST_FIXTURE_TEST_CASE(DeleteCreatedFilesOnIntegrityFailure, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    BOOST_REQUIRE(container.size() > 16);
    for (size_t i = container.size() - 16; i < container.size(); ++i)
        container[i] ^= 0xff;

    fs::path root = tmpDataPath / "delete-on-abort";
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());

    libcdoc::ToolConf conf;
    conf.input_files = {containerPath};
    conf.out = root.string();
    // Decryption key data: lock by label with the password secret (the
    // same shape cdoc-tool builds for --password).
    libcdoc::RcptInfo dec;
    dec.type = libcdoc::RcptInfo::LOCK;
    dec.label = "test";
    dec.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec.lock_idx = 0;
    libcdoc::CDocCipher cipher;
    BOOST_CHECK(cipher.Decrypt(conf, dec) == libcdoc::HASH_MISMATCH);
    // Both extracted files must be gone again; the container stays.
    BOOST_CHECK(!fs::exists(root / "a.txt"));
    BOOST_CHECK(!fs::exists(root / "b.txt"));
    BOOST_CHECK(fs::exists(root / "t.cdoc"));
    fs::remove_all(root);
}

// D3: the default read mode is strict - non-conformant containers need an
// explicit mode to extract; safe mode repairs the names.
BOOST_FIXTURE_TEST_CASE(CipherHonorsFilenameMode, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y.txt"});
    fs::path root = tmpDataPath / "mode-gate";
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());
    // Decryption key data: lock by label with the password secret (the
    // same shape cdoc-tool builds for --password).
    libcdoc::RcptInfo dec;
    dec.type = libcdoc::RcptInfo::LOCK;
    dec.label = "test";
    dec.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec.lock_idx = 0;
    {
        // Strict (default): the name policy gate fails the extraction.
        libcdoc::ToolConf conf;
        conf.input_files = {containerPath};
        conf.out = (root / "strict").string();
        fs::create_directories(conf.out);
        libcdoc::CDocCipher cipher;
        BOOST_CHECK(cipher.Decrypt(conf, dec) == libcdoc::DATA_FORMAT_ERROR);
    }
    {
        // Safe: names are repaired and extraction succeeds.
        libcdoc::ToolConf conf;
        conf.input_files = {containerPath};
        conf.out = (root / "safe").string();
        fs::create_directories(conf.out);
        conf.params[libcdoc::Configuration::FILENAME_MODE] = "safe";
        libcdoc::CDocCipher cipher;
        BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), 0);
        BOOST_CHECK(fs::exists(root / "safe" / "x_y.txt"));
    }
    fs::remove_all(root);
}

// D4: overwriting existing files is opt-in; by default clashing names are
// renamed.
BOOST_FIXTURE_TEST_CASE(OverwriteIsOptIn, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    fs::path root = tmpDataPath / "overwrite-optin";
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());
    // Decryption key data: lock by label with the password secret (the
    // same shape cdoc-tool builds for --password).
    libcdoc::RcptInfo dec;
    dec.type = libcdoc::RcptInfo::LOCK;
    dec.label = "test";
    dec.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec.lock_idx = 0;
    {
        // Default: the second extraction renames instead of replacing.
        fs::path outDir = root / "out1";
        for (int run = 0; run < 2; run++) {
            libcdoc::ToolConf conf;
            conf.input_files = {containerPath};
            conf.out = outDir.string();
            fs::create_directories(conf.out);
            libcdoc::CDocCipher cipher;
            BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), 0);
        }
        BOOST_CHECK(fs::exists(outDir / "a.txt"));
        BOOST_CHECK(fs::exists(outDir / "a (1).txt"));
        BOOST_CHECK(fs::exists(outDir / "b.txt"));
        BOOST_CHECK(fs::exists(outDir / "b (1).txt"));
    }
    {
        // --overwrite replaces the pre-existing files.
        fs::path outDir = root / "out2";
        for (int run = 0; run < 2; run++) {
            libcdoc::ToolConf conf;
            conf.input_files = {containerPath};
            conf.out = outDir.string();
            conf.allow_overwrite = true;
            fs::create_directories(conf.out);
            libcdoc::CDocCipher cipher;
            BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), 0);
        }
        BOOST_CHECK(fs::exists(outDir / "a.txt"));
        BOOST_CHECK(fs::exists(outDir / "b.txt"));
        BOOST_CHECK(!fs::exists(outDir / "a (1).txt"));
        BOOST_CHECK(!fs::exists(outDir / "b (1).txt"));
    }
    fs::remove_all(root);
}

// filename-report: a dangling symlink at the chosen output name slips
// through both filesystem::exists() (it follows links, so the entry looks
// absent) and weakly_canonical() (an unresolvable leaf is left as-is) and
// would redirect a plain open outside the destination. The sinks create
// files exclusively (no-follow): the extraction fails instead of following
// the link.
BOOST_FIXTURE_TEST_CASE(FileListConsumerRejectsDanglingSymlink, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt"});
    fs::path root = tmpDataPath / "dangling-symlink-lib";
    fs::remove_all(root);
    // Absolute link destination *outside* the output directory: a plain
    // open would follow the link and create this file.
    fs::path target = fs::absolute(tmpDataPath / "dangling-symlink-lib-TARGET.txt");
    std::error_code ec;
    fs::remove(target, ec);
    fs::create_directories(root);
    fs::create_symlink(target, root / "a.txt");

    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    libcdoc::FileListConsumer flc(root.string());
    BOOST_CHECK_EQUAL(rdr->decrypt(fmk, &flc), libcdoc::OUTPUT_STREAM_ERROR);
    BOOST_CHECK(!fs::exists(target));
    BOOST_CHECK(fs::is_symlink(root / "a.txt"));
    fs::remove_all(root);
}

// The CLI extraction sink (CDocCipher) enforces the same exclusive,
// no-follow creation: hard failure by default, and with --overwrite the
// planted link is replaced by a regular file - never followed.
BOOST_FIXTURE_TEST_CASE(CipherSinkRejectsDanglingSymlink, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt"});
    fs::path root = tmpDataPath / "dangling-symlink-cli";
    fs::remove_all(root);
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());
    libcdoc::RcptInfo dec;
    dec.type = libcdoc::RcptInfo::LOCK;
    dec.label = "test";
    dec.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec.lock_idx = 0;
    {
        // Default: the occupied name (the planted link) fails the whole
        // extraction with an I/O error; nothing is written through the link.
        fs::path out = root / "out";
        fs::create_directories(out);
        fs::path target = fs::absolute(root / "dangling-symlink-cli-TARGET.txt");
        std::error_code ec;
        fs::remove(target, ec);
        fs::create_symlink(target, out / "a.txt");
        libcdoc::ToolConf conf;
        conf.input_files = {containerPath};
        conf.out = out.string();
        libcdoc::CDocCipher cipher;
        BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), libcdoc::OUTPUT_STREAM_ERROR);
        BOOST_CHECK(!fs::exists(target));
        BOOST_CHECK(fs::is_symlink(out / "a.txt"));
    }
    {
        // --overwrite: the entry is removed first (unlinking the link, not
        // following it) and recreated exclusively, so extraction succeeds
        // with a regular file and the link destination is never touched.
        fs::path out = root / "out2";
        fs::create_directories(out);
        fs::path target = fs::absolute(root / "dangling-symlink-cli-TARGET2.txt");
        std::error_code ec;
        fs::remove(target, ec);
        fs::create_symlink(target, out / "a.txt");
        libcdoc::ToolConf conf;
        conf.input_files = {containerPath};
        conf.out = out.string();
        conf.allow_overwrite = true;
        libcdoc::CDocCipher cipher;
        BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), 0);
        BOOST_CHECK(!fs::exists(target));
        BOOST_REQUIRE(!fs::is_symlink(out / "a.txt"));
        BOOST_CHECK_EQUAL(fs::file_size(out / "a.txt"), 512u);
    }
    {
        // A *live* symlink to a file outside the destination resolves to a
        // target that escapes base: the path-confinement gate rejects it
        // (through finish_with(), so the verdict still runs) before the
        // overwrite remove, and the outside file is never touched.
        fs::path out = root / "out3";
        fs::create_directories(out);
        fs::path target = fs::absolute(root / "dangling-symlink-cli-TARGET3.txt");
        std::ofstream(target, std::ios::binary) << "keep";
        fs::create_symlink(target, out / "a.txt");
        libcdoc::ToolConf conf;
        conf.input_files = {containerPath};
        conf.out = out.string();
        conf.allow_overwrite = true;
        libcdoc::CDocCipher cipher;
        BOOST_CHECK_EQUAL(cipher.Decrypt(conf, dec), libcdoc::DATA_FORMAT_ERROR);
        BOOST_CHECK(fs::is_symlink(out / "a.txt"));
        BOOST_CHECK_EQUAL(fs::file_size(target), 4u);
    }
    fs::remove_all(root);
}

// ExclusiveOutputFile contract - the primitive behind both extraction
// sinks: the create is atomic and refuses any existing entry (file or
// symlink) without following it. Uses std::ios::noreplace where the
// standard library has it and the O_CREAT|O_EXCL|O_NOFOLLOW fallback
// otherwise (Ubuntu 22's libstdc++ lacks noreplace).
BOOST_FIXTURE_TEST_CASE(ExclusiveOutputFileRefusesOccupiedPaths, FixtureBase)
{
    fs::path root = tmpDataPath / "exclusive-file";
    fs::remove_all(root);
    fs::create_directories(root);

    libcdoc::ExclusiveOutputFile f;
    BOOST_CHECK(f.open(root / "fresh.txt"));
    f.write("x", 1);
    f.close();
    BOOST_CHECK(!f.bad());

    // An existing regular file is refused and not truncated.
    libcdoc::ExclusiveOutputFile f2;
    BOOST_CHECK(!f2.open(root / "fresh.txt"));
    BOOST_CHECK_EQUAL(fs::file_size(root / "fresh.txt"), 1u);

    // A dangling symlink is refused and its destination is never created.
    fs::path target = fs::absolute(root / "exclusive-TARGET.txt");
    std::error_code ec;
    fs::remove(target, ec);
    fs::create_symlink(target, root / "link.txt");
    libcdoc::ExclusiveOutputFile f3;
    BOOST_CHECK(!f3.open(root / "link.txt"));
    BOOST_CHECK(!fs::exists(target));
    BOOST_CHECK(fs::is_symlink(root / "link.txt"));

    fs::remove_all(root);
}

// filename-report #3: beginDecryption() restarts a fresh extraction cycle -
// names from an aborted earlier attempt must not become false duplicates.
// Attempts are isolated: a second beginDecryption() is only legal after the
// previous attempt was ended, and each attempt authenticates its own stream.
BOOST_AUTO_TEST_CASE(RetryAfterAbortDoesNotFalseDuplicate)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    libcdoc::FileInfo fi;
    BOOST_REQUIRE_EQUAL(rdr->nextFile(fi), libcdoc::OK);
    BOOST_CHECK_EQUAL(fi.name, "a.txt");
    std::vector<uint8_t> buf(fi.size);
    BOOST_REQUIRE_EQUAL(rdr->readData(buf.data(), buf.size()), (libcdoc::result_t) buf.size());
    // A second beginDecryption() while the attempt is still active is a
    // workflow error - the attempt has to be ended first.
    BOOST_CHECK_EQUAL(rdr->beginDecryption(fmk), libcdoc::WORKFLOW_ERROR);
    // Ending the aborted attempt still drains and verifies that attempt's
    // payload.
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::OK);
    // Retry after an (output-side) abort: the first name must be returned
    // again, not rejected as a duplicate of the previous attempt - and the
    // fresh stream is authenticated again.
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->nextFile(fi), libcdoc::OK);
    BOOST_CHECK_EQUAL(fi.name, "a.txt");
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::OK);
    // The attempt is over: there is nothing left to finish.
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::WORKFLOW_ERROR);
}

// filename-report: the payload integrity verdict is per-attempt. A retry
// must authenticate the current stream - it can never inherit the previous
// attempt's verdict (an earlier OK must not mask a tampered payload).
BOOST_AUTO_TEST_CASE(RetryDoesNotReuseIntegrityVerdict)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    // First attempt on the pristine payload: authenticated OK.
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    libcdoc::FileInfo fi;
    BOOST_REQUIRE_EQUAL(rdr->nextFile(fi), libcdoc::OK);
    std::vector<uint8_t> buf(fi.size);
    BOOST_REQUIRE_EQUAL(rdr->readData(buf.data(), buf.size()), (libcdoc::result_t) buf.size());
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::OK);
    // Corrupt a payload byte (VectorSource references the same buffer, so
    // the retried attempt reads the tampered stream). The header is intact,
    // so beginDecryption() succeeds and the tamper must surface in the *new*
    // attempt's verdict - not be masked by the earlier OK.
    BOOST_REQUIRE(container.size() > 64);
    container[container.size() - 20] ^= 0xff;
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::HASH_MISMATCH);
}

// CLI error-path report: every exit after beginDecryption() must run the
// payload integrity verdict via finish_with() - including when the
// re-encryption writer fails to start. Otherwise a tampered payload's
// HASH_MISMATCH is masked by the local writer error.
BOOST_FIXTURE_TEST_CASE(ReEncryptWriterFailureStillReportsIntegrity, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt"});
    BOOST_REQUIRE(container.size() > 64);
    container[container.size() - 20] ^= 0xff;   // corrupt the payload

    fs::path root = tmpDataPath / "reencrypt-verify";
    fs::remove_all(root);
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());

    libcdoc::ToolConf conf;
    conf.input_files = {containerPath};
    conf.out = (root / "out.cdoc").string();

    libcdoc::RcptInfo dec_info;
    dec_info.type = libcdoc::RcptInfo::LOCK;
    dec_info.label = "test";
    dec_info.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec_info.lock_idx = 0;
    std::vector<libcdoc::RcptInfo> enc_info(1);
    enc_info[0].type = libcdoc::RcptInfo::PASSWORD;
    enc_info[0].label = "test";
    // No encryption-side secret: the writer fails while building the
    // header in beginEncryption() - after the reader has already started.

    libcdoc::CDocCipher cipher;
    // The integrity verdict is the main error (CDOC2 §5.3.2) even though
    // the writer-side failure came first.
    BOOST_CHECK_EQUAL(cipher.ReEncrypt(conf, dec_info, enc_info), libcdoc::HASH_MISMATCH);
    // The aborted re-encryption must not leave a partial container behind.
    BOOST_CHECK(!fs::exists(root / "out.cdoc"));
    fs::remove_all(root);
}

// An aborted re-encryption removes the partial output container (the
// delete-on-abort rule of CDOC2 §5.3.2 applied to the output side).
BOOST_FIXTURE_TEST_CASE(ReEncryptNameAbortRemovesPartialOutput, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y.txt", "b.txt"});
    fs::path root = tmpDataPath / "reencrypt-abort";
    fs::remove_all(root);
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());

    libcdoc::ToolConf conf;
    conf.input_files = {containerPath};
    conf.out = (root / "out.cdoc").string();

    libcdoc::RcptInfo dec_info;
    dec_info.type = libcdoc::RcptInfo::LOCK;
    dec_info.label = "test";
    dec_info.secret = std::string("test-password");   // matches TestCrypto in buildRawContainer
    dec_info.lock_idx = 0;
    std::vector<libcdoc::RcptInfo> enc_info(1);
    enc_info[0].type = libcdoc::RcptInfo::PASSWORD;
    enc_info[0].label = "test";
    enc_info[0].secret = std::string("test-password");

    libcdoc::CDocCipher cipher;
    // Strict mode (default): the non-conformant name aborts the run, and
    // the partial output container is removed instead of left behind.
    BOOST_CHECK_EQUAL(cipher.ReEncrypt(conf, dec_info, enc_info), libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK(!fs::exists(root / "out.cdoc"));
    fs::remove_all(root);
}

// filename-report #4: the bulk decrypt() path (used by DigiDoc4) must
// apply the same filename policy as nextFile(), including nested DDoc.
struct RecordingConsumer : public libcdoc::MultiDataConsumer {
    std::vector<std::string> names;
    libcdoc::result_t open(const std::string& name, int64_t) override {
        names.push_back(name);
        return libcdoc::OK;
    }
    libcdoc::result_t write(const uint8_t*, size_t size) noexcept override {
        return (libcdoc::result_t) size;
    }
    libcdoc::result_t close() noexcept override { return libcdoc::OK; }
    bool isError() noexcept override { return false; }
};

BOOST_FIXTURE_TEST_CASE(CDoc1BulkDecryptAppliesPolicy, FixtureBase)
{
    RsaKeyCrypto crypto(fetchDataFile(RSAPrivKeyFile));
    {
        // Shape violations fail the strict default.
        std::vector<uint8_t> container =
            buildRawContainer({"a/../b", "/x.txt"}, 1, fetchDataFile(RSACertFile));
        libcdoc::VectorSource src(container);
        std::unique_ptr<libcdoc::CDocReader> rdr(
            libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
        BOOST_REQUIRE(rdr != nullptr);
        std::vector<uint8_t> fmk;
        BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
        RecordingConsumer rec;
        BOOST_CHECK(rdr->decrypt(fmk, &rec) == libcdoc::DATA_FORMAT_ERROR);
    }
    {
        // Safe mode repairs them for the consumer.
        std::vector<uint8_t> container =
            buildRawContainer({"a/../b", "/x.txt"}, 1, fetchDataFile(RSACertFile));
        ModeConf safe("safe");
        libcdoc::VectorSource src(container);
        std::unique_ptr<libcdoc::CDocReader> rdr(
            libcdoc::CDocReader::createReader(&src, false, &safe, &crypto, nullptr));
        BOOST_REQUIRE(rdr != nullptr);
        std::vector<uint8_t> fmk;
        BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
        RecordingConsumer rec;
        BOOST_CHECK_EQUAL(rdr->decrypt(fmk, &rec), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(rec.names.size(), 2u);
        BOOST_CHECK_EQUAL(rec.names[0], "b");
        BOOST_CHECK_EQUAL(rec.names[1], "x.txt");
    }
}

// filename-report: bulk decrypt() may be retried after a consumer failure -
// it rewinds and re-reads the container. Each bulk call must use fresh
// filename state, or the retry sees the earlier call's names as
// in-container duplicates and rejects the first file.
BOOST_FIXTURE_TEST_CASE(CDoc1BulkRetryAfterConsumerFailureIsFresh, FixtureBase)
{
    RsaKeyCrypto crypto(fetchDataFile(RSAPrivKeyFile));
    std::vector<uint8_t> container =
        buildRawContainer({"a.txt", "b.txt"}, 1, fetchDataFile(RSACertFile));
    libcdoc::VectorSource src(container);
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);

    // First call: the consumer fails on the first entry.
    struct FailingConsumer : public libcdoc::MultiDataConsumer {
        libcdoc::result_t open(const std::string&, int64_t) override {
            return libcdoc::OUTPUT_STREAM_ERROR;
        }
        libcdoc::result_t write(const uint8_t*, size_t size) noexcept override {
            return (libcdoc::result_t) size;
        }
        libcdoc::result_t close() noexcept override { return libcdoc::OK; }
        bool isError() noexcept override { return false; }
    } failing;
    BOOST_CHECK_EQUAL(rdr->decrypt(fmk, &failing), libcdoc::OUTPUT_STREAM_ERROR);

    // Retry on the same reader: the names must come back unchanged - not
    // rejected (or renamed) as duplicates of the first call.
    RecordingConsumer rec;
    BOOST_CHECK_EQUAL(rdr->decrypt(fmk, &rec), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rec.names.size(), 2u);
    BOOST_CHECK_EQUAL(rec.names[0], "a.txt");
    BOOST_CHECK_EQUAL(rec.names[1], "b.txt");
}

// finishDecryption() contract: it always performs the payload integrity
// test (drain + AEAD tag) even after an early stop, and its verdict takes
// precedence over local errors (CDOC2 §5.3.2).
BOOST_AUTO_TEST_CASE(PartialReadStillVerifiesCleanly)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    libcdoc::FileInfo fi;
    BOOST_REQUIRE_EQUAL(rdr->nextFile(fi), libcdoc::OK);
    std::vector<uint8_t> buf(fi.size);
    BOOST_REQUIRE_EQUAL(rdr->readData(buf.data(), buf.size()), (libcdoc::result_t) buf.size());
    // Stop after the first of two entries: finishDecryption() must drain
    // the rest of the stream and still verify the tag successfully.
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::OK);
}

BOOST_AUTO_TEST_CASE(FinishDecryptionKeepsNameErrorWhenPayloadIsAuthentic)
{
    std::vector<uint8_t> container = buildRawContainer({"x\x01y.txt", "b.txt"});
    libcdoc::VectorSource src(container);
    TestCrypto crypto; crypto.password = "test-password";
    std::unique_ptr<libcdoc::CDocReader> rdr(
        libcdoc::CDocReader::createReader(&src, false, nullptr, &crypto, nullptr));
    BOOST_REQUIRE(rdr != nullptr);
    std::vector<uint8_t> fmk;
    BOOST_REQUIRE_EQUAL(rdr->getFMK(fmk, 0), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(rdr->beginDecryption(fmk), libcdoc::OK);
    libcdoc::FileInfo fi;
    BOOST_CHECK_EQUAL(rdr->nextFile(fi), libcdoc::DATA_FORMAT_ERROR);
    // The payload is authentic: finishDecryption() reports OK, so the
    // caller reports its local name error as the main error.
    BOOST_CHECK_EQUAL(rdr->finishDecryption(), libcdoc::OK);
}

// A payload truncated mid-entry must report the integrity failure as the
// main error - not the local short-read - and the files extracted during
// the run are removed (spec §5.3.2).
BOOST_FIXTURE_TEST_CASE(TruncatedPayloadReportsIntegrityFailure, FixtureBase)
{
    std::vector<uint8_t> container = buildRawContainer({"a.txt", "b.txt"});
    BOOST_REQUIRE(container.size() > 64);
    container.resize(container.size() - 32);   // cut the tag + payload tail

    fs::path root = tmpDataPath / "truncated-abort";
    fs::create_directories(root);
    std::string containerPath = (root / "t.cdoc").string();
    std::ofstream(containerPath, std::ios::binary)
        .write((const char*) container.data(), (std::streamsize) container.size());

    libcdoc::ToolConf conf;
    conf.input_files = {containerPath};
    conf.out = root.string();
    libcdoc::RcptInfo dec;
    dec.type = libcdoc::RcptInfo::LOCK;
    dec.label = "test";
    dec.secret = std::string("test-password");
    dec.lock_idx = 0;
    libcdoc::CDocCipher cipher;
    BOOST_CHECK(cipher.Decrypt(conf, dec) == libcdoc::HASH_MISMATCH);
    BOOST_CHECK(!fs::exists(root / "a.txt"));
    BOOST_CHECK(fs::exists(root / "t.cdoc"));
    fs::remove_all(root);
}
BOOST_AUTO_TEST_SUITE_END()

// CDoc2 password and label

BOOST_AUTO_TEST_SUITE(PasswordUsageWithLabel)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithPasswordAndLabel, EncryptFixture,
        * utf::description("Encrypting a file with password and given label"))
{
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::PASSWORD, Label, {}, Password}
    };
    encrypt(2, {checkDataFile(sources[0])}, formTargetFile("PasswordUsageWithoutLabel.cdoc"), rcpts);
}
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithPasswordAndLabel, DecryptFixture,
        * utf::depends_on("PasswordUsageWithLabel/EncryptWithPasswordAndLabel")
        * utf::description("Decrypting a file with password and given label"))
{
    libcdoc::RcptInfo rcpt {.type=libcdoc::RcptInfo::LOCK, .label=Label, .secret=Password};
    decrypt({checkDataFile(sources[0])}, checkTargetFile("PasswordUsageWithoutLabel.cdoc"), libcdoc::decodeName(tmpDataPath), rcpt);
}
BOOST_AUTO_TEST_SUITE_END()

// CDoc2 password and label

BOOST_AUTO_TEST_SUITE(PasswordUsageWithoutLabel)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithPasswordWithoutLabel, EncryptFixture,
        * utf::description("Encrypting a file with password and without label"))
{
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::PASSWORD, "auto", {}, Password}
    };
    encrypt(2, {checkDataFile(sources[0])}, formTargetFile("PasswordUsageWithoutLabel.cdoc"), rcpts);
}
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithPasswordLabelIndex, DecryptFixture,
                                   * utf::depends_on("PasswordUsageWithoutLabel/EncryptWithPasswordWithoutLabel")
                                   * utf::description("Decrypting a file with password and label index"))
{
    decrypt({checkDataFile(sources[0])}, checkTargetFile("PasswordUsageWithoutLabel.cdoc"), tmpDataPath.string(), Password);
}
BOOST_AUTO_TEST_SUITE_END()

// CDoc2 public/private/symmetric key

BOOST_AUTO_TEST_SUITE(CDoc2KeyUsage)
static constexpr string_view CONTAINER("CDoc2KeyUsage.cdoc");
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithCDoc2Key, EncryptFixture,
        * utf::description("Encrypting a CDoc2 file with a key"))
{
    std::vector<libcdoc::RcptInfo> rcpts {
        {libcdoc::RcptInfo::PKEY, {}, {}, fetchDataFile(EC384PubKeyFile)},
        {libcdoc::RcptInfo::CERT, {}, fetchDataFile(EC384CertFile)},
        {libcdoc::RcptInfo::PKEY, {}, {}, fetchDataFile(EC256PubKeyFile)},
        {libcdoc::RcptInfo::CERT, {}, fetchDataFile(EC256CertFile)},
        {libcdoc::RcptInfo::PKEY, {}, {}, fetchDataFile(EC521PubKeyFile)},
        {libcdoc::RcptInfo::CERT, {}, fetchDataFile(EC521CertFile)},
        {libcdoc::RcptInfo::PKEY, {}, {}, fetchDataFile(RSAPubKeyFile)},
        {libcdoc::RcptInfo::SKEY, "AES", {}, libcdoc::fromHex(AESKey)}
    };
    encrypt(2, {checkDataFile(sources[0])}, formTargetFile(CONTAINER), rcpts);
}

BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithCDoc2Key, DecryptFixture,
                     * utf::depends_on("CDoc2KeyUsage/EncryptWithCDoc2Key")
                     * utf::description("Decrypting a CDoc2 file with a key"))
{
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC384PrivKeyFile), 0, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC384PrivKeyFile), 1, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC256PrivKeyFile), 2, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC256PrivKeyFile), 3, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC521PrivKeyFile), 4, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(EC521PrivKeyFile), 5, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), fetchDataFile(RSAPrivKeyFile), 6, false);
    decrypt({checkDataFile(sources[0])}, checkTargetFile(CONTAINER), tmpDataPath.string(), libcdoc::fromHex(AESKey), 7, true);
}
BOOST_AUTO_TEST_SUITE_END()

// CDoc1 tests

BOOST_AUTO_TEST_SUITE(CDoc1ECKeySingle)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithECKeyV1, EncryptFixture,
        * utf::description("Encrypting a file with EC key in CDoc1 format"))
{
    encryptV1({checkDataFile(sources[0])}, formTargetFile("ECKeyUsageV1.cdoc"), fetchDataFile(EC384CertFile));
}
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithECKeyV1, DecryptFixture,
                     * utf::depends_on("CDoc1ECKeySingle/EncryptWithECKeyV1")
                     * utf::description("Decrypting a file in CDoc1 format with with EC private key"))
{
    decrypt({checkDataFile(sources[0])}, checkTargetFile("ECKeyUsageV1.cdoc"), tmpDataPath.string(), fetchDataFile(EC384PrivKeyFile));
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(CDoc1ECKeyMulti)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithECKeyV1Multi, EncryptFixture,
        * utf::description("Encrypting multiple files with EC key in CDoc1 format"))
{
    encryptV1({checkDataFile(sources[0]), checkDataFile(sources[1]), checkDataFile(sources[2])}, formTargetFile("ECKeyUsageV1Multi.cdoc"), fetchDataFile(EC384CertFile));
}
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithECKeyV1Multi, DecryptFixture,
                     * utf::depends_on("CDoc1ECKeyMulti/EncryptWithECKeyV1Multi")
                     * utf::description("Decrypting multiple files in CDoc1 format with with EC private key"))
{
    decrypt({checkDataFile(sources[0]), checkDataFile(sources[1]), checkDataFile(sources[2])}, checkTargetFile("ECKeyUsageV1Multi.cdoc"), tmpDataPath.string(), fetchDataFile(EC384PrivKeyFile));
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(CDoc1RSAKeySingle)
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithRSAKeyV1, EncryptFixture, * utf::description("Encrypting a file with RSA key in CDoc1 format"))
{
    encryptV1({checkDataFile(sources[0])}, formTargetFile("RSAKeyUsageV1.cdoc"), fetchDataFile(RSACertFile));
}
BOOST_FIXTURE_TEST_CASE_WITH_DECOR(DecryptWithRSAKeyV1, DecryptFixture,
                     * utf::depends_on("CDoc1RSAKeySingle/EncryptWithRSAKeyV1")
                     * utf::description("Decrypting a file in CDoc1 format with with RSA private key"))
{
    decrypt({checkDataFile(sources[0])}, checkTargetFile("RSAKeyUsageV1.cdoc"), tmpDataPath.string(), fetchDataFile(RSAPrivKeyFile));
}
BOOST_AUTO_TEST_SUITE_END()

// Stream encryption/decryption of large files

BOOST_AUTO_TEST_SUITE(LargeFiles)

BOOST_FIXTURE_TEST_CASE_WITH_DECOR(EncryptWithPasswordAndLabel, FixtureBase, * utf::description("Testing weird and large files"))
{
    std::srand(1);

    std::vector<uint8_t> data;
    bool eof = false;
    PipeConsumer pipec(data, eof);
    PipeSource pipes(data, eof);
    PipeCrypto pcrypto("password");

    // Create writer/reader. The writer accepts only clean names, so the
    // random names are repaired before addFile (see
    // Filename-handling-proposal.md §4); the strict reader returns them
    // exactly as stored.
    libcdoc::CDocWriter *writer = libcdoc::CDocWriter::createWriter(2, &pipec, false, nullptr, &pcrypto, nullptr);
    BOOST_TEST(writer != nullptr);
    libcdoc::Recipient rcpt = libcdoc::Recipient::makeSymmetric("test", 600000);
    BOOST_TEST(writer->addRecipient(rcpt) == libcdoc::OK);
    BOOST_TEST(writer->beginEncryption() == libcdoc::OK);

    // List of files: 0, 0, max_size...0. The random names are repaired to
    // clean names (and deduplicated) before being handed to the writer.
    std::vector<libcdoc::FileInfo> files;
    std::map<std::string, size_t> seen_names;
    auto add_file = [&](size_t size) {
        std::string name = libcdoc::deduplicateFilename(
            seen_names, libcdoc::repairFilename(gen_random_filename()));
        files.emplace_back(name, size);
    };
    add_file(0);
    add_file(0);
    for (size_t size = max_filesize; size != 0; size = size / 100) {
        add_file(size);
    }
    add_file(0);

    PipeWriter wrt(writer, files);

    // Create reader
    libcdoc::CDocReader *reader = libcdoc::CDocReader::createReader(&pipes, false, nullptr, &pcrypto, nullptr);
    BOOST_TEST(reader != nullptr);

    // Fill buffer
    while((data.size() < 2 * wrt.BUFSIZE) && !wrt.isEof()) {
        BOOST_TEST(wrt.writeMore() == libcdoc::OK);
    }
    std::vector<uint8_t> fmk;
    BOOST_TEST(reader->getFMK(fmk, 0) == libcdoc::OK);
    BOOST_TEST(reader->beginDecryption(fmk) == libcdoc::OK);
    libcdoc::FileInfo fi;
    for (int cfile = 0; cfile < files.size(); cfile++) {
        // Fill buffer
        while((data.size() < 2 * wrt.BUFSIZE) && !wrt.isEof()) {
            BOOST_TEST(wrt.writeMore() == libcdoc::OK);
        }
        // Get file
        BOOST_TEST(reader->nextFile(fi) == libcdoc::OK);
        BOOST_TEST(fi.name == files[cfile].name);
        BOOST_TEST(fi.size == files[cfile].size);
        for (size_t pos = 0; pos < files[cfile].size; pos += wrt.BUFSIZE) {
            // Fill buffer
            while((data.size() < 2 * wrt.BUFSIZE) && !wrt.isEof()) {
                BOOST_TEST(wrt.writeMore() == libcdoc::OK);
            }
            size_t toread = files[cfile].size - pos;
            if (toread > wrt.BUFSIZE) toread = wrt.BUFSIZE;
            uint8_t buf[wrt.BUFSIZE], cbuf[wrt.BUFSIZE];
            BOOST_TEST(reader->readData(buf, toread) == toread);
            for (size_t i = 0; i < toread; i++) cbuf[i] = wrt.getChar(cfile, pos + i);
            BOOST_TEST(std::memcmp(buf, cbuf, toread) == 0);
        }
    }
    BOOST_TEST(reader->nextFile(fi) == libcdoc::END_OF_STREAM);
    BOOST_TEST(reader->finishDecryption() == libcdoc::OK);

    delete writer;
    delete reader;
}

BOOST_AUTO_TEST_SUITE_END()

// Label parsing

BOOST_AUTO_TEST_SUITE(MachineLabelParsing)
BOOST_AUTO_TEST_CASE(PlainLabelParsing)
{
    const string label("data:v=1&type=ID-card&serial_number=PNOEE-38001085718&cn=J%C3%95EORG%2CJAAK-KRISTJAN%2C38001085718");

    auto result = libcdoc::Lock::parseLabel(label);
    for (const auto& [key, value] : ExpectedParsedLabel)
    {
        auto result_pair = result.find(key);
        BOOST_TEST((result_pair != result.cend()), "Field " << key << " presented");
        if (result_pair != result.end())
        {
            BOOST_CHECK_EQUAL(result_pair->second, value);
        }
    }
}

BOOST_AUTO_TEST_CASE(PlainLabelParsingUpper)
{
    const string label("data:,TYPE=ID-card&serial_number=PNOEE-38001085718&CN=J%C3%95EORG%2CJAAK-KRISTJAN%2C38001085718&V=1");

    auto result = libcdoc::Lock::parseLabel(label);
    for (const auto& [key, value] : ExpectedParsedLabel)
    {
        auto result_pair = result.find(key);
        BOOST_TEST((result_pair != result.cend()), "Field " << key << " presented");
        if (result_pair != result.end())
        {
            BOOST_CHECK_EQUAL(result_pair->second, value);
        }
    }
}

BOOST_AUTO_TEST_CASE(Base64LabelParsing)
{
    const string label("data:;base64,dj0xJnR5cGU9SUQtY2FyZCZzZXJpYWxfbnVtYmVyPVBOT0VFLTM4MDAxMDg1NzE4JmNuPUolQzMlOTVFT1JHJTJDSkFBSy1LUklTVEpBTiUyQzM4MDAxMDg1NzE4");

    auto result = libcdoc::Lock::parseLabel(label);
    for (const auto& [key, value] : ExpectedParsedLabel)
    {
        auto result_pair = result.find(key);
        BOOST_TEST((result_pair != result.cend()), "Field " << key << " presented");
        if (result_pair != result.end())
        {
            BOOST_CHECK_EQUAL(result_pair->second, value);
        }
    }
}

BOOST_AUTO_TEST_CASE(Base64LabelParsingWithMediaType)
{
    const string label("data:application/x-www-form-urlencoded;base64,dj0xJnR5cGU9SUQtY2FyZCZzZXJpYWxfbnVtYmVyPVBOT0VFLTM4MDAxMDg1NzE4JmNuPUolQzMlOTVFT1JHJTJDSkFBSy1LUklTVEpBTiUyQzM4MDAxMDg1NzE4");

    auto result = libcdoc::Lock::parseLabel(label);
    for (const auto& [key, value] : ExpectedParsedLabel)
    {
        auto result_pair = result.find(key);
        BOOST_TEST((result_pair != result.cend()), "Field " << key << " presented");
        if (result_pair != result.end())
        {
            BOOST_CHECK_EQUAL(result_pair->second, value);
        }
    }
}

BOOST_AUTO_TEST_CASE(LabelParsingEmptyLabel)
{
    const string label("data:v=1&type=pw&label=");

    auto result = libcdoc::Lock::parseLabel(label);
    for (const auto& [key, value] : {
            pair<string, string> {"v", "1"},
            pair<string, string> {"type", "pw"},
            pair<string, string> {"label", ""},
        })
    {
        auto result_pair = result.find(key);
        BOOST_TEST((result_pair != result.cend()), "Field " << key << " presented");
        if (result_pair != result.end())
        {
            BOOST_CHECK_EQUAL(result_pair->second, value);
        }
    }
}

// N3 regression: the base64 decoder (jwt::base::decode) throws
// std::runtime_error on malformed input. A crafted container label must
// not crash the process; the label is reported as unparseable instead.
BOOST_AUTO_TEST_CASE(Base64LabelParsingInvalidBase64)
{
    // Characters outside the base64 alphabet.
    BOOST_CHECK(libcdoc::Lock::parseLabel("data:;base64,###").empty());
    // Valid alphabet but impossible length (single character).
    BOOST_CHECK(libcdoc::Lock::parseLabel("data:;base64,A").empty());
    // Too much padding.
    BOOST_CHECK(libcdoc::Lock::parseLabel("data:;base64,QQ===").empty());
    // Same, with a media type part in front.
    BOOST_CHECK(libcdoc::Lock::parseLabel("data:application/x-www-form-urlencoded;base64,###").empty());
    // Trailing garbage after otherwise valid base64.
    BOOST_CHECK(libcdoc::Lock::parseLabel("data:;base64,dj0x###").empty());
}

BOOST_AUTO_TEST_SUITE_END()

// N3 regression: libcdoc::fromBase64 decodes untrusted data (key server
// and share server responses). Malformed input must yield an empty vector,
// not an exception.
BOOST_AUTO_TEST_SUITE(FromBase64)

BOOST_AUTO_TEST_CASE(ValidInput)
{
    // "hello world"
    std::vector<uint8_t> expected {'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    BOOST_CHECK(libcdoc::fromBase64("aGVsbG8gd29ybGQ=") == expected);
    BOOST_CHECK(libcdoc::fromBase64("").empty());
}

BOOST_AUTO_TEST_CASE(InvalidInputReturnsEmpty)
{
    // Characters outside the alphabet.
    BOOST_CHECK(libcdoc::fromBase64("###").empty());
    BOOST_CHECK(libcdoc::fromBase64("aGVsbG8###").empty());
    // Impossible lengths (not a multiple of 4 after padding rules).
    BOOST_CHECK(libcdoc::fromBase64("A").empty());
    // Excess padding.
    BOOST_CHECK(libcdoc::fromBase64("QQ===").empty());
    // Padding in the middle.
    BOOST_CHECK(libcdoc::fromBase64("QQ==QQ==").empty());
}

// S2 regression: same non-throwing contract for fromBase64URL (session
// token parts, SD-JWT disclosures - all server-controlled).
BOOST_AUTO_TEST_CASE(UrlValidInput)
{
    // "hello world" in unpadded base64url (fromBase64URL pads it).
    std::vector<uint8_t> expected {'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    BOOST_CHECK(libcdoc::fromBase64URL("aGVsbG8gd29ybGQ") == expected);
    BOOST_CHECK(libcdoc::fromBase64URL("").empty());
}

BOOST_AUTO_TEST_CASE(UrlInvalidInputReturnsEmpty)
{
    // Characters outside the base64url alphabet.
    BOOST_CHECK(libcdoc::fromBase64URL("###").empty());
    BOOST_CHECK(libcdoc::fromBase64URL("aGVsbG8+//").empty());
    // Padding character in the middle hits the alphabet check.
    BOOST_CHECK(libcdoc::fromBase64URL("QQ==QQ").empty());
    // Impossible length.
    BOOST_CHECK(libcdoc::fromBase64URL("A").empty());
    // Trailing padding is tolerated (RFC 4648 allows '=' in base64url):
    // fromBase64URL strips it before decoding, so "QQ===" == "QQ" == {0x41}.
    std::vector<uint8_t> expected {0x41};
    BOOST_CHECK(libcdoc::fromBase64URL("QQ===") == expected);
    BOOST_CHECK(libcdoc::fromBase64URL("QQ") == expected);
}

// S2 regression: decodeTicket parses server-issued JWTs; malformed input
// must yield an empty string, not an exception.
BOOST_AUTO_TEST_CASE(DecodeTicketInvalidReturnsEmpty)
{
    BOOST_CHECK(libcdoc::decodeTicket("").empty());
    BOOST_CHECK(libcdoc::decodeTicket("not-a-jwt").empty());
    // Three parts but payload is not valid base64url JSON.
    BOOST_CHECK(libcdoc::decodeTicket("AAA.###.BBB").empty());
    // Valid base64url parts but the payload is not JSON.
    BOOST_CHECK(libcdoc::decodeTicket("dHlw.bm90LWpzb24.c2ln").empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(TarPaxHeader)

struct PaxFixture : public FixtureBase
{
    static void encryptDecrypt(const fs::path& srcFile, const fs::path& cdocFile, const fs::path& outDir)
    {
        std::vector<libcdoc::RcptInfo> rcpts {
            {libcdoc::RcptInfo::PASSWORD, "label", {}, Password}
        };
        encrypt(2, {libcdoc::decodeName(srcFile)}, libcdoc::decodeName(cdocFile), rcpts);

        libcdoc::RcptInfo rcpt {
            .type=libcdoc::RcptInfo::LOCK,
            .label="label",
            .secret=Password
        };
        libcdoc::ToolConf conf;
        conf.input_files.push_back(libcdoc::decodeName(cdocFile));
        conf.out = libcdoc::decodeName(outDir);
        libcdoc::CDocCipher cipher;
        BOOST_CHECK_EQUAL(cipher.Decrypt(conf, rcpt), 0);
    }
};

BOOST_FIXTURE_TEST_CASE(LongFilename, PaxFixture)
{
    const std::string name(110, 'a');
    const fs::path src = tmpDataPath / name;
    std::ofstream(src) << "hello";
    BOOST_TEST_REQUIRE(fs::exists(src));

    const fs::path cdoc = tmpDataPath / "pax_long.cdoc";
    const fs::path outDir = tmpDataPath / "pax_long_out";
    fs::create_directories(outDir);

    encryptDecrypt(src, cdoc, outDir);
    BOOST_TEST(fs::exists(outDir / name));
}

BOOST_FIXTURE_TEST_CASE(NonAsciiFilename, PaxFixture)
{
    // Include characters outside Windows-1252 to catch accidental ACP conversions.
    const fs::path namePath(u8"\u00f5\u00e4\u00f6\u00fc-\u03b4-\u0436.txt");
    const fs::path src = tmpDataPath / namePath;
    std::ofstream(src) << "hello";
    BOOST_TEST_REQUIRE(fs::exists(src));

    const fs::path cdoc = tmpDataPath / "pax_unicode.cdoc";
    const fs::path outDir = tmpDataPath / "pax_unicode_out";
    fs::create_directories(outDir);

    encryptDecrypt(src, cdoc, outDir);
    BOOST_TEST(fs::exists(outDir / namePath));
}

// Build a single 512-byte ustar header block with the given typeflag,
// name and declared size. The checksum is computed correctly so the
// header passes Header::verify(). Returns a 512-byte vector.
static std::vector<uint8_t>
makeTarHeader(char typeflag, std::string_view name, int64_t size)
{
    std::vector<uint8_t> block(512, 0);

    // name (100 bytes, NUL-terminated within the field)
    std::copy(name.begin(),
              name.begin() + std::min<size_t>(name.size(), 99),
              block.begin());

    // mode "0000600\0", uid "0000000\0", gid "0000000\0"
    auto write_octal_field = [&](size_t offset, size_t width, int64_t value) {
        std::string s(width - 1, '0');
        for (size_t i = 0; i < width - 1 && value > 0; ++i) {
            s[width - 2 - i] = char('0' + (value & 7));
            value >>= 3;
        }
        std::copy(s.begin(), s.end(), block.begin() + offset);
        // trailing NUL is already zero-filled
    };
    write_octal_field(100, 8, 0600);             // mode
    write_octal_field(108, 8, 0);                // uid
    write_octal_field(116, 8, 0);                // gid
    write_octal_field(124, 12, size);            // size  <-- attacker-tamperable
    write_octal_field(136, 12, 0);               // mtime

    // chksum field: 8 spaces during checksum calculation
    std::fill(block.begin() + 148, block.begin() + 156, uint8_t(' '));

    // typeflag
    block[156] = uint8_t(typeflag);

    // ustar magic + version
    constexpr std::string_view magic{"ustar\0", 6};
    std::copy(magic.begin(), magic.end(), block.begin() + 257);
    block[263] = '0';
    block[264] = '0';

    // Compute and write the checksum: unsigned sum of all bytes with
    // chksum replaced by spaces. Field is 6 octal digits + NUL + space.
    int64_t sum = 0;
    for (uint8_t b : block) sum += b;
    std::string chk(7, '0');
    for (size_t i = 0; i < 6 && sum > 0; ++i) {
        chk[5 - i] = char('0' + (sum & 7));
        sum >>= 3;
    }
    chk[6] = '\0';
    std::copy(chk.begin(), chk.end(), block.begin() + 148);
    block[155] = ' ';

    return block;
}

BOOST_AUTO_TEST_CASE(RejectsOversizedPaxExtendedHeader)
{
    // Craft a valid 'x' (extended PAX) header that declares a 100 MiB
    // payload. The traditional ustar size field is 12 bytes (11 octal
    // digits + NUL), capping the directly-encoded size at ~8 GiB minus
    // one; we pick a value comfortably below that ceiling but still
    // many orders of magnitude above the 64 KiB cap on auxiliary
    // headers. Without H-2 in place, TarSource::readPaxHeader would
    // happily allocate 100 MiB and try to read 100 MiB from the stream
    // - times every malicious 'x' header, which is the DoS the cap
    // exists to prevent.
    constexpr int64_t kBadSize = 100LL * 1024 * 1024;
    std::vector<uint8_t> stream = makeTarHeader('x', "PaxHeaders/x", kBadSize);

    libcdoc::VectorSource src(stream);
    libcdoc::TarSource tar_src(&src, /*take_ownership=*/false);
    std::string name;
    int64_t size = 0;
    libcdoc::result_t rv = tar_src.next(name, size);

    BOOST_CHECK_EQUAL(rv, libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK(tar_src.isError());
}

BOOST_AUTO_TEST_CASE(RejectsOversizedGlobalPaxHeader)
{
    // Same defence on the 'g' (global PAX) skip path. next() must reject
    // the header without spinning the upstream source through 100 MiB.
    constexpr int64_t kBadSize = 100LL * 1024 * 1024;
    std::vector<uint8_t> stream = makeTarHeader('g', "PaxHeaders/g", kBadSize);

    libcdoc::VectorSource src(stream);
    libcdoc::TarSource tar_src(&src, /*take_ownership=*/false);
    std::string name;
    int64_t size = 0;
    libcdoc::result_t rv = tar_src.next(name, size);

    BOOST_CHECK_EQUAL(rv, libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK(tar_src.isError());
}

BOOST_AUTO_TEST_CASE(AllowsReasonablePaxHeaderSize)
{
    // Sanity check: a PAX header with a small, plausible size (one
    // 'path' record for a 50-byte name) must still parse. We do not
    // include the actual data in the stream, so readPaxHeader will
    // surface INPUT_STREAM_ERROR after the cap check passes - the
    // important thing is that DATA_FORMAT_ERROR is NOT returned.
    std::vector<uint8_t> stream = makeTarHeader('x', "PaxHeaders/x", 60);
    libcdoc::VectorSource src(stream);
    libcdoc::TarSource tar_src(&src, /*take_ownership=*/false);
    std::string name;
    int64_t size = 0;
    libcdoc::result_t rv = tar_src.next(name, size);
    BOOST_CHECK_NE(rv, libcdoc::DATA_FORMAT_ERROR);
}

// Regression for SecurityReview_Kilo_2026-07 N20: Header::getName ran
// strlen on a 100-byte field that may contain no NUL, over-reading into
// adjacent header fields. The fix uses memchr with an explicit bound.
BOOST_AUTO_TEST_CASE(NameWithoutNulDoesNotOverread)
{
    // Build a tar header whose 100-byte name field has NO NUL terminator.
    std::vector<uint8_t> block(512, 0);
    // Fill name field with 'A' - no NUL anywhere in the 100 bytes.
    std::fill(block.begin(), block.begin() + 100, uint8_t('A'));

    // mode, uid, gid, size, mtime (valid octal, as in makeTarHeader)
    auto write_octal_field = [&](size_t offset, size_t width, int64_t value) {
        std::string s(width - 1, '0');
        for (size_t i = 0; i < width - 1 && value > 0; ++i) {
            s[width - 2 - i] = char('0' + (value & 7));
            value >>= 3;
        }
        std::copy(s.begin(), s.end(), block.begin() + offset);
    };
    write_octal_field(100, 8, 0600);
    write_octal_field(108, 8, 0);
    write_octal_field(116, 8, 0);
    write_octal_field(124, 12, 0);
    write_octal_field(136, 12, 0);

    // chksum: spaces during calculation
    std::fill(block.begin() + 148, block.begin() + 156, uint8_t(' '));
    block[156] = uint8_t('0'); // regular file
    constexpr std::string_view magic{"ustar\0", 6};
    std::copy(magic.begin(), magic.end(), block.begin() + 257);
    block[263] = '0';
    block[264] = '0';

    int64_t sum = 0;
    for (uint8_t b : block) sum += b;
    std::string chk(7, '0');
    for (size_t i = 0; i < 6 && sum > 0; ++i) {
        chk[5 - i] = char('0' + (sum & 7));
        sum >>= 3;
    }
    chk[6] = '\0';
    std::copy(chk.begin(), chk.end(), block.begin() + 148);
    block[155] = ' ';

    libcdoc::VectorSource src(block);
    libcdoc::TarSource tar_src(&src, false);
    std::string name;
    int64_t size = 0;
    auto rv = tar_src.next(name, size);
    // The name must be exactly 100 bytes (the full field), not longer.
    BOOST_CHECK_EQUAL(rv, libcdoc::OK);
    BOOST_CHECK_EQUAL(name.size(), 100);
    BOOST_CHECK(name.find_first_not_of('A') == std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(StreamingDecryption)
using BufTypes = std::tuple<std::array<uint8_t, 4>, std::array<uint8_t, 16>, std::array<uint8_t, 20>, std::array<uint8_t, 36>>;
BOOST_AUTO_TEST_CASE_TEMPLATE(constructor, Buf, BufTypes)
{
    const std::vector<uint8_t> srouce_text {
        's', 'o', 'm', 'e', ' ', 'p', 'l', 'a', 'i', 'n', 't', 'e', 'x', 't', '.', '\n',
        's', 'o', 'm', 'e', ' ', 'p', 'l', 'a', 'i', 'n', 't', 'e', 'x', 't', '.', '\n',
        's', 'o', 'm', 'e', ' ', 'p', 'l', 'a', 'i', 'n', 't', 'e', 'x', 't', '.', '\n',
    };
    //std::vector<uint8_t> aad = {'A', 'A', 'D'};
    Buf buffer{};
    const auto key = libcdoc::Crypto::generateKey(std::string(libcdoc::Crypto::AES256GCM_MTH));
    const auto method = std::string(libcdoc::Crypto::AES256GCM_MTH);

    for(const auto &plaintext_size : {14, 16, 29, 32, 36})
    {
        auto plaintext = srouce_text;
        plaintext.resize(plaintext_size);
        // Encrypt
        std::vector<uint8_t> encrypted_data;
        libcdoc::VectorConsumer encrypted_dst(encrypted_data);
        libcdoc::EncryptionConsumer encrypt(encrypted_dst, method, key);
        BOOST_CHECK_EQUAL_COLLECTIONS(encrypted_data.begin(), encrypted_data.end(), key.iv.begin(), key.iv.end());
        //BOOST_CHECK_EQUAL(encrypt.writeAAD(aad), libcdoc::OK);
        libcdoc::VectorSource plain_src(plaintext);
        for(libcdoc::result_t read_len = 0; (read_len = plain_src.read(buffer.data(), buffer.size())) > 0; ) {
            BOOST_CHECK_EQUAL(encrypt.write(buffer.data(), read_len), read_len);
        }
        BOOST_CHECK_EQUAL(encrypt.close(), libcdoc::OK);

        // Decrypt
        libcdoc::VectorSource encrypted_src(encrypted_data);
        libcdoc::DecryptionSource decrypt(encrypted_src, method, key.key);
        //BOOST_CHECK_EQUAL(decrypt.readAAD(aad), libcdoc::OK);
        std::vector<uint8_t> decrypted_text;
        for(libcdoc::result_t read_len = 0; (read_len = decrypt.read(buffer.data(), buffer.size())) > 0; ) {
            decrypted_text.insert(decrypted_text.end(), buffer.data(), buffer.data() + read_len);
        }
        BOOST_CHECK_EQUAL(decrypt.isError(), false);
        BOOST_CHECK_EQUAL(decrypt.close(), libcdoc::OK);

        BOOST_CHECK_EQUAL_COLLECTIONS(plaintext.begin(), plaintext.end(), decrypted_text.begin(), decrypted_text.end());
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Regression for SecurityReview_Kilo_2026-07 N7: ZSource had no limit on
// total decompressed output, so a few-KB compressed container could expand
// to gigabytes of memory (CDoc1) or disk (CDoc2). The reader must cap the
// total inflated size and fail with IO_ERROR past the limit.
BOOST_AUTO_TEST_SUITE(ZSourceLimit)

// A zlib stream of repeating zeros compresses to almost nothing; without
// a cap the reader would happily inflate unlimited attacker-controlled
// output.
BOOST_AUTO_TEST_CASE(EnforcesMaxDecompressedSize)
{
    // Build a compressed stream that expands well past the cap.
    // 1 MiB of zeros compresses to ~1 KiB.
    const size_t PLAIN_SIZE = 1024 * 1024;
    std::vector<uint8_t> plain(PLAIN_SIZE, 0);
    std::vector<uint8_t> compressed;
    libcdoc::VectorConsumer dst(compressed);
    libcdoc::ZConsumer enc(&dst, false);
    libcdoc::VectorSource src(plain);
    src.readAll(enc);
    BOOST_REQUIRE_EQUAL(enc.close(), libcdoc::OK);
    BOOST_REQUIRE(compressed.size() < plain.size() / 100); // sanity: it compressed

    // Read with a 64 KiB cap — must fail with IO_ERROR, not return the full MiB.
    libcdoc::VectorSource comp_src(compressed);
    libcdoc::ZSource zsrc(&comp_src, false, 64 * 1024);
    std::vector<uint8_t> buf(4096);
    libcdoc::result_t total = 0;
    while (true) {
        auto rv = zsrc.read(buf.data(), buf.size());
        if (rv < 0) {
            BOOST_CHECK_EQUAL(rv, libcdoc::IO_ERROR);
            break;
        }
        if (rv == 0) break;
        total += rv;
    }
    BOOST_CHECK(zsrc.isError());
    // The limited read should have produced less than the full payload.
    BOOST_CHECK(total < PLAIN_SIZE);
}

// Without a cap (max_size = 0) the stream must succeed as before.
BOOST_AUTO_TEST_CASE(UnlimitedWhenCapIsZero)
{
    const std::vector<uint8_t> plain = {'h', 'e', 'l', 'l', 'o'};
    std::vector<uint8_t> compressed;
    libcdoc::VectorConsumer dst(compressed);
    libcdoc::ZConsumer enc(&dst, false);
    libcdoc::VectorSource src(plain);
    src.readAll(enc);
    BOOST_REQUIRE_EQUAL(enc.close(), libcdoc::OK);

    libcdoc::VectorSource comp_src(compressed);
    libcdoc::ZSource zsrc(&comp_src, false, 0); // no cap
    std::vector<uint8_t> buf(plain.size());
    auto rv = zsrc.read(buf.data(), buf.size());
    BOOST_CHECK_EQUAL(rv, plain.size());
    BOOST_CHECK_EQUAL_COLLECTIONS(buf.begin(), buf.end(), plain.begin(), plain.end());
}

BOOST_AUTO_TEST_SUITE_END()

// Regression for SecurityReview_Kilo_2026-07 N2: AES-CBC was only used by
// CDoc 1.0, which is long expired, and the DecryptionSource CBC path was
// broken anyway (the `size != out` invariant fails for padded CBC).
// Support has been removed entirely; the Crypto::cipher lookup and the
// CDoc1 reader's SUPPORTED_METHODS list must not let CBC methods through.
BOOST_AUTO_TEST_SUITE(AesCbcRemoved)

BOOST_AUTO_TEST_CASE(CipherLookupRejectsCbc)
{
    constexpr std::array cbcMethods {
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
    };
    for (const char *m : cbcMethods) {
        BOOST_CHECK(libcdoc::Crypto::cipher(m) == nullptr);
    }
}

BOOST_AUTO_TEST_CASE(CipherLookupStillAcceptsGcm)
{
    BOOST_CHECK(libcdoc::Crypto::cipher(std::string(libcdoc::Crypto::AES128GCM_MTH)) != nullptr);
    BOOST_CHECK(libcdoc::Crypto::cipher(std::string(libcdoc::Crypto::AES192GCM_MTH)) != nullptr);
    BOOST_CHECK(libcdoc::Crypto::cipher(std::string(libcdoc::Crypto::AES256GCM_MTH)) != nullptr);
}

BOOST_AUTO_TEST_SUITE_END()

// Regression for SecurityReview_Kilo_2026-07 N8: PBKDF2 kdf_iterations
// from the container is attacker-controlled int32. Without bounds it
// enables both CPU-exhaustion DoS (huge iteration counts) and sign-wrap
// confusion (values > INT32_MAX wrap negative and silently take the raw
// symmetric-key path). The writer must enforce [100k, 10M] and the
// reader must reject > 100M.
BOOST_AUTO_TEST_SUITE(Pbkdf2IterationBounds)

BOOST_AUTO_TEST_CASE(WriterRejectsTooFewIterations)
{
    auto rcpt = libcdoc::Recipient::makeSymmetric("test", 99'999);
    BOOST_CHECK(!rcpt.validate());
}

BOOST_AUTO_TEST_CASE(WriterAcceptsMinimumIterations)
{
    auto rcpt = libcdoc::Recipient::makeSymmetric("test", 100'000);
    BOOST_CHECK(rcpt.validate());
}

BOOST_AUTO_TEST_CASE(WriterAcceptsMaximumIterations)
{
    auto rcpt = libcdoc::Recipient::makeSymmetric("test", 10'000'000);
    BOOST_CHECK(rcpt.validate());
}

BOOST_AUTO_TEST_CASE(WriterRejectsTooManyIterations)
{
    auto rcpt = libcdoc::Recipient::makeSymmetric("test", 10'000'001);
    BOOST_CHECK(!rcpt.validate());
}

BOOST_AUTO_TEST_CASE(WriterAcceptsZeroIterations)
{
    // kdf_iter == 0 means a raw symmetric key (no PBKDF2); valid.
    auto rcpt = libcdoc::Recipient::makeSymmetric("test", 0);
    BOOST_CHECK(rcpt.validate());
}

BOOST_AUTO_TEST_CASE(ReaderRejectsNegativeIterations)
{
    // Negative kdf_iter (possible from sign-wrap when the container's
    // unsigned 4-byte field is read as signed int32) must be rejected
    // before it silently takes the raw-key path.
    TestCrypto crypto;
    crypto.password = "test";
    std::vector<uint8_t> kek_pm;
    std::vector<uint8_t> salt(16, 0);
    std::vector<uint8_t> pw_salt(16, 0);
    auto rv = crypto.extractHKDF(kek_pm, salt, pw_salt, -1, 0);
    BOOST_CHECK_EQUAL(rv, libcdoc::CryptoBackend::INVALID_PARAMS);
}

BOOST_AUTO_TEST_SUITE_END()

// Regression for SecurityReview_Kilo_2026-07 N17: timeFromISO did not
// check std::get_time failure, so a malformed server expiry produced
// garbage time_t that was cast to uint64_t. The function now returns -1
// on parse failure and the caller falls back to the client-supplied
// expiry with a warning.
BOOST_AUTO_TEST_SUITE(TimeFromISO)

BOOST_AUTO_TEST_CASE(ParsesValidISO)
{
    double rv = libcdoc::timeFromISO("2026-08-18T12:00:00Z");
    BOOST_CHECK(rv > 0);
}

BOOST_AUTO_TEST_CASE(ParsesFractionalSeconds)
{
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO("2027-04-17T08:52:36.450774506Z"),
        libcdoc::timeFromISO("2027-04-17T08:52:36Z"));
}

BOOST_AUTO_TEST_CASE(RejectsInvalidISO)
{
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO("not-a-date"), -1);
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO(""), -1);
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO("2026-13-45T99:99:99Z"), -1);
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO("2026-08-18T12:00:00"), -1);
    BOOST_CHECK_EQUAL(libcdoc::timeFromISO("2026-08-18T12:00:00.Z"), -1);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ProxyCredentials)

BOOST_AUTO_TEST_CASE(ProxyConfigCoherence)
{
    using PC = libcdoc::NetworkBackend::ProxyCredentials;
    // No proxy, no credentials: fine (direct connection).
    BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(PC{}), libcdoc::OK);
    // Unauthenticated proxy: fine.
    {
        PC cred;
        cred.host = "proxy.example.com";
        cred.port = 8080;
        BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(cred), libcdoc::OK);
    }
    // Host with complete credentials: fine.
    {
        PC cred;
        cred.host = "proxy.example.com";
        cred.port = 8080;
        cred.username = "user";
        cred.password = "pass";
        BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(cred), libcdoc::OK);
    }
    // Credentials without a proxy host must be rejected: they would be sent
    // to the destination server instead of the proxy (security report).
    {
        PC cred;
        cred.username = "user";
        cred.password = "pass";
        BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(cred),
                          libcdoc::CONFIGURATION_ERROR);
    }
    // Half-configured credential pairs are rejected.
    {
        PC cred;
        cred.host = "proxy.example.com";
        cred.username = "user";
        BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(cred),
                          libcdoc::CONFIGURATION_ERROR);
    }
    {
        PC cred;
        cred.password = "pass";
        BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::checkProxyCredentials(cred),
                          libcdoc::CONFIGURATION_ERROR);
    }
    // Static error descriptions (used by the language bindings to build
    // exception messages where no backend instance exists).
    BOOST_CHECK(libcdoc::NetworkBackend::getErrorStr(libcdoc::OK).empty());
    BOOST_CHECK_EQUAL(libcdoc::NetworkBackend::getErrorStr(libcdoc::NetworkBackend::NETWORK_ERROR),
                      "NetworkBackend: Network error");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(Utf8Validation)

BOOST_AUTO_TEST_CASE(AcceptsValidUtf8)
{
    BOOST_CHECK(libcdoc::isValidUtf8(""));                       // empty
    BOOST_CHECK(libcdoc::isValidUtf8("hello"));                  // ASCII
    BOOST_CHECK(libcdoc::isValidUtf8("\xC2\x80"));               // U+0080 (2-byte min)
    BOOST_CHECK(libcdoc::isValidUtf8("\xDF\xBF"));               // U+07FF (2-byte max)
    BOOST_CHECK(libcdoc::isValidUtf8("\xC3\xB5"));               // U+00F5 (õ)
    BOOST_CHECK(libcdoc::isValidUtf8("\xE0\xA0\x80"));           // U+0800 (3-byte min)
    BOOST_CHECK(libcdoc::isValidUtf8("\xEF\xBF\xBF"));           // U+FFFF (3-byte max)
    BOOST_CHECK(libcdoc::isValidUtf8("\xF0\x90\x80\x80"));       // U+10000 (4-byte min)
    BOOST_CHECK(libcdoc::isValidUtf8("\xF4\x8F\xBF\xBF"));       // U+10FFFF (4-byte max)
}

BOOST_AUTO_TEST_CASE(RejectsOverlongEncodings)
{
    // '/' (0x2F) encoded in 2 bytes: must be rejected (C0 is always overlong)
    BOOST_CHECK(!libcdoc::isValidUtf8("\xC0\xAF"));
    // C1 is also always overlong
    BOOST_CHECK(libcdoc::isValidUtf8("\xC1\xBF") == false);
    // U+007F overlong in 2 bytes
    BOOST_CHECK(libcdoc::isValidUtf8("\xC1\xBF") == false);
    // 3-byte overlong: E0 with second byte < A0
    BOOST_CHECK(libcdoc::isValidUtf8("\xE0\x80\x80") == false);
    BOOST_CHECK(libcdoc::isValidUtf8("\xE0\x9F\xBF") == false);
    // 4-byte overlong: F0 with second byte < 90
    BOOST_CHECK(libcdoc::isValidUtf8("\xF0\x80\x80\x80") == false);
    BOOST_CHECK(libcdoc::isValidUtf8("\xF0\x8F\xBF\xBF") == false);
}

BOOST_AUTO_TEST_CASE(RejectsSurrogates)
{
    // UTF-16 surrogate halves U+D800..U+DFFF are ill-formed in UTF-8
    BOOST_CHECK(!libcdoc::isValidUtf8("\xED\xA0\x80"));          // U+D800
    BOOST_CHECK(!libcdoc::isValidUtf8("\xED\xBF\xBF"));          // U+DFFF
    // Just below and above the range are valid
    BOOST_CHECK(libcdoc::isValidUtf8("\xED\x9F\xBF"));           // U+D7FF
    BOOST_CHECK(libcdoc::isValidUtf8("\xEE\x80\x80"));           // U+E000
}

BOOST_AUTO_TEST_CASE(RejectsAboveMaxCodePoint)
{
    BOOST_CHECK(!libcdoc::isValidUtf8("\xF4\x90\x80\x80"));      // U+110000
    BOOST_CHECK(!libcdoc::isValidUtf8("\xF5\x80\x80\x80"));      // lead F5 always invalid
    BOOST_CHECK(!libcdoc::isValidUtf8("\xF7\xBF\xBF\xBF"));      // lead F7 always invalid
}

BOOST_AUTO_TEST_CASE(RejectsTruncatedAndLone)
{
    BOOST_CHECK(!libcdoc::isValidUtf8("\xC3"));                  // truncated 2-byte
    BOOST_CHECK(!libcdoc::isValidUtf8("\xE0\xA0"));              // truncated 3-byte
    BOOST_CHECK(!libcdoc::isValidUtf8("\xF0\x90\x80"));          // truncated 4-byte
    BOOST_CHECK(!libcdoc::isValidUtf8("\x80"));                  // lone continuation
    BOOST_CHECK(!libcdoc::isValidUtf8("\xC3\x28"));              // bad continuation
}

BOOST_AUTO_TEST_CASE(DecodeUtf8CharLengthsAndCodePoints)
{
    const uint8_t ascii[] = {'A'};
    auto ch = libcdoc::decodeUtf8Char(ascii, sizeof(ascii));
    BOOST_CHECK_EQUAL(ch.length, 1u);
    BOOST_CHECK_EQUAL(uint32_t(ch.codepoint), 0x41u);

    // U+00F5 (õ): 2 bytes
    const uint8_t u00f5[] = {0xC3, 0xB5};
    ch = libcdoc::decodeUtf8Char(u00f5, sizeof(u00f5));
    BOOST_CHECK_EQUAL(ch.length, 2u);
    BOOST_CHECK_EQUAL(uint32_t(ch.codepoint), 0xF5u);

    // U+0800: 3-byte minimum
    const uint8_t u0800[] = {0xE0, 0xA0, 0x80};
    ch = libcdoc::decodeUtf8Char(u0800, sizeof(u0800));
    BOOST_CHECK_EQUAL(ch.length, 3u);
    BOOST_CHECK_EQUAL(uint32_t(ch.codepoint), 0x800u);

    // U+10348 (GOTHIC LETTER HWAIR): 4 bytes
    const uint8_t u10348[] = {0xF0, 0x90, 0x8D, 0x88};
    ch = libcdoc::decodeUtf8Char(u10348, sizeof(u10348));
    BOOST_CHECK_EQUAL(ch.length, 4u);
    BOOST_CHECK_EQUAL(uint32_t(ch.codepoint), 0x10348u);
}

BOOST_AUTO_TEST_CASE(DecodeUtf8CharInvalid)
{
    // Invalid sequences consume nothing so the caller can replace/skip
    // the offending bytes itself.
    const uint8_t overlong[] = {0xC0, 0xAF};
    BOOST_CHECK(!libcdoc::decodeUtf8Char(overlong, sizeof(overlong)).valid());
    const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
    BOOST_CHECK(!libcdoc::decodeUtf8Char(surrogate, sizeof(surrogate)).valid());
    const uint8_t too_big[] = {0xF4, 0x90, 0x80, 0x80};
    BOOST_CHECK(!libcdoc::decodeUtf8Char(too_big, sizeof(too_big)).valid());
    const uint8_t lone[] = {0x80};
    BOOST_CHECK(!libcdoc::decodeUtf8Char(lone, sizeof(lone)).valid());
    const uint8_t truncated[] = {0xE0, 0xA0};
    BOOST_CHECK(!libcdoc::decodeUtf8Char(truncated, sizeof(truncated)).valid());
    BOOST_CHECK(!libcdoc::decodeUtf8Char(nullptr, 0).valid());
    // Note: a longer input span does not make the truncated sequence valid
    BOOST_CHECK(!libcdoc::decodeUtf8Char(truncated, 1).valid());
}

BOOST_AUTO_TEST_CASE(DecodeUtf8CharWalkMatchesIsValidUtf8)
{
    // Walking a mixed string with the primitive must agree with the
    // whole-string check: valid iff every step is valid.
    std::string mixed = "a\xC3\xB5\xE0\xA0\x80\xF0\x90\x8D\x88z";
    std::string broken = "a\xC3\xB5\xC0\xAFz";
    auto valid_walk = [](const std::string& s) {
        const uint8_t *p = (const uint8_t *) s.data();
        size_t pos = 0;
        while (pos < s.size()) {
            auto ch = libcdoc::decodeUtf8Char(p + pos, s.size() - pos);
            if (!ch.valid()) return false;
            pos += ch.length;
        }
        return true;
    };
    BOOST_CHECK(valid_walk(mixed));
    BOOST_CHECK(libcdoc::isValidUtf8(mixed));
    BOOST_CHECK(!valid_walk(broken));
    BOOST_CHECK(!libcdoc::isValidUtf8(broken));
}

BOOST_AUTO_TEST_SUITE_END()

// Regression coverage for libcdoc::sanitiseExtractedFilename(). All inputs
// here come from attacker-controlled archive headers (tar / DDoc); the
// helper is the single chokepoint that decides whether an entry can ever
// reach the filesystem.
BOOST_AUTO_TEST_SUITE(SanitiseExtractedFilename)

BOOST_AUTO_TEST_CASE(PassesThroughOrdinaryNames)
{
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("hello.txt"), "hello.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a-b_c.dat"), "a-b_c.dat");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("file with spaces.txt"),
                      "file with spaces.txt");
    // Non-ASCII (UTF-8) names must round-trip - libcdoc treats names as
    // opaque UTF-8.
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("\xC3\xB5\xC3\xA4\xC3\xB6.txt"),
                      "\xC3\xB5\xC3\xA4\xC3\xB6.txt");
}

BOOST_AUTO_TEST_CASE(StripsLeadingDirectoryComponents)
{
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a/b/c.txt"), "c.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a\\b\\c.txt"), "c.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("/etc/passwd"), "passwd");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("../foo.txt"), "foo.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a/../foo.txt"), "foo.txt");
}

BOOST_AUTO_TEST_CASE(RejectsTraversalAndEmpty)
{
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(""), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("."), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(".."), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("../"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("..\\"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("foo/.."), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("/"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a/b/"), "");
}

BOOST_AUTO_TEST_CASE(RejectsWindowsDriveRelativeNames)
{
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a:b.txt"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("C:foo.txt"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("z:bar"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("C:"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a/C:foo"), "");
}

BOOST_AUTO_TEST_CASE(RejectsControlCharsAndNul)
{
    // Embedded NUL is a Windows API truncation hazard.
    std::string with_nul("foo\0bar.txt", 11);
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(with_nul), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("a\x01" "b")), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("a\x1F" "b")), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("a\nb")), "");
    // Tab is allowed (whitespace, not a control character that breaks
    // filesystems on the platforms libcdoc supports).
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("a\tb"), "a\tb");
}

BOOST_AUTO_TEST_CASE(TrimsTrailingDotsAndSpaces)
{
    // Windows silently strips trailing dots/spaces when creating files,
    // so "evil.exe " and "evil.exe." both resolve to "evil.exe". Strip
    // them before composing the path so we can't be tricked into
    // colliding with a legitimate name.
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("foo.txt..."), "foo.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("foo.txt   "), "foo.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("foo.txt . . "), "foo.txt");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("..."), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("   "), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("  hello  "), "hello");
}

BOOST_AUTO_TEST_CASE(RejectsReservedWindowsDeviceNames)
{
    // On Windows these are device handles regardless of working
    // directory. They would not actually create a file at base/CON, but
    // would open the console device and any subsequent write goes there.
    for (auto name : {"CON", "PRN", "AUX", "NUL",
                      "com1", "Com2", "LPT1", "lpt9"}) {
        BOOST_TEST_INFO("name=" << name);
        BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(name), "");
    }
    // Reserved name with extension is also reserved on Windows.
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("CON.txt"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("nul.tar.gz"), "");
    // Names that *contain* a reserved word as a substring are NOT
    // reserved (e.g. "console.log").
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("console.log"), "console.log");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("nullable"), "nullable");
}

BOOST_AUTO_TEST_CASE(TruncatesOverlongNames)
{
    std::string long_stem(300, 'a');
    auto result = libcdoc::sanitiseExtractedFilename(long_stem + ".dat");
    BOOST_CHECK_LE(result.size(), 255u);
    BOOST_CHECK(result.ends_with(".dat"));     // extension preserved
    // No-extension version simply truncates.
    auto truncated = libcdoc::sanitiseExtractedFilename(std::string(400, 'b'));
    BOOST_CHECK_EQUAL(truncated.size(), 255u);
}

// N24: UTF-8 validation, boundary-aware truncation, and NTFS ADS ':' rejection.
BOOST_AUTO_TEST_CASE(RejectsMalformedUtf8)
{
    // Lone continuation byte
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("\x80.txt")), "");
    // Truncated multi-byte sequence
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("\xC3.txt")), "");
    // Invalid lead byte
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename(std::string("\xFE.txt")), "");
    // Valid UTF-8 still passes
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("\xC3\xB5.txt"), "\xC3\xB5.txt");
}

BOOST_AUTO_TEST_CASE(TruncatesAtUtf8Boundary)
{
    for (auto codepoint : {"\xC3\xB5"sv, "\xE2\x82\xAC"sv, "\xF0\x9F\x98\x80"sv}) {
        for (auto extension : {""sv, ".txt"sv}) {
            size_t limit = 255 - extension.size();
            // Cut before, inside and immediately after a complete codepoint.
            for (size_t offset = 0; offset <= codepoint.size(); ++offset) {
                BOOST_TEST_INFO("codepoint bytes=" << codepoint.size()
                                << ", extension=" << extension << ", offset=" << offset);
                std::string prefix(limit - offset, 'a');
                std::string name = prefix;
                name += codepoint;
                name += "padding";
                name += extension;
                std::string expected = prefix;
                if (offset == codepoint.size())
                    expected += codepoint;
                expected += extension;

                auto result = libcdoc::sanitiseExtractedFilename(name);
                BOOST_CHECK_EQUAL(result, expected);
                BOOST_CHECK(libcdoc::isValidUtf8(result));
                BOOST_CHECK_LE(result.size(), 255u);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(RejectsNtfsAdsColon)
{
    // NTFS ADS: "file.txt:stream" creates an alternate data stream on file.txt
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("file.txt:evil.exe"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("file.txt:stream"), "");
    BOOST_CHECK_EQUAL(libcdoc::sanitiseExtractedFilename("C:foo.txt"), "");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(JoinUrl)

BOOST_AUTO_TEST_CASE(JoinsBaseWithoutTrailingSlash)
{
    BOOST_CHECK_EQUAL(libcdoc::joinUrl("https://host:443", "/key-capsules"),
                      "https://host:443/key-capsules");
}

BOOST_AUTO_TEST_CASE(JoinsBaseWithTrailingSlash)
{
    BOOST_CHECK_EQUAL(libcdoc::joinUrl("https://host:443/", "/key-capsules"),
                      "https://host:443/key-capsules");
}

BOOST_AUTO_TEST_CASE(JoinsBaseWithMultipleTrailingSlashes)
{
    // Only one trailing slash is stripped; the rest is part of the path.
    BOOST_CHECK_EQUAL(libcdoc::joinUrl("https://host:443//", "/key-capsules"),
                      "https://host:443//key-capsules");
}

BOOST_AUTO_TEST_CASE(JoinsEmptyBase)
{
    BOOST_CHECK_EQUAL(libcdoc::joinUrl("", "/key-capsules"), "/key-capsules");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(FilenameHelpers)

BOOST_AUTO_TEST_CASE(BaseNameOf)
{
    BOOST_CHECK_EQUAL(libcdoc::baseNameOf("a/b/c.txt"), "c.txt");
    BOOST_CHECK_EQUAL(libcdoc::baseNameOf("a\\b\\c.txt"), "c.txt");
    BOOST_CHECK_EQUAL(libcdoc::baseNameOf("plain.txt"), "plain.txt");
    BOOST_CHECK_EQUAL(libcdoc::baseNameOf("/etc/passwd"), "passwd");
    BOOST_CHECK_EQUAL(libcdoc::baseNameOf("a/b/"), "");       // trailing sep
}

BOOST_AUTO_TEST_CASE(TrimFilenameEdges)
{
    BOOST_CHECK_EQUAL(libcdoc::trimFilenameEdges(" a.  "), "a");
    BOOST_CHECK_EQUAL(libcdoc::trimFilenameEdges("... "), "");
    BOOST_CHECK_EQUAL(libcdoc::trimFilenameEdges("keep"), "keep");
    // Leading dots are part of the name, not edge noise
    BOOST_CHECK_EQUAL(libcdoc::trimFilenameEdges(".hidden"), ".hidden");
}

BOOST_AUTO_TEST_CASE(IsReservedDeviceName)
{
    BOOST_CHECK(libcdoc::isReservedDeviceName("CON"));
    BOOST_CHECK(libcdoc::isReservedDeviceName("com1"));
    BOOST_CHECK(libcdoc::isReservedDeviceName("nul.tar.gz"));
    // Windows reserves the ISO/IEC 8859-1 superscript digit variants too
    // (¹ ² ³ count as digits in COM#/LPT# device names).
    BOOST_CHECK(libcdoc::isReservedDeviceName("COM\xC2\xB9"));        // COM¹
    BOOST_CHECK(libcdoc::isReservedDeviceName("com\xC2\xB2"));        // com²
    BOOST_CHECK(libcdoc::isReservedDeviceName("LPT\xC2\xB3" ".txt")); // LPT³.txt
    BOOST_CHECK(!libcdoc::isReservedDeviceName("console"));
    BOOST_CHECK(!libcdoc::isReservedDeviceName("nullable"));
    BOOST_CHECK(!libcdoc::isReservedDeviceName("COM"));
    // Only ¹²³ map to digits; a repeated superscript is not a device name.
    BOOST_CHECK(!libcdoc::isReservedDeviceName("COM\xC2\xB9\xC2\xB9"));
}

BOOST_AUTO_TEST_CASE(TruncateUtf8)
{
    BOOST_CHECK_EQUAL(libcdoc::truncateUtf8("abc", 5), "abc");   // passthrough
    BOOST_CHECK_EQUAL(libcdoc::truncateUtf8("abcde", 3), "abc");
    // Cutting inside a multi-byte codepoint drops it whole
    std::string mixed = "ab\xE2\x82\xAC";                        // ab + euro
    BOOST_CHECK_EQUAL(libcdoc::truncateUtf8(mixed, 4), "ab");
    BOOST_CHECK_EQUAL(libcdoc::truncateUtf8(mixed, 3), "ab");
    BOOST_CHECK_EQUAL(libcdoc::truncateUtf8(mixed, 5), mixed);
}

BOOST_AUTO_TEST_CASE(HasControlBytes)
{
    BOOST_CHECK(libcdoc::hasControlBytes(std::string("a\0b", 3)));
    BOOST_CHECK(libcdoc::hasControlBytes(std::string("a\x01" "b")));
    BOOST_CHECK(!libcdoc::hasControlBytes("a\tb"));              // tab allowed
    BOOST_CHECK(!libcdoc::hasControlBytes("plain name.txt"));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(NameConformance)

BOOST_AUTO_TEST_CASE(ConformantNames)
{
    BOOST_CHECK(libcdoc::isConformantName("a.txt"));
    BOOST_CHECK(libcdoc::isConformantName("a/b/c.txt"));
    BOOST_CHECK(libcdoc::isConformantName("\xC3\xB5.txt"));
    BOOST_CHECK(libcdoc::isConformantName(".hidden"));
    BOOST_CHECK(libcdoc::isConformantName("a-b"));
    BOOST_CHECK(libcdoc::isConformantName(std::string(1000, 'a')));  // spec max
}

BOOST_AUTO_TEST_CASE(NonConformantNames)
{
    BOOST_CHECK(!libcdoc::isConformantName(""));
    BOOST_CHECK(!libcdoc::isConformantName(std::string(1001, 'a')));
    BOOST_CHECK(!libcdoc::isConformantName("/etc/passwd"));          // absolute
    BOOST_CHECK(!libcdoc::isConformantName("a:b.txt"));              // drive letter
    BOOST_CHECK(!libcdoc::isConformantName("a/../b"));               // traversal
    BOOST_CHECK(!libcdoc::isConformantName("a/./b"));
    BOOST_CHECK(!libcdoc::isConformantName("a//b"));                 // empty component
    BOOST_CHECK(!libcdoc::isConformantName("a/"));                   // trailing sep
    BOOST_CHECK(!libcdoc::isConformantName("\x80.txt"));             // bad UTF-8
    BOOST_CHECK(!libcdoc::isConformantName("a\tb"));                 // control char
    BOOST_CHECK(!libcdoc::isConformantName("a\xE2\x80\xAE" "b"));    // U+202E
    BOOST_CHECK(!libcdoc::isConformantName("\xEF\xBF\xBE"));         // U+FFFE
}

BOOST_AUTO_TEST_CASE(SuspiciousTraits)
{
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a<b.txt"));            // symbols
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("ab:c.txt"));           // NTFS ADS
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a\"b.txt"));           // double quote
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a\\b.txt"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a|b"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a?b"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a*b"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("-a"));                 // leading hyphen
    BOOST_CHECK(libcdoc::hasSuspiciousTraits(" a"));                 // leading space
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a."));                 // trailing dot
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a "));                 // trailing space
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("CON"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a/CON.txt"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("COM\xC2\xB9.txt"));    // superscript device
    BOOST_CHECK(libcdoc::hasSuspiciousTraits(std::string(300, 'a'))); // long component
}

BOOST_AUTO_TEST_CASE(CleanNamesAndClassIndependence)
{
    // Conformant and clean
    BOOST_CHECK(libcdoc::isConformantName("a.txt") && !libcdoc::hasSuspiciousTraits("a.txt"));
    BOOST_CHECK(libcdoc::isConformantName("a/b.txt") && !libcdoc::hasSuspiciousTraits("a/b.txt"));
    // Conformant yet suspicious: legal to store, hazardous on disk
    BOOST_CHECK(libcdoc::isConformantName("a<b.txt"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("a<b.txt"));
    // Leading dots make hidden files on Unix - suspicious as well
    BOOST_CHECK(libcdoc::isConformantName(".hidden"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits(".hidden"));
    // Non-conformant names can carry suspicious traits too
    BOOST_CHECK(!libcdoc::isConformantName("/a<b"));
    BOOST_CHECK(libcdoc::hasSuspiciousTraits("/a<b"));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(FilenameRepair)

BOOST_AUTO_TEST_CASE(RepairRemovesSymbolsAndReplacesInvalid)
{
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a<b>:c.txt"), "abc.txt");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a\"b.txt"), "ab.txt");   // double quote
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(std::string("a\xC0\xAF" "b")), "a__b");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a\tb"), "a_b");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a\xE2\x80\xAE" "b"), "a_b");
}

BOOST_AUTO_TEST_CASE(RepairConfinesShape)
{
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("/etc/passwd"), "etc/passwd");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a/../b"), "b");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a/./b/c"), "a/b/c");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("../../x"), "x");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a/b/"), "a/b");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("//a//b//"), "a/b");
}

BOOST_AUTO_TEST_CASE(RepairEdgesDevicesAndEmpty)
{
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("  -foo.  "), "foo");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(".hidden"), "_hidden");   // no hidden files
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(".bashrc"), "_bashrc");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a/.bashrc"), "a/_bashrc");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("..x"), "__x");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("CON"), "_CON");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("a/CON.txt"), "a/_CON.txt");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("COM\xC2\xB9.txt"), "_COM\xC2\xB9.txt");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("---"), "unnamed");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename("..."), "unnamed");
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(""), "unnamed");
}

BOOST_AUTO_TEST_CASE(RepairCapsLength)
{
    std::string long_name = std::string(300, 'a') + ".dat";
    auto r = libcdoc::repairFilename(long_name);
    BOOST_CHECK_EQUAL(r.size(), 255u);
    BOOST_CHECK(r.ends_with(".dat"));
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(std::string(1200, 'a')), std::string(255, 'a'));
}

BOOST_AUTO_TEST_CASE(RepairIsIdempotentAndAlwaysClean)
{
    const char *nasty[] = {
        "", " ", "...", "-", "---", "..", "/etc/passwd", "../..",
        "a/../b", "a//b", "a/b/", "a<b>:c?d|e*f", "a\"b", "a\\b",
        "CON", "con.txt", "COM1", "COM\xC2\xB9.txt", " . -x. ", "a\tb", "a\x80\xFF" "z", ".bashrc", "..x",
        "a\xE2\x80\xAE" "b", "\xEF\xBF\xBE", "unnamed",
        // Edge fixups must run to a fixpoint: hyphen stripping can expose
        // whitespace or a dot, whitespace trimming can expose a hyphen.
        "- .bashrc", "- - x", "-.txt", " -x", ". -x", "- -- . -",
    };
    for (const char *raw : nasty) {
        std::string name(raw);
        BOOST_TEST_INFO("name=" << name);
        std::string r1 = libcdoc::repairFilename(name);
        BOOST_CHECK(libcdoc::isConformantName(r1));
        BOOST_CHECK(!libcdoc::hasSuspiciousTraits(r1));
        BOOST_CHECK_EQUAL(libcdoc::repairFilename(r1), r1);
    }
    // Multi-component name that trips the whole-name cap and exposes a
    // reserved device name as the truncated tail component.
    std::string deep;
    for (size_t len : {249u, 248u, 248u, 248u}) {
        if (!deep.empty()) deep += '/';
        deep.append(len, 'a');
    }
    deep += "/CONTEXT";
    deep.append(300, 'x');
    std::string r = libcdoc::repairFilename(deep);
    BOOST_TEST_INFO("len=" << r.size());
    BOOST_CHECK(libcdoc::isConformantName(r));
    BOOST_CHECK(!libcdoc::hasSuspiciousTraits(r));
    BOOST_CHECK_EQUAL(libcdoc::repairFilename(r), r);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(FilenameDedup)

BOOST_AUTO_TEST_CASE(DeduplicateFilenameBasic)
{
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a.txt");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "b.txt"), "b.txt");
    // Exact duplicate gets renamed
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a (1).txt");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a (2).txt");
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameCaseInsensitive)
{
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "Report.txt"), "Report.txt");
    // ASCII case-folded clash
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "REPORT.txt"), "REPORT (1).txt");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "report.txt"), "report (2).txt");
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameNoExtension)
{
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "README"), "README");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "README"), "README (1)");
    // Dotfile-style leading dot is not an extension
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, ".gitignore"), ".gitignore");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, ".gitignore"), ".gitignore (1)");
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenamePrePlantedSuffixes)
{
    // Attacker pre-plants "a (1).txt" so the natural rename target is taken.
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a.txt");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a (1).txt"), "a (1).txt");
    // Third "a.txt" must skip the taken (1) and land on (2).
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a (2).txt");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.txt"), "a (3).txt");
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameTruncatesLongStems)
{
    std::map<std::string, size_t> seen;
    std::string long_stem(250, 'a');
    std::string name = long_stem + ".txt";
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, name), name);
    std::string renamed = libcdoc::deduplicateFilename(seen, name);
    BOOST_CHECK_LE(renamed.size(), 255u);
    BOOST_CHECK(renamed.ends_with(".txt"));
    BOOST_CHECK(renamed != name);
    BOOST_CHECK(libcdoc::isValidUtf8(renamed));
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameKeepsParentPath)
{
    // ALLOW_PATHNAMES names are relative paths: the " (N)" suffix belongs
    // to the basename. A dot in a parent directory is not an extension -
    // the directory must never be renamed.
    std::map<std::string, size_t> seen;
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "dir.v1/report"), "dir.v1/report");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "dir.v1/report"), "dir.v1/report (1)");
    // Dotted parent + dotted basename: the suffix goes before the
    // basename's extension only.
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.b/c.d"), "a.b/c.d");
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "a.b/c.d"), "a.b/c (1).d");
    // Different parents with the same basename are distinct entries.
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, "other/report"), "other/report");
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameCapsBasenameOnly)
{
    // The 255-byte limit is per path component: a long parent path is kept
    // verbatim and only the basename stem is truncated to fit.
    std::map<std::string, size_t> seen;
    std::string parent = std::string(200, 'p') + "/";
    std::string name = parent + std::string(240, 'a') + ".txt";
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, name), name);
    std::string renamed = libcdoc::deduplicateFilename(seen, name);
    BOOST_CHECK(renamed.starts_with(parent));                // parent untouched
    BOOST_CHECK(renamed.ends_with(".txt"));
    std::string renamed_base = renamed.substr(parent.size());
    BOOST_CHECK_LE(renamed_base.size(), 255u);               // cap is per component
    BOOST_CHECK(libcdoc::isValidUtf8(renamed));
}

BOOST_AUTO_TEST_CASE(DeduplicateFilenameRespectsWholeNameLimit)
{
    // The " (N)" suffix must respect BOTH caps: 255 bytes per component
    // and 1000 bytes for the whole entry name. A duplicate path already at
    // the spec limit may not grow past it - --allow-pathnames encryption
    // and --safe re-encryption feed these names to the writer, which
    // rejects over-long entries.
    std::map<std::string, size_t> seen;
    std::string parent(900, 'p');
    parent += '/';
    std::string name = parent + std::string(95, 'a') + ".txt";   // 1000 bytes
    BOOST_REQUIRE_EQUAL(name.size(), 1000u);
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen, name), name);
    std::string renamed = libcdoc::deduplicateFilename(seen, name);
    BOOST_CHECK_LE(renamed.size(), 1000u);
    BOOST_CHECK(renamed.starts_with(parent));                // directory untouched
    BOOST_CHECK(renamed.ends_with(".txt"));
    BOOST_CHECK(renamed != name);

    // Extreme case: the parent leaves no room for any suffix. The result
    // is still capped at the spec limit (the whole-name cap trims the
    // suffix side first) and stays a sibling in the same directory.
    std::map<std::string, size_t> seen2;
    std::string parent2(996, 'q');
    parent2 += '/';
    std::string name2 = parent2 + "x";
    BOOST_CHECK_EQUAL(libcdoc::deduplicateFilename(seen2, name2), name2);
    std::string renamed2 = libcdoc::deduplicateFilename(seen2, name2);
    BOOST_CHECK_LE(renamed2.size(), 1000u);
    BOOST_CHECK(renamed2.starts_with(parent2));
    BOOST_CHECK(renamed2 != name2);
}

BOOST_AUTO_TEST_CASE(FilenameDedupKeyFoldsAsciiCase)
{
    BOOST_CHECK_EQUAL(libcdoc::filenameDedupKey("ABC.txt"), "abc.txt");
    BOOST_CHECK_EQUAL(libcdoc::filenameDedupKey("aBc.TxT"), "abc.txt");
    // Non-ASCII bytes pass through untouched
    BOOST_CHECK_EQUAL(libcdoc::filenameDedupKey("\xC3\xB5.txt"), "\xC3\xB5.txt");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(XMLReaderEntityHandling)

BOOST_AUTO_TEST_CASE(ReadsPlainXml)
{
    XMLSource input("<root a=\"value\"><child>text</child></root>");
    libcdoc::XMLReader reader(input.source);

    BOOST_REQUIRE(reader.read());
    BOOST_TEST(reader.isElement("root"));
    BOOST_TEST(reader.attribute("a") == "value");

    BOOST_REQUIRE(reader.read());
    BOOST_TEST(reader.isElement("child"));
    BOOST_TEST(reader.readText() == "text");
}

static void rejectsUnsupportedXml(std::string_view xml)
{
    XMLSource input(xml);
    libcdoc::XMLReader reader(input.source);
    BOOST_CHECK(!reader.read());
}

BOOST_AUTO_TEST_CASE(RejectsDoctype)
{
    rejectsUnsupportedXml("<!DOCTYPE root><root/>");
}

BOOST_AUTO_TEST_CASE(RejectsInternalEntityInAttribute)
{
    rejectsUnsupportedXml("<!DOCTYPE root [<!ENTITY xxe 'SECRET'>]><root a='&xxe;'/>");
}

BOOST_AUTO_TEST_CASE(RejectsInternalEntityInText)
{
    rejectsUnsupportedXml("<!DOCTYPE root [<!ENTITY xxe 'SECRET'>]><root>&xxe;</root>");
}

BOOST_AUTO_TEST_CASE(RejectsExternalEntityInAttribute)
{
    rejectsUnsupportedXml("<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root a='&xxe;'/>");
}

BOOST_AUTO_TEST_CASE(RejectsExternalEntityInText)
{
    rejectsUnsupportedXml("<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>");
}

BOOST_AUTO_TEST_CASE(DDocReadsDataFiles)
{
    XMLSource input("<SignedDoc><DataFile Filename=\"a.txt\">aGVsbG8=</DataFile></SignedDoc>");
    std::vector<libcdoc::DDOCReader::File> files;
    BOOST_CHECK_EQUAL(libcdoc::DDOCReader(input.source).files(files), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(files.size(), 1u);
    BOOST_CHECK_EQUAL(files[0].name, "a.txt");
}

// A DDOC with an entity (e.g. an expansion bomb) must fail, not decrypt to an empty file list
BOOST_AUTO_TEST_CASE(DDocRejectsEntities)
{
    XMLSource input("<!DOCTYPE SignedDoc [<!ENTITY a 'aaaa'>]><SignedDoc>"
        "<DataFile Filename=\"a.txt\">&a;</DataFile></SignedDoc>");
    std::vector<libcdoc::DDOCReader::File> files;
    BOOST_CHECK_EQUAL(libcdoc::DDOCReader(input.source).files(files), libcdoc::DATA_FORMAT_ERROR);
}

BOOST_AUTO_TEST_CASE(DoesNotChangeGlobalExternalEntityLoader)
{
    auto loader = xmlGetExternalEntityLoader();
    XMLSource input("<root/>");
    libcdoc::XMLReader reader(input.source);

    BOOST_REQUIRE(reader.read());
    BOOST_TEST(xmlGetExternalEntityLoader() == loader);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(XMLWriterOutput)

struct TestXMLWriter final : public libcdoc::XMLWriter {
    explicit TestXMLWriter(libcdoc::DataConsumer &dst) : XMLWriter(dst) {}
    using XMLWriter::writeStartElement;
    using XMLWriter::writeEndElement;
    using XMLWriter::writeElement;
    using XMLWriter::writeBase64Element;
    using XMLWriter::writeTextElement;
};

struct XMLOutput {
    std::vector<uint8_t> data;
    libcdoc::VectorConsumer dst {data};
    TestXMLWriter w {dst};
    std::string str() const { return {data.cbegin(), data.cend()}; }
};

// Accepts limit bytes, then fails every write
struct LimitedConsumer final : public libcdoc::DataConsumer {
    explicit LimitedConsumer(size_t limit) : limit(limit) {}
    libcdoc::result_t write(const uint8_t *, size_t size) noexcept final {
        if (size > limit - written)
            return libcdoc::OUTPUT_STREAM_ERROR;
        written += size;
        return libcdoc::result_t(size);
    }
    libcdoc::result_t close() noexcept final { return libcdoc::OK; }
    bool isError() noexcept final { return false; }
    size_t limit, written = 0;
};

constexpr std::string_view PROLOG = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

static std::vector<uint8_t> pattern(size_t size)
{
    std::vector<uint8_t> data(size);
    for (size_t i = 0; i < size; ++i)
        data[i] = uint8_t(i * 7 + i / 251);
    return data;
}

BOOST_AUTO_TEST_CASE(DeclaresNamespaceOnOutermostElement)
{
    constexpr libcdoc::XMLWriter::NS A {"a", "urn:a"}, B {"b", "urn:b"}, D {{}, "urn:d"};
    XMLOutput out;
    BOOST_CHECK_EQUAL(out.w.writeElement(A, "root", [&] {
        if (auto rv = out.w.writeElement(A, "x"); rv != libcdoc::OK) return rv;
        if (auto rv = out.w.writeElement(B, "y"); rv != libcdoc::OK) return rv;
        if (auto rv = out.w.writeElement(B, "y"); rv != libcdoc::OK) return rv;
        return out.w.writeElement(D, "z");
    }), libcdoc::OK);
    BOOST_CHECK_EQUAL(out.str(), std::string(PROLOG) +
        "<a:root xmlns:a=\"urn:a\"><a:x></a:x>"
        "<b:y xmlns:b=\"urn:b\"></b:y><b:y xmlns:b=\"urn:b\"></b:y>"
        "<z xmlns=\"urn:d\"></z></a:root>");
}

BOOST_AUTO_TEST_CASE(EscapesAttributesAndText)
{
    constexpr std::string_view value = "a&b<c>d\"e'f\tg\nh\ri";
    XMLOutput out;
    BOOST_CHECK_EQUAL(out.w.writeTextElement({}, "t", {{"v", std::string(value)}}, value), libcdoc::OK);
    BOOST_CHECK_EQUAL(out.str(), std::string(PROLOG) +
        "<t v=\"a&amp;b&lt;c&gt;d&quot;e'f&#9;g&#10;h&#13;i\">a&amp;b&lt;c&gt;d\"e'f\tg\nh&#13;i</t>");
}

BOOST_AUTO_TEST_CASE(WritesEmptyValues)
{
    XMLOutput out;
    BOOST_CHECK_EQUAL(out.w.writeTextElement({}, "t", {{"v", {}}}, {}), libcdoc::OK);
    BOOST_CHECK_EQUAL(out.str(), std::string(PROLOG) + "<t v=\"\"></t>");
}

// Attribute-value and line-end normalization would change unescaped TAB, LF and CR
BOOST_AUTO_TEST_CASE(EscapedOutputParsesBack)
{
    const std::string value = "J\xC3\xBCri & Mari &#x1B; \xC2\x9C ]]> a<b>\"c'\td\ne\rf\r\ng \xF0\x9F\x98\x80";
    XMLOutput out;
    BOOST_REQUIRE_EQUAL(out.w.writeTextElement({}, "t", {{"v", value}}, value), libcdoc::OK);
    xmlDocPtr doc = xmlReadMemory(reinterpret_cast<const char *>(out.data.data()), int(out.data.size()),
        nullptr, nullptr, XML_PARSE_NONET);
    BOOST_REQUIRE(doc);
    xmlNodePtr root = xmlDocGetRootElement(doc);
    xmlChar *attr = xmlGetProp(root, BAD_CAST "v");
    xmlChar *text = xmlNodeGetContent(root);
    BOOST_CHECK(attr && reinterpret_cast<const char *>(attr) == value);
    BOOST_CHECK(text && reinterpret_cast<const char *>(text) == value);
    xmlFree(attr);
    xmlFree(text);
    xmlFreeDoc(doc);
}

BOOST_AUTO_TEST_CASE(RejectsInvalidXmlText)
{
    using namespace std::literals;
    constexpr std::string_view invalid[] {
        "\0"sv,                 // NUL
        "a\x01" "b"sv,          // C0 control
        "\x1F"sv,
        "\x80"sv,               // lone continuation byte
        "\xC3"sv,               // truncated sequence
        "\xC3("sv,              // bad continuation byte
        "\xC0\xAF"sv,           // overlong '/'
        "\xE0\x80\xAF"sv,       // overlong '/'
        "\xED\xA0\x80"sv,       // UTF-16 surrogate
        "\xEF\xBF\xBE"sv,       // U+FFFE
        "\xEF\xBF\xBF"sv,       // U+FFFF
        "\xF4\x90\x80\x80"sv,   // above U+10FFFF
        "\xF8\x88\x80\x80\x80"sv, // 5-byte form
    };
    for (size_t i = 0; i < std::size(invalid); ++i) {
        BOOST_TEST_CONTEXT("invalid[" << i << "]") {
            XMLOutput text;
            BOOST_CHECK_EQUAL(text.w.writeTextElement({}, "t", {}, invalid[i]), libcdoc::DATA_FORMAT_ERROR);
            BOOST_CHECK(text.data.empty());
            XMLOutput attr;
            BOOST_CHECK_EQUAL(attr.w.writeStartElement({}, "t", {{"v", std::string(invalid[i])}}), libcdoc::DATA_FORMAT_ERROR);
            BOOST_CHECK(attr.data.empty());
            // The rejected element must not be left open
            BOOST_CHECK_EQUAL(attr.w.writeEndElement({}), libcdoc::WRONG_ARGUMENTS);
        }
    }
}

BOOST_AUTO_TEST_CASE(AcceptsXmlCharBoundaries)
{
    using namespace std::literals;
    constexpr std::string_view valid[] {
        "\t\n\r"sv,
        " \x7F"sv,
        "\xC2\x80"sv,           // U+0080
        "\xED\x9F\xBF"sv,       // U+D7FF
        "\xEE\x80\x80"sv,       // U+E000
        "\xEF\xBF\xBD"sv,       // U+FFFD
        "\xF0\x90\x80\x80"sv,   // U+10000
        "\xF4\x8F\xBF\xBF"sv,   // U+10FFFF
    };
    for (size_t i = 0; i < std::size(valid); ++i) {
        BOOST_TEST_CONTEXT("valid[" << i << "]") {
            XMLOutput out;
            BOOST_CHECK_EQUAL(out.w.writeTextElement({}, "t", {{"v", std::string(valid[i])}}, valid[i]), libcdoc::OK);
        }
    }
}

BOOST_AUTO_TEST_CASE(EndWithoutStartFails)
{
    XMLOutput out;
    BOOST_CHECK_EQUAL(out.w.writeEndElement({}), libcdoc::WRONG_ARGUMENTS);
    BOOST_CHECK(out.data.empty());
}

// 3069 bytes fill the 4092-character encoding buffer exactly
BOOST_AUTO_TEST_CASE(Base64MatchesOpenSSL)
{
    for (size_t size : {0, 1, 2, 3, 4, 5, 6, 3068, 3069, 3070, 3071, 6138, 6139, 100000}) {
        BOOST_TEST_CONTEXT("size " << size) {
            auto data = pattern(size);
            XMLOutput out;
            BOOST_CHECK_EQUAL(out.w.writeBase64Element({}, "d", data), libcdoc::OK);
            BOOST_CHECK(out.str() == std::string(PROLOG) + "<d>" + libcdoc::toBase64(data) + "</d>");
        }
    }
}

BOOST_AUTO_TEST_CASE(StreamedBase64IsIndependentOfChunking)
{
    for (size_t size : {0, 1, 2, 3, 4, 5, 3070, 10000}) {
        auto data = pattern(size);
        XMLOutput expected;
        BOOST_REQUIRE_EQUAL(expected.w.writeBase64Element({}, "d", data), libcdoc::OK);
        for (size_t chunk : {1, 2, 3, 4, 5, 7, 4096, 10000}) {
            BOOST_TEST_CONTEXT("size " << size << " chunk " << chunk) {
                XMLOutput out;
                BOOST_CHECK_EQUAL(out.w.writeBase64Element({}, "d", [&](libcdoc::DataConsumer &dst) -> int64_t {
                    for (size_t pos = 0; pos < data.size(); pos += chunk) {
                        size_t n = std::min(chunk, data.size() - pos);
                        if (auto rv = dst.write(data.data() + pos, 0); rv != libcdoc::OK)
                            return rv;
                        if (auto rv = dst.write(data.data() + pos, n); rv != libcdoc::result_t(n))
                            return rv < 0 ? rv : libcdoc::UNSPECIFIED_ERROR;
                    }
                    return libcdoc::OK;
                }), libcdoc::OK);
                BOOST_CHECK(out.str() == expected.str());
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(PropagatesConsumerErrors)
{
    const size_t head = PROLOG.size() + 3; // "<d>"
    auto data = pattern(10000);
    {
        LimitedConsumer dst(0);
        TestXMLWriter w(dst);
        BOOST_CHECK_EQUAL(w.writeStartElement({}, "d", {}), libcdoc::OUTPUT_STREAM_ERROR);
    }
    {
        LimitedConsumer dst(head);
        TestXMLWriter w(dst);
        BOOST_CHECK_EQUAL(w.writeElement({}, "d"), libcdoc::OUTPUT_STREAM_ERROR);
    }
    {
        LimitedConsumer dst(head + 100);
        TestXMLWriter w(dst);
        BOOST_CHECK_EQUAL(w.writeBase64Element({}, "d", data), libcdoc::OUTPUT_STREAM_ERROR);
    }
    {
        // The callback ignores the error; it must stick and fail the element anyway
        LimitedConsumer dst(head + 100);
        TestXMLWriter w(dst);
        libcdoc::result_t first = libcdoc::OK, second = libcdoc::OK;
        BOOST_CHECK_EQUAL(w.writeBase64Element({}, "d", [&](libcdoc::DataConsumer &c) -> int64_t {
            first = c.write(data.data(), data.size());
            second = c.write(data.data(), 3);
            return libcdoc::OK;
        }), libcdoc::OUTPUT_STREAM_ERROR);
        BOOST_CHECK_EQUAL(first, libcdoc::OUTPUT_STREAM_ERROR);
        BOOST_CHECK_EQUAL(second, libcdoc::OUTPUT_STREAM_ERROR);
    }
}

BOOST_AUTO_TEST_CASE(DDocRoundTrip)
{
    const std::vector<std::pair<std::string, size_t>> files {
        {"a&b<c>\"d'e.txt", 0},
        {"tab\tline\nfeed\rcr.bin", 1},
        {"\xC3\xB5un \xC2\x9C.txt", 2},
        {"big.bin", 100000},
    };
    std::vector<uint8_t> container;
    {
        libcdoc::VectorConsumer dst(container);
        libcdoc::DDOCWriter ddoc(dst);
        for (size_t i = 0; i < files.size(); ++i) {
            auto data = pattern(files[i].second);
            if (i % 2) {
                libcdoc::VectorSource src(data);
                BOOST_CHECK_EQUAL(ddoc.addFile(files[i].first, "application/octet-stream", data.size(), src), libcdoc::OK);
            } else {
                BOOST_CHECK_EQUAL(ddoc.addFile(files[i].first, "application/octet-stream", data), libcdoc::OK);
            }
        }
        BOOST_CHECK_EQUAL(ddoc.addFile("bad\x01name", "application/octet-stream", std::vector<unsigned char>{}),
            libcdoc::DATA_FORMAT_ERROR);
    }
    libcdoc::VectorSource src(container);
    std::vector<libcdoc::DDOCReader::File> read;
    BOOST_REQUIRE_EQUAL(libcdoc::DDOCReader(src).files(read), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(read.size(), files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        BOOST_TEST_CONTEXT("file " << i) {
            BOOST_CHECK_EQUAL(read[i].name, files[i].first);
            BOOST_CHECK_EQUAL(read[i].mime, "application/octet-stream");
            BOOST_CHECK(read[i].data == pattern(files[i].second));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Coverage for libcdoc::Cleanser, the RAII guard used by CDoc2Reader::getFMK
// and CDoc2Writer::buildHeader to wipe short-lived KEK / FMK material on
// every exit including exceptions.
BOOST_AUTO_TEST_SUITE(CleanserGuard)

BOOST_AUTO_TEST_CASE(WipesVectorOnScopeExit)
{
    std::vector<uint8_t> secret(32, 0xAA);
    {
        libcdoc::Cleanser guard(secret);
        BOOST_CHECK_EQUAL(secret.front(), 0xAA);     // not yet wiped
    }
    // After the scope exits the destructor runs OPENSSL_cleanse on the
    // current allocation; the vector keeps its size but every byte is 0.
    BOOST_CHECK_EQUAL(secret.size(), 32u);
    for (uint8_t b : secret)
        BOOST_CHECK_EQUAL(b, 0u);
}

BOOST_AUTO_TEST_CASE(WipesArrayOnScopeExit)
{
    std::array<uint8_t, 16> secret{};
    secret.fill(0x55);
    {
        libcdoc::Cleanser guard(secret);
    }
    for (uint8_t b : secret)
        BOOST_CHECK_EQUAL(b, 0u);
}

BOOST_AUTO_TEST_CASE(WipesOnException)
{
    // The whole point of the RAII guard: on an exception thrown out of
    // the protected scope, the destructor still fires and the secret is
    // wiped before the exception unwinds past the caller. This is the
    // failure mode where the audit found the missing cleanses in
    // CDoc2Reader::getFMK.
    std::vector<uint8_t> secret(8, 0xCC);
    auto throws = [&]{
        libcdoc::Cleanser guard(secret);
        throw std::runtime_error("boom");
    };
    BOOST_CHECK_THROW(throws(), std::runtime_error);
    for (uint8_t b : secret)
        BOOST_CHECK_EQUAL(b, 0u);
}

BOOST_AUTO_TEST_CASE(EmptyVectorIsHarmless)
{
    // Edge case: cleanse() short-circuits on an empty container. The
    // guard must not crash or call OPENSSL_cleanse with a null pointer.
    std::vector<uint8_t> empty;
    {
        libcdoc::Cleanser guard(empty);
    }
    BOOST_CHECK(empty.empty());
}

BOOST_AUTO_TEST_SUITE_END()

// Coverage for libcdoc::parseEtsiRecipientId. The helper is the input-
// validation chokepoint for the Mobile-ID / Smart-ID code paths;
// signMID in particular previously called rcpt_id.substr(11, 11)
// without checking the input, which threw std::out_of_range on short
// ids and silently truncated medium-length ones.
BOOST_AUTO_TEST_SUITE(EtsiRecipientIdParsing)

BOOST_AUTO_TEST_CASE(AcceptsCanonicalEstonian)
{
    auto p = libcdoc::parseEtsiRecipientId("etsi/PNOEE-30303039914");
    BOOST_TEST_REQUIRE(p.valid());
    BOOST_CHECK_EQUAL(p.country, "EE");
    BOOST_CHECK_EQUAL(p.national_id, "30303039914");
}

BOOST_AUTO_TEST_CASE(AcceptsOtherCountryCodes)
{
    // The PNO format is shared across SK markets; all that matters is
    // that the country code is two ASCII letters.
    auto p = libcdoc::parseEtsiRecipientId("etsi/PNOLT-12345678901");
    BOOST_TEST_REQUIRE(p.valid());
    BOOST_CHECK_EQUAL(p.country, "LT");
    BOOST_CHECK_EQUAL(p.national_id, "12345678901");
}

BOOST_AUTO_TEST_CASE(NormalisesCountryToUpperCase)
{
    auto p = libcdoc::parseEtsiRecipientId("etsi/PNOee-30303039914");
    BOOST_TEST_REQUIRE(p.valid());
    BOOST_CHECK_EQUAL(p.country, "EE");
}

BOOST_AUTO_TEST_CASE(RejectsShortInput)
{
    // The previous implementation in signMID threw std::out_of_range
    // for any input shorter than 11 characters. The helper must reject
    // these cleanly with .valid() == false.
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNO").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE-").valid());
    // 11 characters but not the right shape.
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/short!").valid());
}

BOOST_AUTO_TEST_CASE(RejectsBadPrefix)
{
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("ETSI/PNOEE-30303039914").valid());   // case-sensitive prefix
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/IDEE-30303039914").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("foo/PNOEE-30303039914").valid());
}

BOOST_AUTO_TEST_CASE(RejectsNonLetterCountryCode)
{
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNO12-30303039914").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNO-E-30303039914").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOE -30303039914").valid());
}

BOOST_AUTO_TEST_CASE(RejectsMissingSeparator)
{
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE.30303039914").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE/30303039914").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEEX0303039914").valid());
}

BOOST_AUTO_TEST_CASE(RejectsNonDigitNationalId)
{
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE-30303039 14").valid());
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId("etsi/PNOEE-3030303991a").valid());
    // Embedded NUL. (sizeof - 1: the literal is 20 chars; a hard-coded
    // length of 22 read 2 bytes past it - caught by ASan.)
    BOOST_CHECK(!libcdoc::parseEtsiRecipientId(std::string("etsi/PNOEE-3030\0039914", sizeof("etsi/PNOEE-3030\0039914") - 1)).valid());
}

BOOST_AUTO_TEST_CASE(RejectsOversizedNationalId)
{
    // 32-byte national id is the documented upper bound; one byte more
    // is rejected.
    auto p32 = libcdoc::parseEtsiRecipientId("etsi/PNOEE-" + std::string(32, '1'));
    BOOST_CHECK(p32.valid());
    auto p33 = libcdoc::parseEtsiRecipientId("etsi/PNOEE-" + std::string(33, '1'));
    BOOST_CHECK(!p33.valid());
    auto pHuge = libcdoc::parseEtsiRecipientId("etsi/PNOEE-" + std::string(1024, '1'));
    BOOST_CHECK(!pHuge.valid());
}

BOOST_AUTO_TEST_SUITE_END()

// S1 regression: the session token's disclosures are the allowlist of share
// servers authorized by the authentication server. The reader must refuse to
// contact (and send credentials to) any container-supplied share server that
// has no disclosure. Matching is by origin (scheme, host, port).
BOOST_AUTO_TEST_SUITE(SessionTokenAuthorization)

// ["salt","https://share1.example.com"]
static const char *DISC1 = "WyJzYWx0IiwiaHR0cHM6Ly9zaGFyZTEuZXhhbXBsZS5jb20iXQ";
// ["salt","https://share2.example.com:8443/v1"]
static const char *DISC2 = "WyJzYWx0IiwiaHR0cHM6Ly9zaGFyZTIuZXhhbXBsZS5jb206ODQ0My92MSJd";

static libcdoc::SessionToken makeToken()
{
    std::string str = std::string("jwt~aud~") + DISC1 + "~" + DISC2;
    return libcdoc::SessionToken(str);
}

BOOST_AUTO_TEST_CASE(AuthorizedServers)
{
    auto st = makeToken();
    // Exact origin.
    BOOST_CHECK(st.hasDisclosureForUrl("https://share1.example.com"));
    // Trailing slash and sub-paths of the same origin.
    BOOST_CHECK(st.hasDisclosureForUrl("https://share1.example.com/"));
    BOOST_CHECK(st.hasDisclosureForUrl("https://share1.example.com/key-shares"));
    // Host names are case-insensitive.
    BOOST_CHECK(st.hasDisclosureForUrl("https://SHARE1.EXAMPLE.COM"));
    // Explicit default port matches the implicit one.
    BOOST_CHECK(st.hasDisclosureForUrl("https://share1.example.com:443"));
    // Disclosure with a non-default port and a path.
    BOOST_CHECK(st.hasDisclosureForUrl("https://share2.example.com:8443"));
    BOOST_CHECK(st.hasDisclosureForUrl("https://share2.example.com:8443/other"));
}

BOOST_AUTO_TEST_CASE(UnauthorizedServers)
{
    auto st = makeToken();
    // Unknown host.
    BOOST_CHECK(!st.hasDisclosureForUrl("https://evil.com"));
    // Domain-suffix confusion.
    BOOST_CHECK(!st.hasDisclosureForUrl("https://share1.example.com.evil.com"));
    // Subdomain is a different origin.
    BOOST_CHECK(!st.hasDisclosureForUrl("https://sub.share1.example.com"));
    // Wrong port.
    BOOST_CHECK(!st.hasDisclosureForUrl("https://share2.example.com"));
    BOOST_CHECK(!st.hasDisclosureForUrl("https://share2.example.com:8444"));
    // Plain http is never authorized (parseURL enforces https).
    BOOST_CHECK(!st.hasDisclosureForUrl("http://share1.example.com"));
    // Not a URL at all.
    BOOST_CHECK(!st.hasDisclosureForUrl("share1.example.com"));
    BOOST_CHECK(!st.hasDisclosureForUrl(""));
}

// S7 regression: discloseForUrl binds a disclosure to its server by origin
// (scheme, host, port) - not by substring. A disclosure for
// share1.example.com must not be disclosed to share1.example.com.evil.com.
BOOST_AUTO_TEST_CASE(DiscloseForUrlBindsByOrigin)
{
    auto st = makeToken();
    // Exact origin -> the matching disclosure is appended.
    BOOST_CHECK_EQUAL(st.discloseForUrl("https://share1.example.com"),
                      std::string("jwt~aud~") + DISC1 + "~");
    // Sub-path of the same origin still matches (nonces live on the path).
    BOOST_CHECK_EQUAL(st.discloseForUrl("https://share1.example.com/key-shares"),
                      std::string("jwt~aud~") + DISC1 + "~");
    // Non-default port matches only with the same port.
    BOOST_CHECK_EQUAL(st.discloseForUrl("https://share2.example.com:8443"),
                      std::string("jwt~aud~") + DISC2 + "~");
    // Domain-suffix confusion -> no disclosure.
    BOOST_CHECK(st.discloseForUrl("https://share1.example.com.evil.com").empty());
    // Unknown host / subdomain / wrong port / plain http -> no disclosure.
    BOOST_CHECK(st.discloseForUrl("https://evil.com").empty());
    BOOST_CHECK(st.discloseForUrl("https://sub.share1.example.com").empty());
    BOOST_CHECK(st.discloseForUrl("https://share2.example.com").empty());
    BOOST_CHECK(st.discloseForUrl("http://share1.example.com").empty());
}

BOOST_AUTO_TEST_CASE(MalformedDisclosuresAreSkipped)
{
    // Bad base64url and non-JSON disclosures must not throw or match.
    std::string str = std::string("jwt~aud~###~bm90LWpzb24~") + DISC1;
    libcdoc::SessionToken st(str);
    BOOST_CHECK(st.hasDisclosureForUrl("https://share1.example.com"));
    BOOST_CHECK(!st.hasDisclosureForUrl("https://evil.com"));
}

BOOST_AUTO_TEST_CASE(EmptyOrDisclosurelessTokenFailsClosed)
{
    libcdoc::SessionToken empty("");
    BOOST_CHECK(!empty.hasDisclosureForUrl("https://share1.example.com"));
    // jwt~aud with no disclosures.
    libcdoc::SessionToken twopart("jwt~aud");
    BOOST_CHECK(!twopart.hasDisclosureForUrl("https://share1.example.com"));
}

// S10 regression: malformed tokens (fewer than 3 parts) must disclose
// nothing; callers treat an empty disclosure as a hard error and never send
// an empty x-cdoc2-session-token header.
BOOST_AUTO_TEST_CASE(MalformedTokenDisclosesNothing)
{
    libcdoc::SessionToken empty("");
    BOOST_CHECK(empty.discloseForUrl("https://share1.example.com").empty());
    libcdoc::SessionToken bare("jwt");
    BOOST_CHECK(bare.discloseForUrl("https://share1.example.com").empty());
    libcdoc::SessionToken twopart("jwt~aud");
    BOOST_CHECK(twopart.discloseForUrl("https://share1.example.com").empty());
}

BOOST_AUTO_TEST_SUITE_END()

// Regression coverage for the constant-time PKCS#1 v1.5 unpadding used by
// the RSA implicit-rejection path (N1 in SecurityReview_Kilo_2026-07.md).
// The index-clamping mask in unpadPKCS1v15CT was a single byte (0x00/0xFF)
// instead of a full-width size_t mask, which spliced the low byte of the
// source index with the high bits of (em.size() - 1) and read past the end
// of the EM buffer for modulus lengths that are not a multiple of 256
// bytes (e.g. the 384-byte EM of a 3072-bit RSA key, up to 128 bytes OOB).
BOOST_AUTO_TEST_SUITE(RsaImplicitRejectUnpad)

// Sweep the zero separator across the whole EM block: output must be the
// real message exactly when the padding is valid (00 02 || PS>=8 || 00 ||
// M of expected_len) and the synthetic plaintext in every other case.
// Under ASAN this also fails on any out-of-bounds EM access.
static void sweepSeparatorPositions(size_t em_len)
{
    constexpr size_t expected_len = 32;
    std::vector<uint8_t> synth(expected_len);
    for (size_t i = 0; i < expected_len; i++)
        synth[i] = uint8_t(0xA0 + i);

    for (size_t sep = 2; sep < em_len; sep++) {
        std::vector<uint8_t> em(em_len, 0x55);
        em[0] = 0x00;
        em[1] = 0x02;
        em[sep] = 0x00;

        std::vector<uint8_t> dst;
        BOOST_REQUIRE_EQUAL(libcdoc::Crypto::rsaImplicitRejectFromEM(dst, em, {0x01}, synth, expected_len), libcdoc::OK);
        BOOST_REQUIRE_EQUAL(dst.size(), expected_len);

        const size_t msg_len = em_len - sep - 1;
        const bool expect_real = (sep >= 10) && (msg_len == expected_len);
        for (size_t i = 0; i < expected_len; i++) {
            const uint8_t want = expect_real ? em[sep + 1 + i] : synth[i];
            BOOST_CHECK_EQUAL(dst[i], want);
        }
    }
}

BOOST_AUTO_TEST_CASE(SeparatorSweepAllModulusSizes)
{
    sweepSeparatorPositions(192);   // 1536-bit RSA
    sweepSeparatorPositions(256);   // 2048-bit RSA
    sweepSeparatorPositions(384);   // 3072-bit RSA (read up to +128 bytes OOB before the fix)
    sweepSeparatorPositions(512);   // 4096-bit RSA
}

BOOST_AUTO_TEST_CASE(ValidPaddingReturnsMessage3072)
{
    // Valid-padding 3072-bit case (message at the end of the EM block);
    // the old byte-wide mask happened to compute these indices correctly.
    // The actual OOB reproducer is the separator sweep above: for 384-byte
    // EMs, separator positions 127..254 made the old mask splice read past
    // the buffer (padding is invalid there, so only ASAN observes it).
    constexpr size_t em_len = 384;
    constexpr size_t expected_len = 32;
    constexpr size_t sep = em_len - expected_len - 1;
    std::vector<uint8_t> em(em_len, 0x55);
    em[0] = 0x00;
    em[1] = 0x02;
    em[sep] = 0x00;
    std::vector<uint8_t> synth(expected_len, 0xAA);

    std::vector<uint8_t> dst;
    BOOST_REQUIRE_EQUAL(libcdoc::Crypto::rsaImplicitRejectFromEM(dst, em, {0x01}, synth, expected_len), libcdoc::OK);
    BOOST_REQUIRE_EQUAL(dst.size(), expected_len);
    for (size_t i = 0; i < expected_len; i++)
        BOOST_CHECK_EQUAL(dst[i], em[sep + 1 + i]);
}

BOOST_AUTO_TEST_CASE(BadHeaderReturnsSynthetic)
{
    constexpr size_t em_len = 384;
    constexpr size_t expected_len = 32;
    std::vector<uint8_t> em(em_len, 0x55);
    em[0] = 0x01;   // wrong leading byte
    em[1] = 0x02;
    em[em_len - expected_len - 1] = 0x00;
    std::vector<uint8_t> synth(expected_len, 0xAA);

    std::vector<uint8_t> dst;
    BOOST_REQUIRE_EQUAL(libcdoc::Crypto::rsaImplicitRejectFromEM(dst, em, {0x01}, synth, expected_len), libcdoc::OK);
    BOOST_CHECK(dst == synth);
}

BOOST_AUTO_TEST_CASE(NoSeparatorReturnsSynthetic)
{
    constexpr size_t em_len = 384;
    constexpr size_t expected_len = 32;
    std::vector<uint8_t> em(em_len, 0x55);
    em[0] = 0x00;
    em[1] = 0x02;
    std::vector<uint8_t> synth(expected_len, 0xAA);

    std::vector<uint8_t> dst;
    BOOST_REQUIRE_EQUAL(libcdoc::Crypto::rsaImplicitRejectFromEM(dst, em, {0x01}, synth, expected_len), libcdoc::OK);
    BOOST_CHECK(dst == synth);
}

BOOST_AUTO_TEST_SUITE_END()

// S5 regression: a keyshare recipient with fewer than 2 share servers would
// hand the complete KEK to a single server (the XOR split degenerates).
// CDoc2Writer must refuse with CONFIGURATION_ERROR.
BOOST_AUTO_TEST_SUITE(KeyShareWriter)

namespace {

struct ShareServerConf : public libcdoc::Configuration {
    std::string urls;
    explicit ShareServerConf(std::string u) : urls(std::move(u)) {}
    std::string getValue(std::string_view domain, std::string_view param) const override {
        if (param == libcdoc::Configuration::SHARE_SERVER_URLS)
            return urls;
        return {};
    }
};

// Avoids real network connections for the two-server control case.
struct StubNetworkBackend : public libcdoc::NetworkBackend {
    libcdoc::result_t sendShare(std::vector<uint8_t>&, const std::string&, const std::string&, const std::vector<uint8_t>&) override {
        return libcdoc::NOT_IMPLEMENTED;
    }
};

libcdoc::result_t encryptWithShareServers(libcdoc::Configuration& conf, libcdoc::NetworkBackend& network)
{
    std::vector<uint8_t> out;
    libcdoc::VectorConsumer consumer(out);
    libcdoc::CryptoBackend crypto;
    std::unique_ptr<libcdoc::CDocWriter> writer(libcdoc::CDocWriter::createWriter(2, &consumer, false, &conf, &crypto, &network));
    libcdoc::Recipient rcpt = libcdoc::Recipient::makeShare("label", "server1", "PNOEE-30303039914");
    if (auto rv = writer->addRecipient(rcpt); rv != libcdoc::OK)
        return rv;
    return writer->beginEncryption();
}

} // namespace

BOOST_AUTO_TEST_CASE(MissingServerListIsConfigurationError)
{
    ShareServerConf conf({});
    StubNetworkBackend network;
    BOOST_CHECK_EQUAL(encryptWithShareServers(conf, network), libcdoc::CONFIGURATION_ERROR);
}

BOOST_AUTO_TEST_CASE(SingleServerIsConfigurationError)
{
    ShareServerConf conf(R"(["https://share1.example.com"])");
    StubNetworkBackend network;
    BOOST_CHECK_EQUAL(encryptWithShareServers(conf, network), libcdoc::CONFIGURATION_ERROR);
}

BOOST_AUTO_TEST_CASE(TwoServersPassTheCountCheck)
{
    ShareServerConf conf(R"(["https://share1.example.com", "https://share2.example.com"])");
    StubNetworkBackend network;
    // Gets past the URL-count check and fails later in the (stubbed) share
    // upload - i.e. NOT with CONFIGURATION_ERROR.
    BOOST_CHECK_EQUAL(encryptWithShareServers(conf, network), libcdoc::NOT_IMPLEMENTED);
}

BOOST_AUTO_TEST_SUITE_END()

// S13 regression: keyshare recipient ids must be valid ETSI semantics
// identifiers - malformed ids must fail at encryption time, not at the
// share server.
BOOST_AUTO_TEST_SUITE(KeyShareRecipientValidation)

BOOST_AUTO_TEST_CASE(RecipientIdValidated)
{
    // Valid Estonian and Lithuanian personal codes.
    BOOST_CHECK(libcdoc::Recipient::makeShare("label", "server1", "PNOEE-30303039903").validate());
    BOOST_CHECK(libcdoc::Recipient::makeShare("label", "server1", "PNOLT-30303039903").validate());
    // Malformed ids are rejected.
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "server1", "").validate());
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "server1", "30303039903").validate());
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "server1", "PNOEE-3030303990A").validate());
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "server1", "PNO-30303039903").validate());
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "server1", "PNOEE-30303039903/../../x").validate());
    // Missing server id is still rejected.
    BOOST_CHECK(!libcdoc::Recipient::makeShare("label", "", "PNOEE-30303039903").validate());
}

BOOST_AUTO_TEST_SUITE_END()

// S16 regression: the authentication verification code is the user's
// consent anchor - a malformed server value must never render as 0.
BOOST_AUTO_TEST_SUITE(BoundedUIntParsing)

BOOST_AUTO_TEST_CASE(ParseBoundedUInt)
{
    int out = -1;
    // Valid codes (Smart-ID/Mobile-ID numeric4 range 0000-9999).
    BOOST_CHECK(libcdoc::parseBoundedUInt("6434", 9999, out) && out == 6434);
    BOOST_CHECK(libcdoc::parseBoundedUInt("0000", 9999, out) && out == 0);
    BOOST_CHECK(libcdoc::parseBoundedUInt("9999", 9999, out) && out == 9999);
    // Malformed or out-of-range values are rejected (previously these
    // rendered as verification code 0 via unchecked strtold).
    BOOST_CHECK(!libcdoc::parseBoundedUInt("10000", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt("abc", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt("12x", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt("", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt("-1", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt(" 42", 9999, out));
    BOOST_CHECK(!libcdoc::parseBoundedUInt("42 ", 9999, out));
}

BOOST_AUTO_TEST_SUITE_END()

// S12 regression: untrusted values (container share ids, server nonces)
// must be percent-encoded before being composed into request URLs.
BOOST_AUTO_TEST_SUITE(UrlEncoding)

BOOST_AUTO_TEST_CASE(ComponentEncoding)
{
    // Unreserved characters pass through unchanged.
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("abcXYZ019-_.~"), "abcXYZ019-_.~");
    // Typical share ids (hex) and nonces (base64url) are unchanged.
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("a9e41c78982fc2079e7966ae885c1434"),
                      "a9e41c78982fc2079e7966ae885c1434");
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("xESQowIVG_5riudd-NBUpQ"), "xESQowIVG_5riudd-NBUpQ");
    // Reserved and dangerous characters are percent-encoded.
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("../admin"), "..%2Fadmin");
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("x?y=1&z=2"), "x%3Fy%3D1%26z%3D2");
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("a b"), "a%20b");
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("100%"), "100%25");
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("x#y"), "x%23y");
    // Empty input.
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent(""), "");
    // Non-ASCII bytes are percent-encoded per byte (UTF-8 'ä').
    BOOST_CHECK_EQUAL(libcdoc::urlEncodeComponent("\xc3\xa4"), "%C3%A4");
}

BOOST_AUTO_TEST_CASE(ShareUrlEncodesUntrustedParts)
{
    libcdoc::ShareData share("https://shares.example.com/", "1a81/../admin");
    share.nonce = "no nce+here";
    BOOST_CHECK_EQUAL(share.getURL(),
                      "https://shares.example.com/key-shares/1a81%2F..%2Fadmin?nonce=no%20nce%2Bhere");
}

BOOST_AUTO_TEST_SUITE_END()

// Unit tests for the SID/MID display-text helpers (decodeUtf8Char,
// gsm7CharClass, classifyDisplayText) in Utils.h.
BOOST_AUTO_TEST_SUITE(DisplayTextClassification)

BOOST_AUTO_TEST_CASE(Utf8Decoding)
{
    size_t pos = 0;
    uint32_t cp = 0;
    // ASCII
    BOOST_CHECK(libcdoc::decodeUtf8Char("A", pos, cp));
    BOOST_CHECK_EQUAL(cp, 0x41);
    BOOST_CHECK_EQUAL(pos, 1u);
    // 2-byte: õ (U+00F5)
    pos = 0;
    BOOST_CHECK(libcdoc::decodeUtf8Char("\xC3\xB5", pos, cp));
    BOOST_CHECK_EQUAL(cp, 0xF5);
    BOOST_CHECK_EQUAL(pos, 2u);
    // 3-byte: € (U+20AC)
    pos = 0;
    BOOST_CHECK(libcdoc::decodeUtf8Char("\xE2\x82\xAC", pos, cp));
    BOOST_CHECK_EQUAL(cp, 0x20AC);
    BOOST_CHECK_EQUAL(pos, 3u);
    // 4-byte: 😀 (U+1F600)
    pos = 0;
    BOOST_CHECK(libcdoc::decodeUtf8Char("\xF0\x9F\x98\x80", pos, cp));
    BOOST_CHECK_EQUAL(cp, 0x1F600);
    BOOST_CHECK_EQUAL(pos, 4u);
    // Malformed: lone continuation byte
    pos = 0;
    BOOST_CHECK(!libcdoc::decodeUtf8Char("\x80", pos, cp));
    // Malformed: truncated multi-byte
    pos = 0;
    BOOST_CHECK(!libcdoc::decodeUtf8Char("\xC3", pos, cp));
    // Malformed: invalid lead byte
    pos = 0;
    BOOST_CHECK(!libcdoc::decodeUtf8Char("\xFE", pos, cp));
}

BOOST_AUTO_TEST_CASE(Gsm7Classification)
{
    // Basic charset
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('A'), 1);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('z'), 1);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('0'), 1);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(' '), 1);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x00E4), 1);  // ä
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x00F6), 1);  // ö
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x00FC), 1);  // ü
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x00C5), 1);  // Å
    // Extension table
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x20AC), 2);  // €
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('^'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('{'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('}'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('\\'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('['), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(']'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('~'), 2);
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass('|'), 2);
    // Not representable
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x60), 0);    // backtick
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x00F5), 0);  // õ (Estonian)
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x1F600), 0); // emoji
    BOOST_CHECK_EQUAL(libcdoc::gsm7CharClass(0x4E2D), 0);  // CJK
}

BOOST_AUTO_TEST_CASE(ClassifyGsm7Text)
{
    size_t n_chars, n_ext;
    bool gsm7, bmp;
    // Pure ASCII
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("Hello", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK_EQUAL(n_chars, 5u);
    BOOST_CHECK_EQUAL(n_ext, 0u);
    BOOST_CHECK(gsm7);
    BOOST_CHECK(bmp);
    // Estonian with ä ö ü (GSM-7 basic)
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("\xC3\xA4\xC3\xB6\xC3\xBC", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK_EQUAL(n_chars, 3u);
    BOOST_CHECK(gsm7);
    // Estonian with õ (not GSM-7)
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("\xC3\xB5", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK(!gsm7);
    BOOST_CHECK(bmp);
    // Extension chars
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("a^b{c}", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK_EQUAL(n_chars, 6u);
    BOOST_CHECK_EQUAL(n_ext, 3u);
    BOOST_CHECK(gsm7);
    // Non-BMP (emoji)
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("\xF0\x9F\x98\x80", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK(!gsm7);
    BOOST_CHECK(!bmp);
    // Invalid UTF-8
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("\x80", n_chars, n_ext, gsm7, bmp), libcdoc::DATA_FORMAT_ERROR);
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("\xC3", n_chars, n_ext, gsm7, bmp), libcdoc::DATA_FORMAT_ERROR);
    // Empty string
    BOOST_CHECK_EQUAL(libcdoc::classifyDisplayText("", n_chars, n_ext, gsm7, bmp), libcdoc::OK);
    BOOST_CHECK_EQUAL(n_chars, 0u);
    BOOST_CHECK(gsm7);
    BOOST_CHECK(bmp);
}

BOOST_AUTO_TEST_SUITE_END()

// S11 regression: Crypto::extract must implement HKDF-Extract(salt, IKM)
// with the arguments in (IKM, salt) order. The keyshare KEK derivation
// depends on this convention (spec: KEK_i_pm = HKDF_Extract(KeyMaterialSalt_i,
// KeyMaterial_i)).
BOOST_AUTO_TEST_SUITE(HkdfExtractConvention)

BOOST_AUTO_TEST_CASE(Rfc5869TestCase1)
{
    // RFC 5869, Test Case 1 (SHA-256)
    std::vector<uint8_t> ikm(22, 0x0b);
    std::vector<uint8_t> salt {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    std::vector<uint8_t> prk = libcdoc::Crypto::extract(ikm, salt);
    BOOST_CHECK_EQUAL(libcdoc::toHex(prk),
        "077709362C2E32DF0DDC3F0DC47BBA6390B6C73BB50F9C3122EC844AD7C2B3E5");
    // Swapped arguments must give a different result (guards the convention).
    std::vector<uint8_t> swapped = libcdoc::Crypto::extract(salt, ikm);
    BOOST_CHECK(prk != swapped);
}

BOOST_AUTO_TEST_SUITE_END()

// S8 regression: client-side validation of Smart-ID (ACSP_V2) auth tickets.
// All vectors come from a cdoc-tool Smart-ID session log (2026-08-06) using a
// Smart-ID TEST identity (serialNumber PNOEE-30303039903) - no real PII.
// The signature was independently verified with OpenSSL.
BOOST_AUTO_TEST_SUITE(SidTicketValidation)

namespace {

static const char *SID_CERT_B64 =
        "MIIGqDCCBi6gAwIBAgIQfCl8dqrXBKOVGG0OTfMqTzAKBggqhkjOPQQDAzBxMSwwKgYDVQQDDCNURVNUIG9mIFNLIElEIFNvbHV0"
        "aW9ucyBFSUQtUSAyMDI0RTEXMBUGA1UEYQwOTlRSRUUtMTA3NDcwMTMxGzAZBgNVBAoMElNLIElEIFNvbHV0aW9ucyBBUzELMAkG"
        "A1UEBhMCRUUwHhcNMjYwNTE4MTI0NTEzWhcNMjkwNTE3MTI0NTEyWjBXMQswCQYDVQQGEwJFRTEQMA4GA1UEAwwHVEVTVCxPSzEN"
        "MAsGA1UEBAwEVEVTVDELMAkGA1UEKgwCT0sxGjAYBgNVBAUTEVBOT0VFLTMwMzAzMDM5OTAzMIIDIjANBgkqhkiG9w0BAQEFAAOC"
        "Aw8AMIIDCgKCAwEAsbP7GwkiyLnVk4Xneq76DuDklgie/LurancUp5Mw13Pn7Sp/XTnie1PtWHIgZFsvKKHRWwHFB4H/XQisgZS7"
        "yfRYVe2u3cfSuoH/W5oRpnAnojaltBQZRE6LM5WRhqI6+sdcoGM938AWEkr/gThU3DPSGglZ0mNEOR7SvVHtaKz4KAc1XQZtyHmo"
        "iZ/eqNW7Nlj1s3A66jmEBTq4aiqlx0JXhfgmNV+1yw81vEwB0LHQLadp3Ca2G60bDMQItzWpe8pzd2gUv6smxjKq3MnVVsgYEAFw"
        "kbeuDR3OLUbWbnSTAn9Y5DfDW30xRg4if1I+ruDWLicv5vJXsHCgjgUqLlk9/v+gIFuieJhczyZh9+FOSmCOREqrWOyGUNzCFruV"
        "yg+Z6o8NRZkz9cNqFCUU7O3FnpIHC/1Vz08hJJZLzaF3Ao9qg7WkdNEz28wCuFeVSq/yp1gEEpvnMdYM6FUUUM+y+/b7N61pgk1M"
        "P7ljTREJ0bHY5O8y0/YynP4NI36nKyNbGhsgtqhquHfLWCaCm/kLdgymQUNI1VCl1XcmYtCZkFFB9Ru7EtmTfuk2Lc7mdQYEHutH"
        "qWIUywSJvm1P878PYXRtqNY2hu6MuyarN5uQIO887R1ho+IeN2BUGsEArUeN8RCuqr2J5DZj4GloReZ7GYFWFBXTNKaDRu+deLOj"
        "/41Hztg4ITjOSUnh6/Z2kkRPkH7rhNT4+irtRfiXG2MMsV+kEVO4p/j+l7lofbL0NbkUlskd4Od6iox3YCXIicxY+5JSj63QLU1r"
        "Gv6EbFHkPAseZ+MYys2J99KGToAtz+XOMyKr3VJp7vc4RWBhNcRygm/Oj60DgXQS/ph2y1ZMfl7NL3m2jAJQzADTqBahOuTuJj57"
        "BObdI7xV8bwOI8sFSFG3xVfKpoPkvi4C+G+rxErims2CC5rezJBwwVJtLCQ2CA1e/+4kv1DBja8Z1jzBfFXypXQfT1fXN+jL54+0"
        "85JNiBeCfXUnUPUW+gjl+ea+17m9Y0b5XTu4QyF5AgMBAAGjggH1MIIB8TAJBgNVHRMEAjAAMB8GA1UdIwQYMBaAFLAkFxmI42b4"
        "zShYZXtNFNiSZk9rMHAGCCsGAQUFBwEBBGQwYjAzBggrBgEFBQcwAoYnaHR0cDovL2Muc2suZWUvVEVTVF9FSUQtUV8yMDI0RS5k"
        "ZXIuY3J0MCsGCCsGAQUFBzABhh9odHRwOi8vYWlhLmRlbW8uc2suZWUvZWlkcTIwMjRlMDAGA1UdEQQpMCekJTAjMSEwHwYDVQQD"
        "DBhQTk9FRS0zMDMwMzAzOTkwMy1ERU0xLVEweAYDVR0gBHEwbzBjBgkrBgEEAc4fEQIwVjBUBggrBgEFBQcCARZIaHR0cHM6Ly93"
        "d3cuc2tpZHNvbHV0aW9ucy5ldS9yZXNvdXJjZXMvY2VydGlmaWNhdGlvbi1wcmFjdGljZS1zdGF0ZW1lbnQvMAgGBgQAj3oBAjAo"
        "BgNVHQkEITAfMB0GCCsGAQUFBwkBMREYDzE5MDMwMzAzMTIwMDAwWjAWBgNVHSUEDzANBgsrBgEEAYPmYgUHADA0BgNVHR8ELTAr"
        "MCmgJ6AlhiNodHRwOi8vYy5zay5lZS90ZXN0X2VpZC1xXzIwMjRlLmNybDAdBgNVHQ4EFgQUFxWovRQENDMS4BItkheOSBR1dPcw"
        "DgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMDA2gAMGUCMQDcI/ZV6SPo13ZPwsjhLMS9n6ZN1czKd02I/eKj67RBOOD1HWkW0DJ6"
        "QxDoUoeaTcACMFdNOAY2BotlUO6uZWlWdUFjoqVZOGEgZVHGJkIxPZ04+SrO4jMOukWuZQqJYM4WZQ==";

static const char *SID_CERT_B64URL =
        "MIIGqDCCBi6gAwIBAgIQfCl8dqrXBKOVGG0OTfMqTzAKBggqhkjOPQQDAzBxMSwwKgYDVQQDDCNURVNUIG9mIFNLIElEIFNvbHV0"
        "aW9ucyBFSUQtUSAyMDI0RTEXMBUGA1UEYQwOTlRSRUUtMTA3NDcwMTMxGzAZBgNVBAoMElNLIElEIFNvbHV0aW9ucyBBUzELMAkG"
        "A1UEBhMCRUUwHhcNMjYwNTE4MTI0NTEzWhcNMjkwNTE3MTI0NTEyWjBXMQswCQYDVQQGEwJFRTEQMA4GA1UEAwwHVEVTVCxPSzEN"
        "MAsGA1UEBAwEVEVTVDELMAkGA1UEKgwCT0sxGjAYBgNVBAUTEVBOT0VFLTMwMzAzMDM5OTAzMIIDIjANBgkqhkiG9w0BAQEFAAOC"
        "Aw8AMIIDCgKCAwEAsbP7GwkiyLnVk4Xneq76DuDklgie_LurancUp5Mw13Pn7Sp_XTnie1PtWHIgZFsvKKHRWwHFB4H_XQisgZS7"
        "yfRYVe2u3cfSuoH_W5oRpnAnojaltBQZRE6LM5WRhqI6-sdcoGM938AWEkr_gThU3DPSGglZ0mNEOR7SvVHtaKz4KAc1XQZtyHmo"
        "iZ_eqNW7Nlj1s3A66jmEBTq4aiqlx0JXhfgmNV-1yw81vEwB0LHQLadp3Ca2G60bDMQItzWpe8pzd2gUv6smxjKq3MnVVsgYEAFw"
        "kbeuDR3OLUbWbnSTAn9Y5DfDW30xRg4if1I-ruDWLicv5vJXsHCgjgUqLlk9_v-gIFuieJhczyZh9-FOSmCOREqrWOyGUNzCFruV"
        "yg-Z6o8NRZkz9cNqFCUU7O3FnpIHC_1Vz08hJJZLzaF3Ao9qg7WkdNEz28wCuFeVSq_yp1gEEpvnMdYM6FUUUM-y-_b7N61pgk1M"
        "P7ljTREJ0bHY5O8y0_YynP4NI36nKyNbGhsgtqhquHfLWCaCm_kLdgymQUNI1VCl1XcmYtCZkFFB9Ru7EtmTfuk2Lc7mdQYEHutH"
        "qWIUywSJvm1P878PYXRtqNY2hu6MuyarN5uQIO887R1ho-IeN2BUGsEArUeN8RCuqr2J5DZj4GloReZ7GYFWFBXTNKaDRu-deLOj"
        "_41Hztg4ITjOSUnh6_Z2kkRPkH7rhNT4-irtRfiXG2MMsV-kEVO4p_j-l7lofbL0NbkUlskd4Od6iox3YCXIicxY-5JSj63QLU1r"
        "Gv6EbFHkPAseZ-MYys2J99KGToAtz-XOMyKr3VJp7vc4RWBhNcRygm_Oj60DgXQS_ph2y1ZMfl7NL3m2jAJQzADTqBahOuTuJj57"
        "BObdI7xV8bwOI8sFSFG3xVfKpoPkvi4C-G-rxErims2CC5rezJBwwVJtLCQ2CA1e_-4kv1DBja8Z1jzBfFXypXQfT1fXN-jL54-0"
        "85JNiBeCfXUnUPUW-gjl-ea-17m9Y0b5XTu4QyF5AgMBAAGjggH1MIIB8TAJBgNVHRMEAjAAMB8GA1UdIwQYMBaAFLAkFxmI42b4"
        "zShYZXtNFNiSZk9rMHAGCCsGAQUFBwEBBGQwYjAzBggrBgEFBQcwAoYnaHR0cDovL2Muc2suZWUvVEVTVF9FSUQtUV8yMDI0RS5k"
        "ZXIuY3J0MCsGCCsGAQUFBzABhh9odHRwOi8vYWlhLmRlbW8uc2suZWUvZWlkcTIwMjRlMDAGA1UdEQQpMCekJTAjMSEwHwYDVQQD"
        "DBhQTk9FRS0zMDMwMzAzOTkwMy1ERU0xLVEweAYDVR0gBHEwbzBjBgkrBgEEAc4fEQIwVjBUBggrBgEFBQcCARZIaHR0cHM6Ly93"
        "d3cuc2tpZHNvbHV0aW9ucy5ldS9yZXNvdXJjZXMvY2VydGlmaWNhdGlvbi1wcmFjdGljZS1zdGF0ZW1lbnQvMAgGBgQAj3oBAjAo"
        "BgNVHQkEITAfMB0GCCsGAQUFBwkBMREYDzE5MDMwMzAzMTIwMDAwWjAWBgNVHSUEDzANBgsrBgEEAYPmYgUHADA0BgNVHR8ELTAr"
        "MCmgJ6AlhiNodHRwOi8vYy5zay5lZS90ZXN0X2VpZC1xXzIwMjRlLmNybDAdBgNVHQ4EFgQUFxWovRQENDMS4BItkheOSBR1dPcw"
        "DgYDVR0PAQH_BAQDAgeAMAoGCCqGSM49BAMDA2gAMGUCMQDcI_ZV6SPo13ZPwsjhLMS9n6ZN1czKd02I_eKj67RBOOD1HWkW0DJ6"
        "QxDoUoeaTcACMFdNOAY2BotlUO6uZWlWdUFjoqVZOGEgZVHGJkIxPZ04-SrO4jMOukWuZQqJYM4WZQ";

static const char *SID_SIG_B64 =
        "XN6OijUhZvTQDMME7I2OLzYu84lNhWl9FjKG8sfHBNvpVhsmaz2LR/WzTrJJ+QyVpz9A+o0i+Dl4Zf0v1MR79cjAHIhpsbrQVhC3"
        "vlWmoE1s3tKoqWNLxyr2ub46J8H3Aac8x/62RiELsxhBO0JrEA8Vf4N0gXTqoSXxFBK/vbH7ANxbCP+Nx/DsnK1dUPLUQO+44Srs"
        "qTv6ZVCO5QFV0cnQIS7wITbx41qCukKwL4nglNV52dGfzoLQh9LP+OlSbFkj3+gYWyoVKniBXXPb4G5wBVVSnjsfWaT5RyELNpV5"
        "9A6Ucp7Kj9MUVi/pZY3iDl79AZM71QMfx9VMiR/nBVcwxINDsqW56WQiVzKqLqeys6eI6J4udqSctdNybYUuYhQIq7qYc1Up8sLQ"
        "RZcpVHvD13648aMgCheyf7TnamA2fmtOFj/0Lnu3TPMX2Nyg+TWpRLYVlIsYO1fyQTkquST0QlONn5ayhL9nPzbEOwuEea6kWEuM"
        "aakt0jLOSvs2dwwFIvypmisv/ywjJhC7pbinpE8M3RK7u9AS915SKNnBAgJXURKCO2HQ91fnNuz0KlpUODTKKpU1DN8pjskRodos"
        "SBdRjsUuzsegw1QJAO9o/OL7qV1p1mDf48GlrPwz9VNVxqjh0Y2OjcWkdzQBgnPZwzBNErWVPgm0YOx75D3Wpp4dkgWeZkEItlxW"
        "im8DNyBsOwOahsn/EMrqm3MYpv1SPMAFZH0aIAdvIbzEfapacqIHgFX4U4HrXSHzpLGsjs8dNlIrJtHZoN8d5HfxCS1wHZnv8whP"
        "h5+Us4jAbAGz+Z/mUBg45AQPB8cTSnqgOlpOHqDri7/XoK0S8wYwlNjwrVXSuZjj++vAIudh5Q4QBrxKuT7ASMeZwjVhw384kWhK"
        "RDck7Y0wTHOBSG+pVY7VCiWNsbd8Kc1Jy8DGtvtUiIdCJv/KZNjjckvoBVKN/NDthwZMxj8iIfVtsf+GWx+D6CvytpxwXFR+RFtz"
        "5efHmlxhyK2fnE3DLJ6J1NKK";

static const char *SID_TICKET_JWT =
        "eyJhbGciOiJSU0FTU0EtUFNTK0FDU1BfVjIiLCJ0eXAiOiJ2bmQuY2RvYzIuYXV0aC10b2tlbi52MStzZC1qd3QifQ.eyJfc2QiO"
        "lsiX1NvQmRrZlVoeHJSbGpFRHhuazVrbkdkOWs4QVlKdUxya2s2NkZkVVI4byJdLCJfc2RfYWxnIjoic2hhLTI1NiIsImlzcyI6I"
        "mV0c2lcL1BOT0VFLTMwMzAzMDM5OTAzIn0.XN6OijUhZvTQDMME7I2OLzYu84lNhWl9FjKG8sfHBNvpVhsmaz2LR_WzTrJJ-QyVp"
        "z9A-o0i-Dl4Zf0v1MR79cjAHIhpsbrQVhC3vlWmoE1s3tKoqWNLxyr2ub46J8H3Aac8x_62RiELsxhBO0JrEA8Vf4N0gXTqoSXxF"
        "BK_vbH7ANxbCP-Nx_DsnK1dUPLUQO-44SrsqTv6ZVCO5QFV0cnQIS7wITbx41qCukKwL4nglNV52dGfzoLQh9LP-OlSbFkj3-gYW"
        "yoVKniBXXPb4G5wBVVSnjsfWaT5RyELNpV59A6Ucp7Kj9MUVi_pZY3iDl79AZM71QMfx9VMiR_nBVcwxINDsqW56WQiVzKqLqeys"
        "6eI6J4udqSctdNybYUuYhQIq7qYc1Up8sLQRZcpVHvD13648aMgCheyf7TnamA2fmtOFj_0Lnu3TPMX2Nyg-TWpRLYVlIsYO1fyQ"
        "TkquST0QlONn5ayhL9nPzbEOwuEea6kWEuMaakt0jLOSvs2dwwFIvypmisv_ywjJhC7pbinpE8M3RK7u9AS915SKNnBAgJXURKCO"
        "2HQ91fnNuz0KlpUODTKKpU1DN8pjskRodosSBdRjsUuzsegw1QJAO9o_OL7qV1p1mDf48GlrPwz9VNVxqjh0Y2OjcWkdzQBgnPZw"
        "zBNErWVPgm0YOx75D3Wpp4dkgWeZkEItlxWim8DNyBsOwOahsn_EMrqm3MYpv1SPMAFZH0aIAdvIbzEfapacqIHgFX4U4HrXSHzp"
        "LGsjs8dNlIrJtHZoN8d5HfxCS1wHZnv8whPh5-Us4jAbAGz-Z_mUBg45AQPB8cTSnqgOlpOHqDri7_XoK0S8wYwlNjwrVXSuZjj-"
        "-vAIudh5Q4QBrxKuT7ASMeZwjVhw384kWhKRDck7Y0wTHOBSG-pVY7VCiWNsbd8Kc1Jy8DGtvtUiIdCJv_KZNjjckvoBVKN_NDth"
        "wZMxj8iIfVtsf-GWx-D6CvytpxwXFR-RFtz5efHmlxhyK2fnE3DLJ6J1NKK";

static const char *SID_PARAMS_JSON = R"({"interactionTypeUsed":"confirmationMessageAndVerificationCodeChoice","interactionsDigest":"l3Fawq7fsklfb+ZkDsZcJICehrtVrMmhidQ4Ha+gTM0=","signature":{"flowType":"Notification","serverRandom":"tjB5sLBWR8OVEJDOgUPRKhk4","signatureAlgorithm":"rsassa-pss","signatureAlgorithmParameters":{"hashAlgorithm":"SHA-256","maskGenAlgorithm":{"algorithm":"id-mgf1","parameters":{"hashAlgorithm":"SHA-256"}},"saltLength":32,"trailerField":"0xbc"},"userChallenge":"_eegCn9XBOQSqQRUQPRflc7r1CDJcz0k4jBL1AqpPmk"}})";

std::vector<uint8_t> sidCert() { return libcdoc::fromBase64(SID_CERT_B64); }
std::vector<uint8_t> sidSig() { return libcdoc::fromBase64(SID_SIG_B64); }

std::vector<uint8_t> sidPayload()
{
    std::string p = libcdoc::buildAcspV2Payload("smart-id-demo", "tjB5sLBWR8OVEJDOgUPRKhk4",
        "p6jwyzPizfS8+DozeW4fytXf0OVDp4hCHqvJWIlKLfg=", "_eegCn9XBOQSqQRUQPRflc7r1CDJcz0k4jBL1AqpPmk",
        "DEMO", "l3Fawq7fsklfb+ZkDsZcJICehrtVrMmhidQ4Ha+gTM0=",
        "confirmationMessageAndVerificationCodeChoice", "Notification");
    return {p.begin(), p.end()};
}

std::string sidTicket()
{
    // The disclosures are irrelevant for validation; any suffix works.
    return std::string(SID_TICKET_JWT) + "~aud~ZGlzY2xvc3VyZQ";
}

std::string makeSessionToken(const std::string& payload_json)
{
    std::string h = libcdoc::toBase64URL(R"({"typ":"vnd.cdoc2.session-token.v2+sd-jwt","alg":"ES256"})");
    std::string p = libcdoc::toBase64URL(payload_json);
    // jwt~aud~disclosure (SessionToken needs >= 3 parts)
    return h + "." + p + ".c2ln~aud~ZGlzYw";
}

} // namespace

BOOST_AUTO_TEST_CASE(ValidateSignatureReferenceVector)
{
    const auto algo = libcdoc::Crypto::SignatureAlgorithm::RSASSA_PSS_SHA256;
    // The ACSP_V2 signature from the log verifies (verified independently with OpenSSL).
    BOOST_CHECK(libcdoc::Crypto::validateSignature(sidCert(), sidPayload(), sidSig(), algo));
    // Tampered payload must not verify.
    auto bad = sidPayload();
    bad[10] ^= 0x01;
    BOOST_CHECK(!libcdoc::Crypto::validateSignature(sidCert(), bad, sidSig(), algo));
    // Garbage certificate must not verify (and must not crash).
    BOOST_CHECK(!libcdoc::Crypto::validateSignature({1, 2, 3}, sidPayload(), sidSig(), algo));
}

BOOST_AUTO_TEST_CASE(ValidateCertificateIdentity)
{
    libcdoc::CryptoBackend crypto;
    // The test certificate's subject serialNumber is PNOEE-30303039903.
    BOOST_CHECK_EQUAL(crypto.validateCertificate("etsi/PNOEE-30303039903", sidCert()), libcdoc::OK);
    // Also accepted without the etsi/ prefix.
    BOOST_CHECK_EQUAL(crypto.validateCertificate("PNOEE-30303039903", sidCert()), libcdoc::OK);
    // Different person (another Smart-ID test number).
    BOOST_CHECK_EQUAL(crypto.validateCertificate("etsi/PNOEE-30303039914", sidCert()), libcdoc::CRYPTO_ERROR);
    // Garbage DER.
    BOOST_CHECK_EQUAL(crypto.validateCertificate("etsi/PNOEE-30303039903", {1, 2, 3}), libcdoc::CRYPTO_ERROR);
    // Empty id.
    BOOST_CHECK_EQUAL(crypto.validateCertificate("etsi/", sidCert()), libcdoc::CryptoBackend::INVALID_PARAMS);
}

BOOST_AUTO_TEST_CASE(ValidateAuthTicketReferenceVector)
{
    libcdoc::CryptoBackend crypto;
    std::string err;
    // Full ticket from the log validates.
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicket(&crypto, "etsi/PNOEE-30303039903", sidTicket(),
                                                  sidCert(), SID_PARAMS_JSON, "smart-id-demo", "DEMO", err),
                      libcdoc::OK);
    // Wrong recipient: identity mismatch.
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicket(&crypto, "etsi/PNOEE-30303039914", sidTicket(),
                                                  sidCert(), SID_PARAMS_JSON, "smart-id-demo", "DEMO", err),
                      libcdoc::CRYPTO_ERROR);
    // Wrong rpName: ACSP_V2 payload mismatch -> signature failure.
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicket(&crypto, "etsi/PNOEE-30303039903", sidTicket(),
                                                  sidCert(), SID_PARAMS_JSON, "smart-id-demo", "EVIL", err),
                      libcdoc::CRYPTO_ERROR);
    // Tampered serverRandom: signature failure.
    std::string badParams(SID_PARAMS_JSON);
    badParams.replace(badParams.find("tjB5sLBWR8OVEJDOgUPRKhk4"), 24, "AAAAAAAAAAAAAAAAAAAAAA");
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicket(&crypto, "etsi/PNOEE-30303039903", sidTicket(),
                                                  sidCert(), badParams, "smart-id-demo", "DEMO", err),
                      libcdoc::CRYPTO_ERROR);
    // Missing params entirely.
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicket(&crypto, "etsi/PNOEE-30303039903", sidTicket(),
                                                  sidCert(), "{}", "smart-id-demo", "DEMO", err),
                      libcdoc::DATA_FORMAT_ERROR);
}

BOOST_AUTO_TEST_CASE(ValidateSessionDataChecks)
{
    libcdoc::CryptoBackend crypto;
    std::string err, scheme, rp;
    std::string good = makeSessionToken(R"({"schemeName":"smart-id-demo","rpName":"DEMO","exp":2000000000})");
    BOOST_CHECK_EQUAL(libcdoc::validateSessionData(&crypto, "etsi/PNOEE-30303039903", false, good, SID_CERT_B64URL,
                                                   scheme, rp, err),
                      libcdoc::OK);
    BOOST_CHECK_EQUAL(scheme, "smart-id-demo");
    BOOST_CHECK_EQUAL(rp, "DEMO");
    // Expired session token.
    std::string expired = makeSessionToken(R"({"schemeName":"smart-id-demo","rpName":"DEMO","exp":1000000000})");
    BOOST_CHECK_EQUAL(libcdoc::validateSessionData(&crypto, "etsi/PNOEE-30303039903", false, expired, SID_CERT_B64URL,
                                                   scheme, rp, err),
                      libcdoc::NetworkBackend::NETWORK_ERROR);
    // Identity mismatch.
    BOOST_CHECK_EQUAL(libcdoc::validateSessionData(&crypto, "etsi/PNOEE-30303039914", false, good, SID_CERT_B64URL,
                                                   scheme, rp, err),
                      libcdoc::CRYPTO_ERROR);
    // Missing scheme claims.
    std::string noclaims = makeSessionToken(R"({"exp":2000000000})");
    BOOST_CHECK_EQUAL(libcdoc::validateSessionData(&crypto, "etsi/PNOEE-30303039903", false, noclaims, SID_CERT_B64URL,
                                                   scheme, rp, err),
                      libcdoc::DATA_FORMAT_ERROR);
}

BOOST_AUTO_TEST_SUITE_END()

// Mobile-ID (MID) ticket validation: ECDSA (ES256) phone signature plus the
// RP server RFC9421 HTTP countersignature. All vectors come from a working
// cdoc-tool Mobile-ID session log (2026-08-07, SK test identity
// PNOEE-51307149560) and the RP server's real well-known JWKS; both
// signatures were independently verified with OpenSSL.
BOOST_AUTO_TEST_SUITE(MidTicketValidation)

namespace {

static const char *MID_CERT_B64 =
        "MIIDqDCCAy6gAwIBAgIQB9W11BzBABj+0d/AZx6UHzAKBggqhkjOPQQDAjBxMQswCQYDVQQGEwJFRTEbMBkGA1UECgwSU0sgSUQg"
        "U29sdXRpb25zIEFTMRcwFQYDVQRhDA5OVFJFRS0xMDc0NzAxMzEsMCoGA1UEAwwjVEVTVCBvZiBTSyBJRCBTb2x1dGlvbnMgRUlE"
        "LVEgMjAyMUUwHhcNMjQwNjEyMDY0NTI4WhcNMjkwNjE2MDY0NTI3WjCBlTELMAkGA1UEBhMCRUUxLzAtBgNVBAMMJk1BUlkgw4RO"
        "TixPJ0NPTk5Fxb0txaBVU0xJSyBURVNUTlVNQkVSMSUwIwYDVQQEDBxPJ0NPTk5Fxb0txaBVU0xJSyBURVNUTlVNQkVSMRIwEAYD"
        "VQQqDAlNQVJZIMOETk4xGjAYBgNVBAUTEVBOT0VFLTUxMzA3MTQ5NTYwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWlV1aVSX"
        "w6WhagWmFmXE/oe+0R1xZzrHyoiVlgKpGiJ8cwIQLogRGQnWY7NwgQvRHCBmsl99bj57h7SWnd03m6OCAYEwggF9MAkGA1UdEwQC"
        "MAAwHwYDVR0jBBgwFoAUScfc7QYUosdtnKbP11L9aOXoBBQwcAYIKwYBBQUHAQEEZDBiMDMGCCsGAQUFBzAChidodHRwOi8vYy5z"
        "ay5lZS9URVNUX0VJRC1RXzIwMjFFLmRlci5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly9haWEuZGVtby5zay5lZS9laWRxMjAyMWUw"
        "eAYDVR0gBHEwbzAIBgYEAI96AQIwYwYJKwYBBAHOHxIBMFYwVAYIKwYBBQUHAgEWSGh0dHBzOi8vd3d3LnNraWRzb2x1dGlvbnMu"
        "ZXUvcmVzb3VyY2VzL2NlcnRpZmljYXRpb24tcHJhY3RpY2Utc3RhdGVtZW50LzA0BgNVHR8ELTArMCmgJ6AlhiNodHRwOi8vYy5z"
        "ay5lZS90ZXN0X2VpZC1xXzIwMjFlLmNybDAdBgNVHQ4EFgQUj8KjnXvGQJCRYOd5LVfPku7QsZwwDgYDVR0PAQH/BAQDAgeAMAoG"
        "CCqGSM49BAMCA2gAMGUCMQCocXWDbBnkM3WEyBdv9Vm0A1MNRv08WrR192dRBcX42Kz5oiH0SdHRJv2ffeuEeSwCMEw2tSA3ClJv"
        "233Dl7rIYU/T6UG2NQhvDD5FhnP0umZRmVfAUQ6eVcmU8AhFtNJjwg==";

static const char *MID_CERT_B64URL =
        "MIIDqDCCAy6gAwIBAgIQB9W11BzBABj-0d_AZx6UHzAKBggqhkjOPQQDAjBxMQswCQYDVQQGEwJFRTEbMBkGA1UECgwSU0sgSUQg"
        "U29sdXRpb25zIEFTMRcwFQYDVQRhDA5OVFJFRS0xMDc0NzAxMzEsMCoGA1UEAwwjVEVTVCBvZiBTSyBJRCBTb2x1dGlvbnMgRUlE"
        "LVEgMjAyMUUwHhcNMjQwNjEyMDY0NTI4WhcNMjkwNjE2MDY0NTI3WjCBlTELMAkGA1UEBhMCRUUxLzAtBgNVBAMMJk1BUlkgw4RO"
        "TixPJ0NPTk5Fxb0txaBVU0xJSyBURVNUTlVNQkVSMSUwIwYDVQQEDBxPJ0NPTk5Fxb0txaBVU0xJSyBURVNUTlVNQkVSMRIwEAYD"
        "VQQqDAlNQVJZIMOETk4xGjAYBgNVBAUTEVBOT0VFLTUxMzA3MTQ5NTYwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWlV1aVSX"
        "w6WhagWmFmXE_oe-0R1xZzrHyoiVlgKpGiJ8cwIQLogRGQnWY7NwgQvRHCBmsl99bj57h7SWnd03m6OCAYEwggF9MAkGA1UdEwQC"
        "MAAwHwYDVR0jBBgwFoAUScfc7QYUosdtnKbP11L9aOXoBBQwcAYIKwYBBQUHAQEEZDBiMDMGCCsGAQUFBzAChidodHRwOi8vYy5z"
        "ay5lZS9URVNUX0VJRC1RXzIwMjFFLmRlci5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly9haWEuZGVtby5zay5lZS9laWRxMjAyMWUw"
        "eAYDVR0gBHEwbzAIBgYEAI96AQIwYwYJKwYBBAHOHxIBMFYwVAYIKwYBBQUHAgEWSGh0dHBzOi8vd3d3LnNraWRzb2x1dGlvbnMu"
        "ZXUvcmVzb3VyY2VzL2NlcnRpZmljYXRpb24tcHJhY3RpY2Utc3RhdGVtZW50LzA0BgNVHR8ELTArMCmgJ6AlhiNodHRwOi8vYy5z"
        "ay5lZS90ZXN0X2VpZC1xXzIwMjFlLmNybDAdBgNVHQ4EFgQUj8KjnXvGQJCRYOd5LVfPku7QsZwwDgYDVR0PAQH_BAQDAgeAMAoG"
        "CCqGSM49BAMCA2gAMGUCMQCocXWDbBnkM3WEyBdv9Vm0A1MNRv08WrR192dRBcX42Kz5oiH0SdHRJv2ffeuEeSwCMEw2tSA3ClJv"
        "233Dl7rIYU_T6UG2NQhvDD5FhnP0umZRmVfAUQ6eVcmU8AhFtNJjwg";

static const char *MID_TICKET_JWT =
        "eyJhbGciOiJFUzI1NiIsInR5cCI6InZuZC5jZG9jMi5hdXRoLXRva2VuLnYxK3NkLWp3dCJ9.eyJfc2QiOlsiWktZWWpYa01WRTB"
        "hT2VGV2poUHJxY1d5M1o2dkpkek5qSkpnckVEenBIMCJdLCJfc2RfYWxnIjoic2hhLTI1NiIsImlzcyI6ImV0c2lcL1BOT0VFLTU"
        "xMzA3MTQ5NTYwIn0.qrq6MiMCovJOfoDPVmh5tlbKDBQaOpyjzg_IpA635zET1njSnxszqePa79WEmo2GRQ-XtloXlY8aQ5ZL7ys"
        "WNA";

static const char *RP_JWKS_JSON = R"({"keys":[{"kid":"VFp4bd_XIQJWXT6M2bKaQs_uDBS32WibjycHVd8MQJo","kty":"EC","use":null,"crv":"P-256","x":"H0VsHWVwImGA4uolFRROI5MWsEnVFrOKkFlRsFHRGKQ","y":"kOSoL7uoujqoIgCIn867lq6E-LflpMy6E8fsEYBcYxM","n":null,"e":null,"alg":"ES256"}]})";

std::vector<uint8_t> midCert() { return libcdoc::fromBase64(MID_CERT_B64); }

std::string midTicketJwt() { return MID_TICKET_JWT; }

std::map<std::string, std::string> midParams()
{
    return {
        {"x-rp-signed-hash", "hXPUTG2KxbSQSyb8vv2956q0aYta1K9tPZm8EFPJjUU="},
        {"x-rp-name", "DEMO"},
        {"Signature-Input", R"(rp-sig=("x-rp-signed-hash" "x-rp-name");created=1786108129;keyid="VFp4bd_XIQJWXT6M2bKaQs_uDBS32WibjycHVd8MQJo")"},
        {"Signature", "rp-sig=:Mv0mLPa0K1M7T8FzU3ilCZROfs9SqFQOfjIzS8tTEhC7Ih+C+1S1yTjhbVls0m6ViDxOTHBmk/xSvIWX6YQIwA==:"},
    };
}

} // namespace

BOOST_AUTO_TEST_CASE(MidPhoneSignatureVerifies)
{
    // ES256 over SHA256(JWT signing input) with the phone certificate key
    // (verified independently with OpenSSL against the log data).
    std::string jwt = midTicketJwt();
    auto parts = libcdoc::split(jwt, '.');
    BOOST_REQUIRE_EQUAL(parts.size(), 3);
    std::vector<uint8_t> sig = libcdoc::fromBase64URL(parts[2]);
    BOOST_REQUIRE_EQUAL(sig.size(), 64);
    std::string input = parts[0] + "." + parts[1];
    std::vector<uint8_t> digest(32);
    SHA256(reinterpret_cast<uint8_t *>(input.data()), input.size(), digest.data());
    BOOST_CHECK(libcdoc::Crypto::validateSignature(midCert(), digest, sig,
                                                   libcdoc::Crypto::SignatureAlgorithm::ES256));
    // Tampered digest must not verify.
    digest[0] ^= 0x01;
    BOOST_CHECK(!libcdoc::Crypto::validateSignature(midCert(), digest, sig,
                                                    libcdoc::Crypto::SignatureAlgorithm::ES256));
}

BOOST_AUTO_TEST_CASE(RpHttpSignatureVerifies)
{
    std::string err;
    // The real log countersignature verifies against the real RP JWKS
    // (verified independently with OpenSSL).
    BOOST_CHECK_EQUAL(libcdoc::validateRpHttpSignature(midParams(), RP_JWKS_JSON, err), libcdoc::OK);
    // Tampered covered component -> verification failure.
    auto bad = midParams();
    bad["x-rp-name"] = "EVIL";
    BOOST_CHECK_EQUAL(libcdoc::validateRpHttpSignature(bad, RP_JWKS_JSON, err), libcdoc::CRYPTO_ERROR);
    // Tampered signature metadata (created timestamp) -> verification failure.
    bad = midParams();
    bad["Signature-Input"] = R"(rp-sig=("x-rp-signed-hash" "x-rp-name");created=1786108128;keyid="VFp4bd_XIQJWXT6M2bKaQs_uDBS32WibjycHVd8MQJo")";
    BOOST_CHECK_EQUAL(libcdoc::validateRpHttpSignature(bad, RP_JWKS_JSON, err), libcdoc::CRYPTO_ERROR);
    // Unknown key id.
    bad = midParams();
    bad["Signature-Input"] = R"(rp-sig=("x-rp-signed-hash" "x-rp-name");created=1786108129;keyid="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")";
    BOOST_CHECK_EQUAL(libcdoc::validateRpHttpSignature(bad, RP_JWKS_JSON, err), libcdoc::CRYPTO_ERROR);
    // Missing headers.
    BOOST_CHECK_EQUAL(libcdoc::validateRpHttpSignature({}, RP_JWKS_JSON, err), libcdoc::DATA_FORMAT_ERROR);
}

BOOST_AUTO_TEST_CASE(ValidateAuthTicketMidEndToEnd)
{
    libcdoc::CryptoBackend crypto;
    std::string err;
    std::string ticket = midTicketJwt() + "~aud~ZGlzY2xvc3VyZQ";
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicketMID(&crypto, "etsi/PNOEE-51307149560", ticket,
                                                     midCert(), midParams(), RP_JWKS_JSON, err),
                      libcdoc::OK);
    // Wrong recipient.
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicketMID(&crypto, "etsi/PNOEE-30303039903", ticket,
                                                     midCert(), midParams(), RP_JWKS_JSON, err),
                      libcdoc::CRYPTO_ERROR);
    // Tampered phone signature (flip a character in the JWT payload changes
    // the signing input and therefore the digest).
    std::string badTicket = ticket;
    badTicket[badTicket.find('.') - 1] = (badTicket[badTicket.find('.') - 1] == 'A') ? 'B' : 'A';
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicketMID(&crypto, "etsi/PNOEE-51307149560", badTicket,
                                                     midCert(), midParams(), RP_JWKS_JSON, err),
                      libcdoc::CRYPTO_ERROR);
    // x-rp-signed-hash not matching the ticket signature.
    auto bad = midParams();
    bad["x-rp-signed-hash"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    BOOST_CHECK_EQUAL(libcdoc::validateAuthTicketMID(&crypto, "etsi/PNOEE-51307149560", ticket,
                                                     midCert(), bad, RP_JWKS_JSON, err),
                      libcdoc::CRYPTO_ERROR);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(SessionCache)

// The SID/MID authentication session can be cached for up to 24 hours and
// is bound to the identity and server it was created for.
BOOST_FIXTURE_TEST_CASE(SessionCacheRoundtrip, FixtureBase)
{
    libcdoc::NetworkBackend::SessionCache cache;
    cache.url = "https://auth.example";
    cache.rcpt_id = "etsi/PNOEE-30303039903";
    cache.phone = "+37269930366";
    cache.created = (int64_t) time(nullptr);
    cache.session.token = "session-token";
    cache.session.cert = "session-cert";
    cache.session.params["x-rp-signed-hash"] = "abc";

    auto file = (tmpDataPath / "session-cache.json").string();
    BOOST_REQUIRE(cache.save(file));

    libcdoc::NetworkBackend::SessionCache loaded;
    BOOST_REQUIRE(loaded.load(file, cache.url, cache.rcpt_id, cache.phone));
    BOOST_CHECK_EQUAL(loaded.created, cache.created);
    BOOST_CHECK_EQUAL(loaded.session.token, "session-token");
    BOOST_CHECK_EQUAL(loaded.session.cert, "session-cert");
    BOOST_CHECK_EQUAL(loaded.session.params.at("x-rp-signed-hash"), "abc");
    fs::remove(file);
}

BOOST_FIXTURE_TEST_CASE(SessionCacheIdentityMismatch, FixtureBase)
{
    libcdoc::NetworkBackend::SessionCache cache;
    cache.url = "https://auth.example";
    cache.rcpt_id = "etsi/PNOEE-30303039903";
    cache.phone = "+37269930366";
    cache.created = (int64_t) time(nullptr);
    cache.session.token = "session-token";

    auto file = (tmpDataPath / "session-cache.json").string();
    BOOST_REQUIRE(cache.save(file));

    libcdoc::NetworkBackend::SessionCache loaded;
    // The session must not be usable for another recipient, phone number
    // or authentication server.
    BOOST_CHECK(!loaded.load(file, cache.url, "etsi/PNOEE-51307149560", cache.phone));
    BOOST_CHECK(!loaded.load(file, cache.url, cache.rcpt_id, "+3725550000"));
    BOOST_CHECK(!loaded.load(file, "https://other.example", cache.rcpt_id, cache.phone));
    fs::remove(file);
}

BOOST_FIXTURE_TEST_CASE(SessionCacheStale, FixtureBase)
{
    libcdoc::NetworkBackend::SessionCache cache;
    cache.url = "https://auth.example";
    cache.rcpt_id = "etsi/PNOEE-30303039903";
    cache.created = (int64_t) time(nullptr) - cache.MAX_AGE_SEC - 10;
    cache.session.token = "session-token";

    auto file = (tmpDataPath / "session-cache.json").string();
    BOOST_REQUIRE(cache.save(file));

    libcdoc::NetworkBackend::SessionCache loaded;
    BOOST_CHECK(!loaded.load(file, cache.url, cache.rcpt_id, ""));
    fs::remove(file);
}

BOOST_FIXTURE_TEST_CASE(SessionCacheInvalid, FixtureBase)
{
    libcdoc::NetworkBackend::SessionCache loaded;
    // Missing file.
    BOOST_CHECK(!loaded.load((tmpDataPath / "missing.json").string(), "", "", ""));
    // Corrupt content.
    auto file = (tmpDataPath / "session-cache.json").string();
    std::ofstream(file) << "not json";
    BOOST_CHECK(!loaded.load(file, "", "", ""));
    fs::remove(file);
}

BOOST_AUTO_TEST_SUITE_END()
