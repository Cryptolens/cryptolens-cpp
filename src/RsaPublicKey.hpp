#pragma once

#include <climits>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include "base64.hpp"

#ifdef _WIN32
#include "SignatureVerifier_CryptoAPI.hpp"
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#endif
#else
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include "SignatureVerifier_OpenSSL3.hpp"
#else
#include "SignatureVerifier_OpenSSL.hpp"
#endif
#endif

namespace cryptolens_io {
namespace v20190401 {
namespace internal {

// Import into a fresh platform verifier. The same key validation runs before
// Activate sends a request and before a saved response is verified.
struct RsaPublicKey {
#ifdef _WIN32
  using Verifier = SignatureVerifier_CryptoAPI;
#elif OPENSSL_VERSION_NUMBER >= 0x30000000L
  using Verifier = SignatureVerifier_OpenSSL3;
#else
  using Verifier = SignatureVerifier_OpenSSL;
#endif

  static bool load(Verifier& verifier, std::string const& text)
  {
    if (text.empty() || text.size() > INT_MAX || text.find('\0') != std::string::npos) {
      return false;
    }

    if (text.front() == '<') {
      if (!read_xml(verifier, text)) { return false; }
    } else if (!read_pem(verifier, text)) {
      return false;
    }

#if defined(_WIN32)
    return verifier.hPubKey_ != 0;
#elif OPENSSL_VERSION_NUMBER >= 0x30000000L
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> check(
        EVP_PKEY_CTX_new(verifier.pkey_, nullptr), EVP_PKEY_CTX_free);
    return check && EVP_PKEY_public_check(check.get()) == 1;
#else
    if (!verifier.rsa) { return false; }
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    auto n = verifier.rsa->n;
    auto e = verifier.rsa->e;
#else
    const BIGNUM *n = nullptr, *e = nullptr;
    RSA_get0_key(verifier.rsa, &n, &e, nullptr);
#endif
    return n && e && BN_is_odd(n) && BN_is_odd(e) && BN_cmp(e, BN_value_one()) > 0 &&
           BN_cmp(e, n) < 0 && !BN_is_negative(n);
#endif
  }

private:
  // Accept the public-only RSAKeyValue exported by the dashboard.
  static bool read_xml(Verifier& verifier, std::string const& text)
  {
    const std::string start = "<RSAKeyValue><Modulus>";
    const std::string middle = "</Modulus><Exponent>";
    const std::string end = "</Exponent></RSAKeyValue>";
    auto split = text.find(middle);
    if (text.compare(0, start.size(), start) != 0 || split == std::string::npos ||
        text.size() < split + middle.size() + end.size() ||
        text.compare(text.size() - end.size(), end.size(), end) != 0) { return false; }

    auto offset = split + middle.size();
    auto modulus = text.substr(start.size(), split - start.size());
    auto exponent = text.substr(offset, text.size() - end.size() - offset);
    auto n = b64_decode(modulus);
    auto e = b64_decode(exponent);
    if (!n || n->size() < 64 || !(n->back() & 1) || !e || e->empty() ||
        !(e->back() & 1)) { return false; }

    basic_Error error;
#ifdef _WIN32
    // CryptoAPI stores the exponent in a DWORD. Never silently substitute AQAB.
    if (e->size() > sizeof(DWORD)) { return false; }
    DWORD value = 0;
    for (auto byte : *e) { value = (value << 8) | byte; }
    if (value < 3) { return false; }
    verifier.set_modulus_base64_(error, modulus, value);
#else
    verifier.set_public_key_base64(error, modulus, exponent);
#endif
    return !error;
  }

  static bool read_pem(Verifier& verifier, std::string const& text)
  {
    const std::string begin = "-----BEGIN PUBLIC KEY-----";
    const std::string end = "-----END PUBLIC KEY-----";
    auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos || text.compare(first, begin.size(), begin) != 0) { return false; }
    first += begin.size();
    auto last = text.find(end, first);
    if (last == std::string::npos ||
        text.find_first_not_of(" \t\r\n", last + end.size()) != std::string::npos) { return false; }
    auto der = b64_decode(text.substr(first, last - first));
    if (!der || der->empty()) { return false; }

#ifdef _WIN32
    CERT_PUBLIC_KEY_INFO* decoded = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, der->data(),
                             static_cast<DWORD>(der->size()), CRYPT_DECODE_ALLOC_FLAG,
                             nullptr, &decoded, &size)) { return false; }
    auto release = [](CERT_PUBLIC_KEY_INFO* ptr) { LocalFree(reinterpret_cast<HLOCAL>(ptr)); };
    std::unique_ptr<CERT_PUBLIC_KEY_INFO, decltype(release)> info(decoded, release);
    if (!info || !info->Algorithm.pszObjId ||
        std::strcmp(info->Algorithm.pszObjId, szOID_RSA_RSA) != 0) { return false; }

    basic_Error error;
    verifier.init(error);
    return !error && CryptImportPublicKeyInfoEx(verifier.hProv_, X509_ASN_ENCODING,
        info.get(), CALG_RSA_KEYX, 0, nullptr, &verifier.hPubKey_);
#else
    const unsigned char* input = der->data();
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        d2i_PUBKEY(nullptr, &input, static_cast<long>(der->size())), EVP_PKEY_free);
    if (!key || input != der->data() + der->size() ||
        EVP_PKEY_base_id(key.get()) != EVP_PKEY_RSA) { return false; }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    verifier.pkey_ = key.release();
#else
    RSA_free(verifier.rsa);
    verifier.rsa = EVP_PKEY_get1_RSA(key.get());
#endif
    return true;
#endif
  }
};

} // namespace internal
} // namespace v20190401
} // namespace cryptolens_io
