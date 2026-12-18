#pragma once

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include "LicenseTestSupport.hpp"

#include <memory>
#include <vector>

namespace {

std::string base64(const unsigned char* data, std::size_t length)
{
  std::vector<unsigned char> buffer(4 * ((length + 2) / 3) + 1);
  int size = EVP_EncodeBlock(buffer.data(), data, static_cast<int>(length));
  require(size > 0, "Base64 encoding failed");
  return std::string(reinterpret_cast<const char*>(buffer.data()), size);
}

// Generate a disposable signer so the tests need neither live credentials nor a clock fixture.
struct Signer {
  bool ml;
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key;
  std::string compact, pem, key_id;

  explicit Signer(bool ml_dsa) : ml(ml_dsa), key(nullptr, EVP_PKEY_free)
  {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(
        EVP_PKEY_CTX_new_from_name(nullptr, ml ? "ML-DSA-44" : "RSA", nullptr), EVP_PKEY_CTX_free);
#else
    require(!ml, "This OpenSSL build supports only the legacy RSA tests");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(
        EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
#endif
    EVP_PKEY* generated = nullptr;
    require(generator && EVP_PKEY_keygen_init(generator.get()) == 1 &&
            EVP_PKEY_keygen(generator.get(), &generated) == 1, "Key generation failed");
    key.reset(generated);

    int size = i2d_PUBKEY(key.get(), nullptr);
    require(size > 0, "Missing public key");
    std::vector<unsigned char> der(size);
    auto out = der.data();
    require(i2d_PUBKEY(key.get(), &out) == size, "Public key encoding failed");
    compact = base64(der.data(), der.size());
    pem = "-----BEGIN PUBLIC KEY-----\n";
    for (std::size_t i = 0; i < compact.size(); i += 64) { pem += compact.substr(i, 64) + "\n"; }
    pem += "-----END PUBLIC KEY-----\n";

    unsigned char digest[32];
    unsigned int length = 0;
    require(EVP_Digest(der.data(), der.size(), digest, &length, EVP_sha256(), nullptr) == 1 &&
            length == sizeof(digest), "Digest failed");
    for (auto byte : digest) {
      key_id += "0123456789abcdef"[byte >> 4];
      key_id += "0123456789abcdef"[byte & 15];
    }
  }

  std::string sign(std::string const& license, bool corrupt = false) const
  {
    std::string payload = ml ? "{\"format\":\"MLDsaV1\",\"algorithm\":\"ML-DSA-44\",\"keyId\":\""
        + key_id + "\",\"license\":" + license + "}" : license;
    auto bytes = reinterpret_cast<const unsigned char*>(payload.data());
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_destroy)> ctx(EVP_MD_CTX_create(), EVP_MD_CTX_destroy);
#else
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
#endif
    require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, ml ? nullptr : EVP_sha256(),
                                     nullptr, key.get()) == 1, "Signing initialization failed");
    std::size_t length = 0;
#if OPENSSL_VERSION_NUMBER < 0x10101000L
    require(EVP_DigestSignUpdate(ctx.get(), bytes, payload.size()) == 1 &&
            EVP_DigestSignFinal(ctx.get(), nullptr, &length) == 1 && length > 0, "RSA signing failed");
    std::vector<unsigned char> signature(length);
    require(EVP_DigestSignFinal(ctx.get(), signature.data(), &length) == 1, "Signing failed");
#else
    require(EVP_DigestSign(ctx.get(), nullptr, &length, bytes, payload.size()) == 1 && length > 0,
            "Missing signature length");
    std::vector<unsigned char> signature(length);
    require(EVP_DigestSign(ctx.get(), signature.data(), &length, bytes, payload.size()) == 1,
            "Signing failed");
#endif
    if (corrupt) { signature[0] ^= 1; }
    std::string field = ml ? "signedPayload" : "licenseKey";
    return "{\"result\":0,\"" + field + "\":\"" + base64(bytes, payload.size()) +
        "\",\"signature\":\"" + base64(signature.data(), length) + "\"}";
  }
};

#ifdef CRYPTOLENS_TEST_NATIVE_RSA
std::string rsa_modulus(Signer const& signer)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  BIGNUM* n = nullptr;
  require(EVP_PKEY_get_bn_param(signer.key.get(), "n", &n) == 1, "Missing RSA modulus");
  std::unique_ptr<BIGNUM, decltype(&BN_free)> modulus(n, BN_free);
#elif OPENSSL_VERSION_NUMBER < 0x10100000L
  std::unique_ptr<RSA, decltype(&RSA_free)> rsa(EVP_PKEY_get1_RSA(signer.key.get()), RSA_free);
  require(rsa && rsa->n, "Missing RSA modulus");
  const BIGNUM* n = rsa->n;
#else
  auto rsa = EVP_PKEY_get0_RSA(signer.key.get());
  require(rsa != nullptr, "Missing RSA key");
  const BIGNUM* n = nullptr;
  RSA_get0_key(rsa, &n, nullptr, nullptr);
  require(n != nullptr, "Missing RSA modulus");
#endif
  std::vector<unsigned char> bytes(BN_num_bytes(n));
  require(BN_bn2bin(n, bytes.data()) == static_cast<int>(bytes.size()), "RSA modulus encoding failed");

  return base64(bytes.data(), bytes.size());
}
#endif

} // namespace
