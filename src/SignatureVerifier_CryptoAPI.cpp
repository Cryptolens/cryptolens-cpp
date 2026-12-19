#include <algorithm>
#include <memory>
#include <string>

#include "imports/std/optional"

#include "api.hpp"
#include "base64.hpp"
#include "SignatureVerifier_CryptoAPI.hpp"
#include "SignatureVerifier_shared.hpp"

namespace {

constexpr int SIGNATURE_VERIFIER_UNINITIALIZED = 1;
constexpr int CRYPT_ACQUIRE_CONTEXT_FAILED = 2;
constexpr int CRYPT_CREATE_HASH_FAILED = 3;
constexpr int CRYPT_HASH_DATA_FAILED = 4;
constexpr int CRYPT_VERIFY_SIGNATURE_FAILED = 5;
constexpr int CRYPT_IMPORT_KEY_FAILED = 6;
constexpr int DIGEST_VERIFY_FINAL_FAILED = 7;
constexpr int MODULUS_TOO_LARGE = 8;
constexpr int MESSAGE_TOO_LARGE = 9;
constexpr int SIGNATURE_TOO_LARGE = 10;

}

namespace cryptolens_io {

namespace v20190401 {

void
verify(basic_Error & e, HCRYPTPROV hProv, HCRYPTKEY hPubKey, std::vector<unsigned char> const& message, std::vector<unsigned char> & sig)
{
  using namespace errors;
  api::main api;

  constexpr size_t DWORD_MAX = 0xFFFFFFFF;

  if (message.size() > DWORD_MAX) { e.set(api, Subsystem::SignatureVerifier, MESSAGE_TOO_LARGE); return; }
  if (sig.size()     > DWORD_MAX) { e.set(api, Subsystem::SignatureVerifier, SIGNATURE_TOO_LARGE); return; }

  // CryptoAPI assumes things are LSB or whatever, other way around from other people.
  std::reverse(sig.begin(), sig.end());

  HCRYPTHASH hHash = 0;  // Initialized following https://docs.microsoft.com/sv-se/windows/win32/seccrypto/example-c-program-signing-a-hash-and-verifying-the-hash-signature
  if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
    DWORD code = GetLastError();
    e.set(api, Subsystem::SignatureVerifier, CRYPT_CREATE_HASH_FAILED, code);
    goto cleanup;
  }

  if (!CryptHashData(hHash, (const BYTE*)message.data(), (DWORD)message.size(), 0)) {
    DWORD code = GetLastError();
    e.set(api, Subsystem::SignatureVerifier, CRYPT_HASH_DATA_FAILED, code);
    goto cleanup;
  }

  if (!CryptVerifySignature(hHash, (const BYTE*)sig.data(), (DWORD)sig.size(), hPubKey, NULL, 0)) {
    DWORD code = GetLastError();
    e.set(api, Subsystem::SignatureVerifier, CRYPT_VERIFY_SIGNATURE_FAILED, code);
    goto cleanup;
  }

cleanup:
  if (hHash) {
    CryptDestroyHash(hHash);
  }
}

SignatureVerifier_CryptoAPI::SignatureVerifier_CryptoAPI(basic_Error & e) : hProv_{}, hPubKey_{} { }

void SignatureVerifier_CryptoAPI::init(basic_Error & e)
{
  // TODO: Move this to the constructor now that we pass in the error object
  if (!CryptAcquireContext(&this->hProv_, NULL, MS_ENH_RSA_AES_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
    DWORD code = GetLastError();
    e.set(api::main(), errors::Subsystem::SignatureVerifier, CRYPT_ACQUIRE_CONTEXT_FAILED, code);
    return;
  }
}

SignatureVerifier_CryptoAPI::~SignatureVerifier_CryptoAPI()
{
  if (hPubKey_)
  {
    CryptDestroyKey(hPubKey_);
  }

  if (hProv_) {
    CryptReleaseContext(hProv_, 0);
  }
}

/**
 * Sets the modulus of the public key used by the cryptolens.io Web API for signing
 * the responses.
 *
 * This value is unique for each account and can be found on cryptolens.io at the
 * "Account Settings" found in the personal menu ("Hello, <account name>!" in the upper
 * right corner). The public key is listed in XML format as something similar to
 *
 *     <RSAKeyValue><Modulus>AbC=</Modulus><Exponent>deFG</Exponent></RSAKeyValue>
 *
 * and in this case the string "AbC=" should be passed to this method.
 */
void
SignatureVerifier_CryptoAPI::set_modulus_base64(basic_Error & e, std::string const& modulus_base64)
{
  if (e) { return; }

  this->set_modulus_base64_(e, modulus_base64);
  if (e) { e.set_call(api::main(), errors::Call::SIGNATURE_VERIFIER_SET_MODULUS_BASE64); }
}

void
SignatureVerifier_CryptoAPI::set_modulus_base64_(basic_Error & e, std::string const& modulus_base64, DWORD exponent)
{
  using namespace errors;
  constexpr size_t DWORD_MAX = 0xFFFFFFFF;

  if (e) { return; }

  if (!hProv_) {
    init(e);
    if (e) { return; }
  }

  optional<std::vector<unsigned char>> modulus = internal::b64_decode(modulus_base64);
  if (!modulus || modulus->empty()) { e.set(api::main(), errors::Subsystem::Base64); return; }

  const size_t blobLen = sizeof(BLOBHEADER) + sizeof(RSAPUBKEY) + modulus->size();
  if (blobLen           > DWORD_MAX) { e.set(api::main(), Subsystem::SignatureVerifier, MODULUS_TOO_LARGE); return; }
  if (modulus->size()*8 > DWORD_MAX) { e.set(api::main(), Subsystem::SignatureVerifier, MODULUS_TOO_LARGE); return; }

  // CryptoAPI assumes things are LSB or whatever, other way around from other people.
  std::reverse(modulus->begin(), modulus->end());

  std::unique_ptr<BYTE[]> pbKeyBlob(new BYTE[blobLen]);

  BLOBHEADER *blobheader = (BLOBHEADER *)pbKeyBlob.get();
  blobheader->bType = PUBLICKEYBLOB;
  blobheader->bVersion = CUR_BLOB_VERSION;
  blobheader->reserved = 0;
  blobheader->aiKeyAlg = CALG_RSA_KEYX;

  RSAPUBKEY *rsapubkey = (RSAPUBKEY *)(pbKeyBlob.get() + sizeof(BLOBHEADER));
  rsapubkey->magic = 0x31415352;
  rsapubkey->bitlen = (DWORD)(modulus->size() * 8);
  rsapubkey->pubexp = exponent;

  memcpy( pbKeyBlob.get() + sizeof(BLOBHEADER) + sizeof(RSAPUBKEY)
        , (const char *)modulus->data()
        , modulus->size()
        );

  HCRYPTKEY imported = 0;
  if (!CryptImportKey(this->hProv_, pbKeyBlob.get(), (DWORD)blobLen, 0, 0, &imported)) {
    DWORD code = GetLastError();
    e.set(api::main(), Subsystem::SignatureVerifier, CRYPT_IMPORT_KEY_FAILED, code);
    return;
  }
  if (hPubKey_) { CryptDestroyKey(hPubKey_); }
  hPubKey_ = imported;
}

/*
 * TODO Add documentation and fix set_call() at the end
 */
void
SignatureVerifier_CryptoAPI::set_public_key_base64
  ( basic_Error & e
  , std::string const& modulus_base64
  , std::string const& exponent_base64
  )
{
  if (e) { return; }

  this->set_modulus_base64(e, modulus_base64);
  this->set_exponent_base64(e, exponent_base64);

  if (e) { e.set_call(api::main(), errors::Call::SIGNATURE_VERIFIER_SET_EXPONENT_BASE64); } // TODO Update call
}

/**
 * Sets the modulus of the public key used by the cryptolens.io Web API for signing
 * the responses.
 *
 * This value is unique for each account and can be found on cryptolens.io at the
 * "Account Settings" found in the personal menu ("Hello, <account name>!" in the upper
 * right corner). The public key is listed in XML format as something similar to
 *
 *     <RSAKeyValue><Modulus>AbC=</Modulus><Exponent>deFG</Exponent></RSAKeyValue>
 *
 * and the full string can be supplied as the argument to this method.
 */
void
SignatureVerifier_CryptoAPI::set_public_key_xml(basic_Error & e, std::string const& key_xml)
{
  if (e) { return; }

  ::cryptolens_io::v20190401::internal::set_public_key_xml(e, *this, key_xml);

  if (e) { e.set_call(api::main(), errors::Call::SIGNATURE_VERIFIER_SET_MODULUS_BASE64); } // TODO Update call
}

/**
 * This function is used internally by the library and need not be called.
 */
bool
SignatureVerifier_CryptoAPI::verify_message
  (basic_Error & e
  , std::vector<unsigned char> const& message
  , std::string const& signature_base64
  )
  const
{
  if (e) { return false; }
  if (!hProv_ || !hPubKey_) { e.set(api::main(), errors::Subsystem::SignatureVerifier, SIGNATURE_VERIFIER_UNINITIALIZED); return false; }

  optional<std::vector<unsigned char>> sig = internal::b64_decode(signature_base64);
  if (!sig || sig->empty()) { e.set(api::main(), errors::Subsystem::Base64); return false; }

  verify(e, hProv_, hPubKey_, message, *sig);
  if (e) { return false; }

  return true;
}

} // namespace v20190401

} // namespace cryptolens_io
