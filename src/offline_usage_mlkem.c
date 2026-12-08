#include "offline_usage_mlkem.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

enum { encapsulation_size = 1088, nonce_size = 12, secret_size = 32, tag_size = 16 };
static const char format[] = "MLKem768Aes256GcmV1";

static int normalize_batch_id(const char *batch_id, char normalized[37])
{
  if (!batch_id || strlen(batch_id) != 36) { return 0; }

  for (size_t i = 0; i < 36; ++i) {
    char value = batch_id[i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (value != '-') { return 0; }
    } else {
      if (value >= 'A' && value <= 'F') { value += 'a' - 'A'; }
      if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) { return 0; }
    }
    normalized[i] = value;
  }
  normalized[36] = '\0';
  return strcmp(normalized, "00000000-0000-0000-0000-000000000000") != 0;
}

static int encrypt_usage(unsigned char *envelope, const char *public_key_pem, const char *aad,
                         const char *plaintext, int plaintext_length)
{
  unsigned char secret[secret_size] = {0};
  size_t secret_length = secret_size;
  size_t encapsulation_length = encapsulation_size;
  unsigned char *nonce = envelope + encapsulation_size;
  unsigned char *ciphertext = nonce + nonce_size;
  int output_length;
  int final_length;
  int success = 0;

  BIO *pem = BIO_new_mem_buf(public_key_pem, -1);
  EVP_PKEY *public_key = pem ? PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL) : NULL;
  EVP_PKEY_CTX *kem = public_key && EVP_PKEY_is_a(public_key, "ML-KEM-768")
      ? EVP_PKEY_CTX_new(public_key, NULL) : NULL;
  EVP_CIPHER_CTX *aes = EVP_CIPHER_CTX_new();

  if (kem && aes
      && EVP_PKEY_encapsulate_init(kem, NULL) == 1
      && EVP_PKEY_encapsulate(kem, envelope, &encapsulation_length, secret, &secret_length) == 1
      && encapsulation_length == encapsulation_size && secret_length == secret_size
      && RAND_bytes(nonce, nonce_size) == 1
      && EVP_EncryptInit_ex(aes, EVP_aes_256_gcm(), NULL, secret, nonce) == 1
      && EVP_EncryptUpdate(aes, NULL, &output_length, (const unsigned char *)aad, (int)strlen(aad)) == 1
      && EVP_EncryptUpdate(aes, ciphertext, &output_length,
                           (const unsigned char *)plaintext, plaintext_length) == 1
      && output_length == plaintext_length
      && EVP_EncryptFinal_ex(aes, ciphertext + output_length, &final_length) == 1
      && final_length == 0
      && EVP_CIPHER_CTX_ctrl(aes, EVP_CTRL_GCM_GET_TAG, tag_size, ciphertext + output_length) == 1) {
    success = 1;
  }

  OPENSSL_cleanse(secret, sizeof(secret));
  EVP_CIPHER_CTX_free(aes);
  EVP_PKEY_CTX_free(kem);
  EVP_PKEY_free(public_key);
  BIO_free(pem);
  return success;
}

char *cryptolens_create_ml_kem_usage_upload(
    const char *public_key_pem, int32_t product_id, const char *license_key,
    const char *batch_id, const cryptolens_offline_usage_entry_t *entries, size_t count)
{
  char normalized[37];
  if (!public_key_pem || product_id <= 0 || !license_key
      || !license_key[strspn(license_key, " \t\r\n\v\f")]
      || !normalize_batch_id(batch_id, normalized) || !entries || count == 0 || count > 1000) {
    return NULL;
  }
  for (size_t i = 0; i < count; ++i) {
    if (entries[i].data_object_id <= 0 || entries[i].increment == INT32_MIN) { return NULL; }
  }

  size_t license_length = strlen(license_key);
  if (license_length > INT_MAX - 64) { return NULL; }
  size_t aad_size = license_length + 64;
  size_t plaintext_size = 80 + count * 72;
  char *aad = malloc(aad_size);
  char *plaintext = malloc(plaintext_size);
  unsigned char *envelope = NULL;
  char *encoded = NULL;
  if (!aad || !plaintext) { goto cleanup; }

  snprintf(aad, aad_size, "%s\n%" PRId32 "\n%s", format, product_id, license_key);
  size_t used = (size_t)snprintf(plaintext, plaintext_size, "{\"batchId\":\"%s\",\"entries\":[", normalized);
  for (size_t i = 0; i < count; ++i) {
    used += (size_t)snprintf(plaintext + used, plaintext_size - used,
        "%s{\"dataObjectId\":%" PRId64 ",\"increment\":%" PRId32 "}",
        i == 0 ? "" : ",", entries[i].data_object_id, entries[i].increment);
  }
  memcpy(plaintext + used, "]}", 2);
  used += 2;

  size_t envelope_size = encapsulation_size + nonce_size + used + tag_size;
  envelope = malloc(envelope_size);
  encoded = malloc(4 * ((envelope_size + 2) / 3) + 1);
  if (!envelope || !encoded || !encrypt_usage(envelope, public_key_pem, aad, plaintext, (int)used)) {
    free(encoded);
    encoded = NULL;
    goto cleanup;
  }
  EVP_EncodeBlock((unsigned char *)encoded, envelope, (int)envelope_size);

cleanup:
  if (plaintext) { OPENSSL_cleanse(plaintext, plaintext_size); }
  free(plaintext);
  free(aad);
  free(envelope);
  return encoded;
}
