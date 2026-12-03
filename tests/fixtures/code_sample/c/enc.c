#include <openssl/evp.h>
void f() {
  EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
  EVP_DigestInit_ex(md, EVP_sha256(), NULL);
  EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}
