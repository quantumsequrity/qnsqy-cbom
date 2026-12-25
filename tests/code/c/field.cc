// Code as it is met in the field: C++, macros, casts, odd spacing.
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <string>

namespace app {

#define HASH_INIT EVP_DigestInit_ex
#ifdef OLD
#define CIPHER() EVP_rc4()
#endif

class Digest {
 public:
  explicit Digest(EVP_MD_CTX* ctx) : ctx_(ctx) {
    EVP_DigestInit_ex(ctx_, EVP_sha1(), nullptr); // expect: SHA-1
  }
  static std::string Of(const std::string& text) {
    unsigned char out[EVP_MAX_MD_SIZE];
    ::MD5(reinterpret_cast<const unsigned char*>(text.data()), text.size(), out); // expect: MD5
    return std::string(out, out + 16);
  }
  void DES_set_key(int n) { size_ = n; }

 private:
  EVP_MD_CTX* ctx_;
  int size_;
};

int Encrypt(EVP_CIPHER_CTX *ctx, unsigned char key[8]) {
  if (1 != EVP_EncryptInit(ctx, EVP_bf_cbc (), key, 0)) return 0; // expect: Blowfish-CBC
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr); // expect: RSA
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_secp224r1); // expect: EC-P-224
  return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_INIT, 0, 0);
}

void Wrapped(Digest* digest, SSL_CTX* ssl) {
  digest->DES_set_key(8);
  app::MD5("own namespace");
  HASH_INIT(nullptr, CIPHER(), nullptr); // not-seen: RC4
  char* stored = crypt("made up", "ab"); // expect: Unknown (chosen at run time)
}

}  // namespace app
