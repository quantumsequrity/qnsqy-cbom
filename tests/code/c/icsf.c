/* The services of the mainframe from C. CSNBOWH in a comment is no call. */
#include <string.h>
#include "csnbext.h"

static long rc, rsn, exit_len, count, text_len, chain_len = 128, hash_len = 20;
static unsigned char exit_data[4], chain[128], hash[64], text[80], key[64], iv[16];

void hash_old(void)
{
    char rule_array[17];

    count = 1;
    memcpy(rule_array, "RPMD-160", 8);
    CSNBOWH(&rc, &rsn, &exit_len, exit_data, &count, (unsigned char *)rule_array, /* expect: RIPEMD-160 */
            &text_len, text, &chain_len, chain, &hash_len, hash);
}

void hash_new(void)
{
    unsigned char rules[16] = "SHA-384 " "ONLY    ";

    count = 2;
    CSNBOWH(&rc, &rsn, &exit_len, exit_data, &count, rules, /* expect: SHA-384 */
            &text_len, text, &chain_len, chain, &hash_len, hash);
}

void sign_on_token(void)
{
    char rule_array[24];

    strncpy(rule_array, "SHA-256 ", 8);
    strncpy(rule_array + 8, "ONLY    ", 8);
    strncpy(rule_array + 16, "SIGN-RSA", 8);
    count = 3;
    CSFPOWH(&rc, &rsn, &exit_len, exit_data, &count, rule_array, &text_len, text, /* expect: RSA-PKCS1-1.5-SHA-256 */
            &rc, &chain_len, chain, key, &hash_len, hash);
}

void encrypt_on_token(int which)
{
    char rule_array[16];

    memcpy(rule_array, which ? "DES3    " : "AES     ", 8);
    CSFPSKE(&rc, &rsn, &exit_len, exit_data, &count, rule_array, key, &text_len, iv, /* expect: Unknown (chosen at run time) */
            &chain_len, chain, &text_len, text, &text_len, text, &text_len, text);
    CSFPSKE(&rc, &rsn, &exit_len, exit_data, &count, "BLOWFISHCBC     ", key, &text_len, iv, /* expect: Blowfish-CBC */
            &chain_len, chain, &text_len, text, &text_len, text, &text_len, text);
    CSNBENC(&rc, &rsn, &exit_len, exit_data, key, &text_len, text, iv, &count, "CBC     ", /* expect: Unknown (DES or 3DES in CBC mode by the length of the key) */
            0, chain, text);
}
