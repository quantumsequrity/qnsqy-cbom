/* A program with functions of its own that have the names of a library. */
#include <stdint.h>

typedef struct { uint32_t state[4]; } MD5_CTX;

void MD5_Init(MD5_CTX *ctx);
static int SHA1(const char *in);
extern int DES_set_key(const void *key, void *schedule);

static int SHA1(const char *in)
{
    return in[0];
}

void MD5_Init(MD5_CTX *ctx)
{
    ctx->state[0] = 0x67452301;
}

int main(void)
{
    MD5_CTX ctx;
    int aes = 0, des = 1, sha = 2;
    const char *names[] = { "MD5", "SHA1", "RC4", "DES-CBC" };
    MD5_Init(&ctx);
    if (SHA1("x") && des < sha)
        printf("description of %s and %d\n", names[0], aes);
    describe(des, "3DES");
    return 0;
}
