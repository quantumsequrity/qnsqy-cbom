// The two interfaces of Windows.
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>

#pragma comment(lib, "advapi32.lib")

bool HashIt(HCRYPTPROV provider, const BYTE *data, DWORD size)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(provider, CALG_MD5, 0, 0, &hash)) // expect: MD5
        return false;
    HCRYPTKEY key = 0;
    if (!CryptDeriveKey(provider, CALG_RC4, hash, 0x00280000, &key)) // expect: RC4-40
        return false;
    ALG_ID algorithm = CALG_3DES;
    return CryptDeriveKey(provider, algorithm, hash, 0, &key) != 0; // expect: 3DES
}

// Another file can use the first one, and nobody uses the second.
extern const ALG_ID kShared = CALG_RC2; // expect: RC2
static const ALG_ID kNeverUsed = CALG_SKIPJACK;

NTSTATUS Open(BCRYPT_ALG_HANDLE *handle, LPCWSTR wanted)
{
    NTSTATUS status = BCryptOpenAlgorithmProvider(handle, BCRYPT_SHA1_ALGORITHM, NULL, 0); // expect: SHA-1
    status = BCryptOpenAlgorithmProvider(handle, L"DES", NULL, 0); // expect: DES
    status = BCryptOpenAlgorithmProvider(handle, wanted, NULL, 0); // expect: Unknown (chosen at run time)
    return status;
}

const char *NameOf(ALG_ID id)
{
    switch (id) {
    case CALG_MD5: return "MD5";
    case CALG_SHA1: return "SHA-1";
    case CALG_DES: return "DES";
    }
    return id == CALG_RC2 ? "RC2" : "other";
}
