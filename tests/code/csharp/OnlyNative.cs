// Calls of a library for C, and of nothing else.
using System;
using System.Runtime.InteropServices;

static class OnlyNative
{
    [DllImport("libcrypto.so")]
    static extern void BF_set_key(IntPtr key, int length, byte[] data);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CryptDeriveKey(IntPtr provider, uint kind, IntPtr hash, uint flags, ref IntPtr key);

    static void Start(IntPtr schedule, byte[] secret, IntPtr provider, uint kind, IntPtr hash)
    {
        IntPtr key = IntPtr.Zero;
        BF_set_key(schedule, secret.Length, secret); // expect: Blowfish
        CryptDeriveKey(provider, kind, hash, 0, ref key); // expect: Unknown (chosen at run time)
    }
}
