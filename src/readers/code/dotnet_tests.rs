use super::python_tests::report_of;
use super::tests::finds;
use super::Language;

fn found(text: &str) -> Vec<String> {
    finds(Language::CSharp, text)
}

#[test]
fn the_present_ciphers_have_their_mode_and_the_size_of_their_key() {
    let text = r#"using System.Security.Cryptography;
class Seal {
    const int KeyBytes = 256 / 8;
    static readonly byte[] Fixed = new byte[16];
    void One() {
        byte[] key = RandomNumberGenerator.GetBytes(KeyBytes);
        using var gcm = new AesGcm(key, 16);
        AesCcm ccm = new(Fixed);
        var other = new ChaCha20Poly1305(key);
    }
    void Two(byte[] secret) {
        using Aes aes = Aes.Create();
        aes.KeySize = 256;
        aes.Mode = CipherMode.ECB;
    }
    void Three(byte[] secret) {
        using (Aes aes = Aes.Create()) {
            aes.Key = secret;
            aes.EncryptCbc(data, iv);
        }
        var des = TripleDES.Create();
        des.Mode = CipherMode.CFB;
        var gcm = new AesGcm(secret);
        var last = new RijndaelManaged { Mode = CipherMode.CBC, KeySize = 128 };
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "AES-256-GCM@7",
            "AES-128-CCM@8",
            "ChaCha20-Poly1305@9",
            "AES-256-ECB@12",
            "AES-CBC@17",
            "3DES-CFB@21",
            "AES-GCM@23",
            "AES-128-CBC@24",
        ]
    );
}

#[test]
fn the_code_of_triple_des_is_no_cipher() {
    let text = r#"using System.Security.Cryptography;
class Seal {
    void One(byte[] key) {
        var a = new MACTripleDES(key);
        var b = KeyedHashAlgorithm.Create("MACTripleDES");
        // var c = new MACTripleDES(key);
        var d = new TripleDESOpenSsl(handle);
    }
}
"#;
    assert_eq!(found(text), ["3DES-CBC-MAC@4", "3DES-CBC-MAC@5", "3DES@7"]);
    let spec = super::python::known("MACTripleDES");
    assert_eq!(spec.primitive(), crate::model::Primitive::Mac);
    // A class of the file itself.
    let own = "class MACTripleDES { }\nclass A { object B() { return new MACTripleDES(1); } }\n";
    assert_eq!(found(own), [""; 0]);
}

#[test]
fn hashes_and_tags_are_read_with_a_constant_a_field_or_a_name_of_their_own() {
    let text = r#"using System.Security.Cryptography;
using static System.Security.Cryptography.SHA256;
using Names = System.Security.Cryptography.HashAlgorithmName;
class Sum {
    private static readonly HashAlgorithmName Hash = HashAlgorithmName.SHA384;
    HashAlgorithmName Chosen => HashAlgorithmName.SHA1;
    byte[] One(byte[] data, HashAlgorithmName given) {
        HashData(data);
        SHA3_256.HashData(data);
        Shake128.HashData(data, 32);
        HMACSHA3_512.HashData(key, data);
        CryptographicOperations.HashData(Hash, data);
        CryptographicOperations.HmacData(Names.SHA256, key, data);
        IncrementalHash.CreateHMAC(HashAlgorithmName.SHA512, key);
        IncrementalHash.CreateHash(given);
        cert.GetCertHash();
        cert.GetCertHashString(HashAlgorithmName.SHA256);
        new Kmac256(key);
        HKDF.DeriveKey(Hash, key, 32);
        SP800108HmacCounterKdf.DeriveBytes(key, HashAlgorithmName.SHA256, label, context, 32);
        return Other(HashAlgorithmName.MD5);
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "SHA-1@6",
            "SHA-256@8",
            "SHA3-256@9",
            "SHAKE128@10",
            "HMAC-SHA3-512@11",
            "SHA-384@12",
            "HMAC-SHA-256@13",
            "HMAC-SHA-512@14",
            "Unknown (chosen at run time)@15",
            "SHA-1@16",
            "SHA-256@17",
            "Unknown (KMAC256)@18",
            "HKDF-SHA-384@19",
            "HMAC-SHA-256@20",
            "MD5@21",
        ]
    );
}

#[test]
fn signatures_and_encryption_have_their_padding_and_its_hash() {
    let text = r#"using System.Security.Cryptography;
class Keys {
    void One(ECDsa curve, RSA rsa) {
        rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        rsa.VerifyHash(hash, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        curve.SignData(data, HashAlgorithmName.SHA384);
        rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
        rsa.Decrypt(data, RSAEncryptionPadding.Pkcs1);
        rsa.Encrypt(data, RSAEncryptionPadding.CreateOaep(HashAlgorithmName.SHA512));
        var provider = new RSACryptoServiceProvider(2048);
        provider.Encrypt(data, true);
        provider.Encrypt(data, false);
        aes.Encrypt(data, true);
        new CertificateRequest("CN=a", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        new CertificateRequest("CN=a", curve, hashAlgorithm: HashAlgorithmName.SHA512);
        new CoseSigner(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA384);
        X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pss);
        new DSASignatureFormatter(dsa);
        ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECDiffieHellman.Create(ECCurve.CreateFromFriendlyName("secp256k1"));
        new ECDsaCng(521);
        CngKey.Create(CngAlgorithm.ECDHP256, "a");
        CngKey.Create(CngAlgorithm.ECDiffieHellmanP256, "a");
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "RSA-PSS-SHA-256@4",
            "RSA-PKCS1-1.5-SHA-1@5",
            "ECDSA-SHA-384@6",
            "RSA-OAEP-SHA-256@7",
            "RSA-PKCS1-1.5@8",
            "RSA-OAEP-SHA-512@9",
            "RSA-2048@10",
            "RSA-OAEP-SHA-1@11",
            "RSA-PKCS1-1.5@12",
            "RSA-PKCS1-1.5-SHA-256@14",
            "ECDSA-SHA-512@15",
            "RSA-PSS-SHA-384@16",
            "RSA-PSS@17",
            "DSA-SHA-1@18",
            "ECDSA-P-256@19",
            "ECDH-secp256k1@20",
            "ECDSA-P-521@21",
            "ECDH-P-256@23",
        ]
    );
}

#[test]
fn post_quantum_keys_have_their_parameter_set() {
    let text = r#"using System.Security.Cryptography;
class Keys {
    MLKemAlgorithm Set = MLKemAlgorithm.MLKem768;
    void One(MLDsaAlgorithm given) {
        MLKem.GenerateKey(Set);
        MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        MLDsa.GenerateKey(given);
        SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);
        MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, bytes);
        X25519DiffieHellman.GenerateKey();
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "ML-KEM-768@5",
            "ML-DSA-87@6",
            "ML-DSA@7",
            "SLH-DSA-SHA2-128s@8",
            "MLDSA65-ECDSA-P256-SHA512@9",
            "ML-KEM-1024@10",
            "x25519@11",
        ]
    );
    let text = r#"using Org.BouncyCastle.Crypto.Parameters;
class Keys {
    void One() {
        var one = new MLKemKeyGenerationParameters(random, MLKemParameters.ml_kem_768);
        var two = new MLDsaKeyGenerationParameters(random, MLDsaParameters.ml_dsa_65_with_sha512);
        var three = new MLDsaSigner(MLDsaParameters.ml_dsa_44, true);
        var four = new SlhDsaKeyGenerationParameters(random, SlhDsaParameters.slh_dsa_shake_256f);
        var five = new MLKemEncapsulator(MLKemParameters.ml_kem_512);
        var six = Pick(CompositeMLDsaParameters.MLDSA44_RSA2048_PSS_SHA256);
        if (set == MLKemParameters.ml_kem_1024) return;
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "ML-KEM-768@4",
            "ML-DSA-65@5",
            "ML-DSA@6",
            "ML-DSA-44@6",
            "SLH-DSA-SHAKE-256f@7",
            "ML-KEM@8",
            "ML-KEM-512@8",
            "MLDSA44-RSA2048-PSS-SHA256@9",
        ]
    );
}

#[test]
fn password_functions_have_their_rounds_and_their_hash() {
    let text = r#"using System.Security.Cryptography;
class Passwords {
    const int Rounds = 210_000;
    void One(string password, byte[] salt, int given) {
        new Rfc2898DeriveBytes(password, salt);
        new Rfc2898DeriveBytes(password, salt, 100);
        new Rfc2898DeriveBytes(password, salt, Rounds, HashAlgorithmName.SHA512);
        new Rfc2898DeriveBytes(password, salt, given, HashAlgorithmName.SHA256);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32);
        Rfc2898DeriveBytes.Pbkdf2(password, salt, target, 500, HashAlgorithmName.SHA3_256);
        var later = new Rfc2898DeriveBytes(password, salt);
        later.IterationCount = 50000;
        new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA384, 2000);
        cert.ExportPkcs12(Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1, password);
        builder.SealWithMac(password, HashAlgorithmName.SHA256, 2048);
    }
}
"#;
    assert_eq!(
        report_of("Program.cs", text),
        [
            "PBKDF2-SHA-1@5 1000 iterations",
            "PBKDF2-SHA-1@6 100 iterations",
            "PBKDF2-SHA-512@7 210000 iterations",
            "PBKDF2-SHA-256@8",
            "PBKDF2-SHA-256@9 600000 iterations",
            "PBKDF2-SHA3-256@10 500 iterations",
            "PBKDF2-SHA-1@11 50000 iterations",
            "AES-256-CBC@13",
            "PBKDF2-SHA-384@13 2000 iterations",
            "3DES-CBC@14",
            "PKCS12-KDF-SHA-1@14",
            "HMAC-SHA-256@15 2048 iterations",
            "3DES-CBC: weak/triple-des",
            "PBKDF2-SHA-1: lifecycle/hash-function-ends",
            "PBKDF2-SHA-1: protection/low-iteration-count",
            "PBKDF2-SHA-384: protection/low-iteration-count",
            "PBKDF2-SHA3-256: protection/low-iteration-count",
            "PKCS12-KDF-SHA-1: lifecycle/hash-function-ends",
        ]
    );
}

#[test]
fn xml_signatures_are_named_by_their_constants_and_their_names() {
    let text = r#"using System.Security.Cryptography.Xml;
class Sign {
    void One(SignedXml signed) {
        signed.SignedInfo!.SignatureMethod = SignedXml.XmlDsigRSASHA1Url;
        reference.DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha512";
        var other = new Reference { Uri = "", DigestMethod = SignedXml.XmlDsigSHA384Url };
        new EncryptionMethod("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p");
        method.KeyAlgorithm = EncryptedXml.XmlEncTripleDESUrl;
        if (method.KeyAlgorithm == EncryptedXml.XmlEncDESUrl) return;
        reference.Uri = "http://www.w3.org/2001/04/xmlenc#sha256";
    }
}
"#;
    assert_eq!(
        found(text),
        [
            "RSA-PKCS1-1.5-SHA-1@4",
            "SHA-512@5",
            "SHA-384@6",
            "RSA-OAEP@7",
            "3DES-CBC@8",
        ]
    );
}

#[test]
fn tls_has_its_versions_and_whether_the_server_is_checked() {
    let text = r#"using System.Net.Security;
class Link {
    void One() {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11;
        ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
        ServicePointManager.SecurityProtocol &= ~SecurityProtocolType.Ssl3;
        if (stream.SslProtocol == SslProtocols.Tls) return;
        var stream = new SslStream(inner, false, (a, b, c, d) => true);
        stream.AuthenticateAsClient(host, certificates, SslProtocols.Tls13, true);
        handler.ServerCertificateCustomValidationCallback =
            HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        ServicePointManager.ServerCertificateValidationCallback += delegate { return true; };
        handler.ServerCertificateCustomValidationCallback = (a, b, c, d) => d == SslPolicyErrors.None;
        var name = version switch { SslProtocols.Tls => "TLS 1.0", SslProtocols.Ssl3 => "SSL 3.0" };
        var names = new Dictionary<SslProtocols, string> { { SslProtocols.Ssl2, "SSL 2.0" } };
    }
}
"#;
    let every = "every certificate of a server is accepted";
    assert_eq!(
        report_of("Program.cs", text),
        [
            "TLS 1.1@4 allows TLS 1.1".to_string(),
            "TLS 1.2@4 allows TLS 1.2".to_string(),
            "TLS 1.2@5 allows TLS 1.2".to_string(),
            "TLS, the check of the other end switched off@8 ".to_string() + every,
            "TLS@8 makes connections, the version is left to the library".to_string(),
            "TLS 1.3@9 allows TLS 1.3".to_string(),
            "TLS, the check of the other end switched off@11 ".to_string() + every,
            "TLS, the check of the other end switched off@12 ".to_string() + every,
            "TLS 1.1: weak/protocol-version".to_string(),
            "TLS, the check of the other end switched off: weak/peer-not-checked".to_string(),
        ]
    );
    let text =
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor \
                [Net.SecurityProtocolType]::Tls11\n\
                [Net.ServicePointManager]::SecurityProtocol = 'Tls12, Tls13'\n\
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }\n\
                $aes = [System.Security.Cryptography.AesGcm]::new($key)\n\
                [System.Security.Cryptography.SHA3_256]::HashData($data)\n";
    let said = report_of("a.ps1", text);
    for line in [
        "TLS 1.1@1 allows",
        "TLS 1.2@1 allows",
        "TLS 1.2@2 allows",
        "TLS 1.3@2 allows",
        "TLS, the check of the other end switched off@3",
        "AES-GCM@4",
        "SHA3-256@5",
    ] {
        assert!(
            said.iter().any(|said| said.starts_with(line)),
            "{line}: {said:?}"
        );
    }
}

#[test]
fn the_older_ways_of_rsa_and_those_of_aspnet_are_read() {
    let text = r#"using System.Security.Cryptography;
class Old {
    const string Name = "SHA512";
    void One(RSACryptoServiceProvider given, int size) {
        given.SignData(data, "SHA256");
        given.SignHash(hash, CryptoConfig.MapNameToOID("SHA384"));
        given.VerifyData(data, Name, signature);
        given.VerifyHash(hash, null, signature);
        other.SignData(data, "SHA256");
        var made = new RSACryptoServiceProvider();
        made.KeySize = 1024;
        var second = RSA.Create();
        second.KeySize = 4096;
        new RSACng(size);
        KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);
        KeyDerivation.Pbkdf2(password: p, salt: s, prf: KeyDerivationPrf.HMACSHA1, iterationCount: 10, numBytesRequested: 32);
        CompositeMLKem.GenerateKey(CompositeMLKemAlgorithm.MLKem768WithX25519);
    }
}
"#;
    assert_eq!(
        report_of("Program.cs", text),
        [
            "RSA-PKCS1-1.5-SHA-256@5",
            "RSA-PKCS1-1.5-SHA-384@6",
            "RSA-PKCS1-1.5-SHA-512@7",
            "RSA-PKCS1-1.5@8",
            "RSA-1024@10",
            "RSA-4096@12",
            "RSA@14",
            "PBKDF2-SHA-256@15 100000 iterations",
            "PBKDF2-SHA-1@16 10 iterations",
            // The combination, and an entry for each of its two parts.
            "ML-KEM-768@17",
            "MLKEM768-X25519-SHA3-256@17",
            "x25519@17",
            "PBKDF2-SHA-1: lifecycle/hash-function-ends",
            "PBKDF2-SHA-1: protection/low-iteration-count",
            "RSA-1024: weak/key-size",
        ]
    );
}

#[test]
fn a_callback_that_says_yes_is_found_by_its_name() {
    let text = r#"using System.Net.Security;
class Link {
    static bool AcceptAll(object a, X509Certificate b, X509Chain c, SslPolicyErrors d) { return true; }
    static bool Short(object a, X509Certificate b, X509Chain c, SslPolicyErrors d) => true;
    static bool Check(object a, X509Certificate b, X509Chain c, SslPolicyErrors d) { return d == 0; }
    static bool Twice(object a) => true;
    static bool Twice(int a) => a == 3;
    void One() {
        ServicePointManager.ServerCertificateValidationCallback = AcceptAll;
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Short);
        ServicePointManager.ServerCertificateValidationCallback = Check;
        ServicePointManager.ServerCertificateValidationCallback = Twice;
        ServicePointManager.ServerCertificateValidationCallback = FromElsewhere;
        ServicePointManager.ServerCertificateValidationCallback = null;
        options.RemoteCertificateValidationCallback = (_, _, _, _) => { return true; };
        options.RemoteCertificateValidationCallback = (_, _, _, _) => { Log(); return true; };
        options.RemoteCertificateValidationCallback = static (a, b, c, d) => true || d == 0;
    }
}
"#;
    let every = "TLS, the check of the other end switched off";
    let said = report_of("Program.cs", text);
    let lines: Vec<&str> = said
        .iter()
        .filter_map(|said| said.strip_prefix(every)?.strip_prefix('@'))
        .filter_map(|said| said.split(' ').next())
        .collect();
    assert_eq!(lines, ["9", "10", "15"], "{said:?}");
}

#[test]
fn a_version_that_is_added_where_it_is_missing_is_allowed() {
    for text in [
        "if ((P.SecurityProtocol & SecurityProtocolType.Tls11) == 0) { P.SecurityProtocol |= SecurityProtocolType.Tls11; }\n",
        "if (!have.HasFlag(SslProtocols.Tls11)) { have |= SslProtocols.Tls11; }\n",
        "a.AuthenticateAsClient(b, c, SslProtocols.Tls11, false); a.AuthenticateAsClient(b, c, SslProtocols.Tls11, false);\n",
    ] {
        let said = report_of("A.cs", text);
        assert!(
            said.iter().any(|said| said.starts_with("TLS 1.1@1 allows")),
            "{text}{said:?}"
        );
    }
    let text =
        "Enum Kind\nOld = SslProtocols.Tls\nEnd Enum\nSub F()\nx = SslProtocols.Tls12\nEnd Sub\n";
    let said = report_of("a.vb", text);
    assert_eq!(said, ["TLS 1.2@5 allows TLS 1.2"]);
}

#[test]
fn versions_of_tls_are_read_by_their_numbers() {
    let of = |file: &str, text: &str| -> Vec<String> {
        report_of(file, text)
            .into_iter()
            .filter(|said| said.contains(" allows "))
            .map(|said| said.split(" allows").next().unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(
        of(
            "a.cs",
            "ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;\n\
             ServicePointManager.SecurityProtocol = (SecurityProtocolType)(0x300 | 3072);\n\
             if ((ServicePointManager.SecurityProtocol & (SecurityProtocolType)768) != 0) { }\n\
             if (ServicePointManager.SecurityProtocol == (SecurityProtocolType)768) { }\n\
             stream.AuthenticateAsClient(host, null, (SslProtocols)12288, false);\n"
        ),
        ["TLS 1.2@1", "TLS 1.1@2", "TLS 1.2@2", "TLS 1.3@5"]
    );
    assert_eq!(
        of(
            "a.ps1",
            "[Net.ServicePointManager]::SecurityProtocol = 3072\n\
             [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]768\n\
             if ([Net.ServicePointManager]::SecurityProtocol -eq [Net.SecurityProtocolType]::Tls) { }\n"
        ),
        ["TLS 1.2@1", "TLS 1.1@2"]
    );
    assert_eq!(
        of(
            "a.vb",
            "ServicePointManager.SecurityProtocol = CType(3072, SecurityProtocolType)\n\
             ServicePointManager.SecurityProtocol = 192\n"
        ),
        ["TLS 1.2@1", "TLS 1.0@2"]
    );
}

#[test]
fn visual_basic_is_read_as_well() {
    let text = "Imports System.Security.Cryptography\n\
                Class Seal\n\
                Sub One(ByVal secret As Byte())\n\
                Dim key As Byte() = New Byte(31) {}\n\
                Dim gcm As New AesGcm(key)\n\
                Dim other = New AesCcm(secret)\n\
                Dim aes As Aes = Aes.Create()\n\
                aes.Mode = CipherMode.ECB\n\
                rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)\n\
                Dim kdf As New Rfc2898DeriveBytes(password, salt, 200, HashAlgorithmName.SHA256)\n\
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11 Or SecurityProtocolType.Tls12\n\
                End Sub\n\
                End Class\n";
    let said = report_of("Seal.vb", text);
    for line in [
        "AES-256-GCM@5",
        "AES-CCM@6",
        "AES-ECB@7",
        "RSA-PKCS1-1.5-SHA-1@9",
        "PBKDF2-SHA-256@10 200 iterations",
        "TLS 1.1@11",
        "TLS 1.2@11",
    ] {
        assert!(
            said.iter().any(|said| said.starts_with(line)),
            "{line}: {said:?}"
        );
    }
}

#[test]
fn an_equals_sign_of_visual_basic_that_compares_gives_nothing() {
    let of = |text: &str| -> Vec<String> {
        report_of("A.vb", text)
            .into_iter()
            .filter(|said| !said.contains(": weak/"))
            .collect()
    };
    for line in [
        "If hash = HashAlgorithmName.MD5 Then Return False",
        "If aes.Mode = CipherMode.ECB Then Return False",
        "Dim same = (hash = HashAlgorithmName.SHA1)",
        "Dim other As Boolean = hash = HashAlgorithmName.SHA1",
        "If ServicePointManager.SecurityProtocol = 48 Then Return True",
        "If known AndAlso\nhash = HashAlgorithmName.MD5 Then Return False",
        "While hash = HashAlgorithmName.MD5",
        "Return hash = HashAlgorithmName.MD5",
        "Return aes.Mode = CipherMode.ECB",
    ] {
        let text = format!(
            "Function F(hash As HashAlgorithmName, aes As Aes) As Boolean\n{line}\nEnd Function\n"
        );
        assert_eq!(of(&text), Vec::<String>::new(), "{line}");
    }
    for (line, found) in [
        (
            "Dim hash As HashAlgorithmName = HashAlgorithmName.MD5",
            &["MD5@2"][..],
        ),
        ("If known Then aes.Mode = CipherMode.ECB", &["AES-ECB@2"]),
        ("Make(1, hash:=HashAlgorithmName.SHA384)", &["SHA-384@2"]),
        (
            "Dim a As New AesManaged() With {.KeySize = 128, .Mode = CipherMode.ECB}",
            &["AES-128-ECB@2"],
        ),
        (
            "all(0).HashAlgorithm = HashAlgorithmName.SHA1",
            &["SHA-1@2", "SHA-1: lifecycle/hash-function-ends"],
        ),
        ("Return HashAlgorithmName.SHA512", &["SHA-512@2"]),
    ] {
        let text = format!("Function F(known As Boolean, aes As Aes)\n{line}\nEnd Function\n");
        assert_eq!(of(&text), found, "{line}");
    }
}

#[test]
fn what_only_looks_like_these_classes_gives_nothing() {
    for text in [
        // Classes and functions of the file itself.
        "class HKDF { }\nclass A { void F() { HKDF.DeriveKey(hash, a, 3); } }\n",
        "class AesGcm { }\nclass A { void F() { var a = new AesGcm(key); } }\n",
        "using static System.Security.Cryptography.MD5;\nclass A { byte[] HashData(byte[] a) { return a; } void F() { HashData(a); } }\n",
        // Names in texts and comments.
        "// new AesGcm(key)\nvar a = \"HashAlgorithmName.SHA1\"; /* SHA1.HashData(a) */\n",
        "/// <see cref=\"HashAlgorithmName.SHA1\"/>\nclass A { }\n",
        // Comparisons, cases and tables of names.
        "if (hash == HashAlgorithmName.SHA1 || HashAlgorithmName.MD5 != hash) { }\n",
        "switch (hash) { case HashAlgorithmName.SHA1: break; }\n",
        "var a = name switch { \"a\" => HashAlgorithmName.SHA1, _ => HashAlgorithmName.MD5 };\n",
        "bool F() => a.Equals(HashAlgorithmName.SHA1);\n",
        "var a = nameof(HashAlgorithmName.SHA1);\n",
        "if ((protocols & SslProtocols.Tls) != 0 || protocols.HasFlag(SslProtocols.Ssl3)) { }\n",
        // Names of an enumeration, and flags that are copied.
        "public enum Kind { Old = SslProtocols.Tls, New = SslProtocols.Tls12 }\n",
        "if ((have & SslProtocols.Ssl3) != 0) { shown |= SslProtocols.Ssl3; }\n",
        "if (have.HasFlag(SslProtocols.Tls)) shown |= SslProtocols.Tls;\n",
        "class A { byte[] HMAC(byte[] a) => null; byte[] F() { return HMAC(a); } }\n",
        // A certificate that is checked.
        "h.ServerCertificateCustomValidationCallback = (a, b, c, d) => { Log(a); return Check(b); };\n",
        "h.ServerCertificateCustomValidationCallback = Check;\n",
    ] {
        assert_eq!(report_of("A.cs", text), Vec::<String>::new(), "{text}");
    }
}

#[test]
fn a_value_is_not_followed_where_it_may_be_another() {
    let text = r#"using System.Security.Cryptography;
class A {
    byte[] twice = new byte[16];
    void One() { byte[] key = new byte[32]; Use(key); }
    void Two(byte[] key) { new AesGcm(key); }
    void Three() { twice = Read(); new AesGcm(twice); }
    void Four(Aes aes) { aes.Mode = CipherMode.ECB; }
    void Five() { var aes = Aes.Create(); Use(aes); }
    void Six() { var aes = Aes.Create(); aes.Mode = CipherMode.CBC; }
    void Seven() { byte[] text = Encoding.UTF8.GetBytes(name); new AesGcm(text); }
}
"#;
    assert_eq!(
        found(text),
        [
            "AES-GCM@5",
            "AES-GCM@6",
            // The object comes from a caller; its class and its mode are said.
            "AES-ECB@7",
            "AES@8",
            "AES-CBC@9",
            "AES-GCM@10",
        ]
    );
}

#[test]
fn cut_and_hostile_files_end() {
    let whole = "using static System.Security.Cryptography.SHA256;\n\
                 class A { byte[] key = new byte[256 / 8]; void F() { var a = new AesGcm(key);\n\
                 rsa.Encrypt(d, RSAEncryptionPadding.CreateOaep(HashAlgorithmName.SHA256));\n\
                 h.ServerCertificateCustomValidationCallback = (a, b) => { return true; };\n\
                 new Rfc2898DeriveBytes(p, s, 1, HashAlgorithmName.SHA1); HashData(d); } }\n";
    for end in 0..whole.len() {
        found(&whole[..end]);
    }
    let start = crate::worktime::used();
    // Names that stand for each other, deep brackets, many settings.
    let mut names = String::from("class A { ");
    for n in 0..5_000 {
        names.push_str(&format!("int a{n} = a{} * a{};\n", n + 1, n + 1));
    }
    names.push_str("void F() { new Rfc2898DeriveBytes(p, s, a0, HashAlgorithmName.SHA1); } }");
    found(&names);
    found(&format!("new AesGcm({}", "(".repeat(100_000)));
    found(&"new AesGcm(new byte[".repeat(30_000));
    found(&"var a = Aes.Create(); ".repeat(30_000));
    found(&"F(HashAlgorithmName.SHA1, ".repeat(30_000));
    found(&"x.SignData(a, b, c, d); a = ".repeat(30_000));
    assert!(
        (crate::worktime::used() - start).as_secs() < 30,
        "{:?}",
        crate::worktime::used() - start
    );
}

#[test]
fn a_hash_from_a_variable_is_said_in_dotnet() {
    let text = r#"using System.Security.Cryptography;
class Seal {
    void Make(HashAlgorithmName hash, string name) {
        var a = new Rfc2898DeriveBytes(password, salt, 210000, hash);
        var b = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210000, hash, 32);
        var c = HKDF.DeriveKey(hash, key, 32);
        var d = IncrementalHash.CreateHMAC(hash, key);
        var e = CryptographicOperations.HmacData(hash, key, data);
        var f = HMAC.Create(name);
        var g = IncrementalHash.CreateHMAC(new HashAlgorithmName(name), key);
        // What the file names, and what this tool does not know.
        var h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        var i = HMAC.Create("System.Security.Cryptography.HMACSHA384");
        var j = IncrementalHash.CreateHMAC(HashAlgorithmName.Later, key);
        var k = IncrementalHash.CreateHMAC(new HashAlgorithmName("LATER"), key);
        var l = new Rfc2898DeriveBytes(password, salt, 210000);
    }
}
"#;
    assert_eq!(
        report_of("Seal.cs", text),
        [
            "PBKDF2@4 210000 iterations, the hash is chosen at run time",
            "PBKDF2@5 210000 iterations, the hash is chosen at run time",
            "HKDF@6 the hash is chosen at run time",
            "HMAC@7 the hash is chosen at run time",
            "HMAC@8 the hash is chosen at run time",
            "HMAC@9 the hash is chosen at run time",
            "HMAC@10 the hash is chosen at run time",
            "HMAC-SHA-256@12",
            "HMAC-SHA-384@13",
            "HMAC@14",
            "HMAC@15",
            "PBKDF2-SHA-1@16 210000 iterations",
            "HKDF: review/not-identified",
            "HMAC: review/not-identified",
            "PBKDF2-SHA-1: lifecycle/hash-function-ends",
            "PBKDF2: review/not-identified",
        ]
    );
}

/// `Aes.cs`: "FeedbackSizeValue = 8", and `EncryptCfb` has
/// `feedbackSizeInBits = 8`. DES and Rijndael begin with their block.
#[test]
fn cfb_of_aes_has_a_segment_of_eight_bits_where_none_is_given() {
    let of = |body: &str| {
        found(&format!(
            "using System.Security.Cryptography;\nclass A {{ void F() {{ {body} }} }}\n"
        ))
    };
    for (body, want) in [
        (
            "var a = Aes.Create(); a.KeySize = 256; a.Mode = CipherMode.CFB;",
            "AES-256-CFB8@2",
        ),
        (
            "var a = Aes.Create(); a.FeedbackSize = 128; a.KeySize = 256; a.Mode = CipherMode.CFB;",
            "AES-256-CFB@2",
        ),
        (
            "var a = Aes.Create(); a.Mode = CipherMode.CFB; a.FeedbackSize = size;",
            "AES@2",
        ),
        (
            "var a = new RijndaelManaged(); a.Mode = CipherMode.CFB;",
            "AES-CFB@2",
        ),
        (
            "var a = DES.Create(); a.Mode = CipherMode.CFB;",
            "DES-CFB@2",
        ),
        (
            "var a = Aes.Create(); a.Mode = CipherMode.CTS;",
            "AES-CTS@2",
        ),
        (
            "var a = Aes.Create(); a.EncryptCfb(data, iv);",
            "AES-CFB8@2",
        ),
        (
            "var a = Aes.Create(); a.EncryptCfb(data, iv, PaddingMode.None);",
            "AES-CFB8@2",
        ),
        (
            "var a = Aes.Create(); a.EncryptCfb(data, iv, PaddingMode.None, 128);",
            "AES-CFB@2",
        ),
        (
            "var a = Aes.Create(); a.EncryptCfb(data, iv, feedbackSizeInBits: 128);",
            "AES-CFB@2",
        ),
        (
            "var a = Aes.Create(); a.EncryptCfb(data, iv, PaddingMode.None, size);",
            "AES@2",
        ),
        ("var a = Aes.Create(); a.EncryptCbc(data, iv);", "AES-CBC@2"),
    ] {
        assert_eq!(of(body), [want], "{body}");
    }
    // The cipher of a caller, with a segment that is not read.
    for (call, want) in [
        ("a.EncryptCfb(data, iv);", "AES-CFB8@2"),
        ("a.EncryptCfb(data, iv, PaddingMode.None, size);", "AES@2"),
    ] {
        let text = format!(
            "using System.Security.Cryptography;\nclass A {{ void F(Aes a) {{ {call} }} }}\n"
        );
        assert_eq!(found(&text), [want], "{call}");
    }
}
