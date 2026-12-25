//! The algorithms of tokens in programs of every language.

use super::split::split;
use super::tests::{finds, judged, scanned, NOW};
use super::{tokens, Code, Language};
use crate::model::Severity;
use crate::scan::ScanOptions;

/// The algorithms of a program, sorted, each once.
fn names(language: Language, text: &str) -> Vec<String> {
    let mut found: Vec<String> = finds(language, text)
        .into_iter()
        .map(|find| {
            find.rsplit_once('@')
                .map_or(find.clone(), |f| f.0.to_string())
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Whether a program makes or accepts tokens without a signature.
fn unsigned(name: &str, text: &str) -> bool {
    let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
    for asset in inv.assets() {
        crate::ingest::must_read_back(asset);
    }
    let said = judged(&inv, "JWT without a signature");
    let found = inv
        .assets()
        .any(|asset| asset.name == "JWT without a signature");
    assert_eq!(
        found,
        said.contains(&("weak/unsigned-token", Severity::High)),
        "{text}"
    );
    found
}

const AT_RUN_TIME: &str = "Unknown (chosen at run time)";
const RS256: &str = "RSA-PKCS1-1.5-SHA-256";
const PS384: &str = "RSA-PSS-SHA-384";
const ES256: &str = "ECDSA-P-256-SHA-256";
const HS256: &str = "HMAC-SHA-256";
const HS512: &str = "HMAC-SHA-512";
const NOT_REGISTERED: &str = "Unknown (a JOSE algorithm that is not registered)";

#[test]
fn the_libraries_of_java() {
    for (text, expected) in [
        (
            "import io.jsonwebtoken.*;\nJwts.builder().signWith(key, Jwts.SIG.RS256).compact();",
            vec![RS256],
        ),
        (
            "import io.jsonwebtoken.Jwts;\nSecretKey k = Jwts.SIG.HS512.key().build();",
            vec![HS512],
        ),
        (
            "import io.jsonwebtoken.SignatureAlgorithm;\nb.signWith(SignatureAlgorithm.ES256, key);",
            vec![ES256],
        ),
        (
            "import io.jsonwebtoken.Jwts;\nb.encryptWith(k, Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A256GCM);",
            vec!["AES-256-GCM", "RSA-OAEP-SHA-256"],
        ),
        (
            "import com.auth0.jwt.algorithms.Algorithm;\nAlgorithm a = Algorithm.RSA256(pub, priv);",
            vec![RS256],
        ),
        (
            "import com.auth0.jwt.algorithms.Algorithm;\nJWT.require(Algorithm.HMAC256(secret)).build();",
            vec![HS256],
        ),
        (
            "import com.nimbusds.jose.*;\nnew JWSHeader.Builder(JWSAlgorithm.PS384).build();",
            vec![PS384],
        ),
        (
            "import com.nimbusds.jose.*;\nnew JWEHeader(JWEAlgorithm.ECDH_ES_A128KW, EncryptionMethod.A128CBC_HS256);",
            vec!["AES-128-CBC-HMAC-SHA-256", "AES-128-KW", "ECDHE"],
        ),
        (
            "import com.nimbusds.jose.*;\nJWSAlgorithm.parse(\"ML-DSA-65\");",
            vec!["ML-DSA-65"],
        ),
        (
            "import org.springframework.security.oauth2.jose.jws.*;\nNimbusJwtDecoder.withPublicKey(k).signatureAlgorithm(SignatureAlgorithm.RS256).build();",
            vec![RS256],
        ),
        (
            "import org.jose4j.jws.AlgorithmIdentifiers;\njws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);",
            vec![RS256],
        ),
        (
            "import org.jose4j.jwe.*;\njwe.setAlgorithmHeaderValue(\"A128KW\");\njwe.setEncryptionMethodHeaderParameter(\"A128CBC-HS256\");",
            vec!["AES-128-CBC-HMAC-SHA-256", "AES-128-KW"],
        ),
        // jjwt takes the algorithm that suits the key.
        ("import io.jsonwebtoken.*;\nJwts.builder().signWith(key).compact();", vec![AT_RUN_TIME]),
        (
            "import io.jsonwebtoken.*;\nSignatureAlgorithm a = SignatureAlgorithm.HS512;\nb.signWith(a, \"secret\");",
            vec![HS512],
        ),
        ("import com.nimbusds.jose.*;\nb.signWith(key);", vec![]),
        // A list of what is refused.
        (
            "import org.jose4j.jwa.*;\nnew AlgorithmConstraints(ConstraintType.BLACKLIST, AlgorithmIdentifiers.NONE, AlgorithmIdentifiers.HMAC_SHA256);",
            vec![],
        ),
        (
            "import com.nimbusds.jose.JWSHeader;\nenum JWSAlgorithm { RS256 }\nJWSAlgorithm a = JWSAlgorithm.RS256;",
            vec![],
        ),
        // Names of the program itself, and of another library.
        ("enum Algorithm { RSA256 }\nAlgorithm a = Algorithm.RSA256;", vec![]),
        ("import a.b.JWSAlgorithm;\nJWSAlgorithm x = JWSAlgorithm.RS256;", vec![]),
        // A line that only takes a name in uses nothing.
        ("import static com.nimbusds.jose.JWSAlgorithm.ES256;", vec![]),
        ("import com.nimbusds.jose.JWSAlgorithm.ES256", vec![]),
        (
            "import static com.nimbusds.jose.JWSAlgorithm.ES256;\nnew JWSHeader(ES256);",
            vec!["ECDSA-P-256-SHA-256"],
        ),
        (
            "import static com.nimbusds.jose.JWSAlgorithm.*;\nnew JWSHeader(PS384);",
            vec!["RSA-PSS-SHA-384"],
        ),
        (
            "import static a.b.Other.*;\nimport com.nimbusds.jose.JWSHeader;\nnew JWSHeader(PS384);",
            vec![],
        ),
        // The file has a name of its own that is the same.
        (
            "import static com.nimbusds.jose.JWSAlgorithm.*;\nvar ES256 = pick();\nnew JWSHeader(ES256);",
            vec![],
        ),
        (
            "import static com.nimbusds.jose.JWSAlgorithm.*;\nenum Mine { ES256, RS256 }",
            vec![],
        ),
        ("import io.jsonwebtoken.Jwts;\nString s = \"RS256\"; // Jwts.SIG.RS256", vec![]),
        ("import io.jsonwebtoken.Jwts;\nlog(\"Jwts.SIG.RS256\", Level.RS256);", vec![]),
    ] {
        assert_eq!(names(Language::Java, text), expected, "{text}");
    }
}

#[test]
fn the_libraries_of_go() {
    for (text, expected) in [
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nfunc f() { jwt.NewWithClaims(jwt.SigningMethodRS256, c) }",
            vec![RS256],
        ),
        (
            "import jwt \"github.com/dgrijalva/jwt-go\"\nfunc f() { jwt.New(jwt.SigningMethodHS256) }",
            vec![HS256],
        ),
        (
            "import \"github.com/dgrijalva/jwt-go\"\nfunc f() { jwt.New(jwt.SigningMethodHS256) }",
            vec![HS256],
        ),
        (
            "import (\n\tj \"github.com/golang-jwt/jwt/v5\"\n)\nfunc f() { j.Parse(t, k, j.WithValidMethods([]string{\"ES256\", \"PS384\"})) }",
            vec![ES256, PS384],
        ),
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nfunc f() { if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return } }",
            vec!["HMAC"],
        ),
        (
            "import \"github.com/go-jose/go-jose/v4\"\nfunc f() { jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, nil) }",
            vec![RS256],
        ),
        (
            "import \"gopkg.in/square/go-jose.v2\"\nfunc f() { jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: k}, nil) }",
            vec!["AES-256-GCM", "RSA-OAEP-SHA-256"],
        ),
        (
            "import \"github.com/lestrrat-go/jwx/v3/jwa\"\nfunc f() { jwt.Sign(t, jwt.WithKey(jwa.RS256(), k)) }",
            vec![RS256],
        ),
        (
            "import \"github.com/lestrrat-go/jwx/v2/jwa\"\nfunc f() { jwt.Sign(t, jwt.WithKey(jwa.EdDSA, k)) }",
            vec!["EdDSA"],
        ),
        ("import \"example.com/jwt\"\nfunc f() { jwt.New(jwt.SigningMethodHS256) }", vec![]),
        (
            "import \"github.com/golang-jwt/jwt/v5\"\nfunc f() { other.Use(other.SigningMethodHS256) }",
            vec![],
        ),
    ] {
        let text = format!("package a\n{text}");
        assert_eq!(names(Language::Go, &text), expected, "{text}");
    }
}

#[test]
fn the_libraries_of_python() {
    for (text, expected) in [
        ("import jwt\njwt.encode(claims, key, algorithm=\"RS256\")", vec![RS256]),
        ("import jwt\njwt.encode(claims, key)", vec![HS256]),
        ("import jwt\njwt.encode(claims, key, **options)", vec![AT_RUN_TIME]),
        ("import jwt\njwt.encode(claims, key, settings.ALG)", vec![AT_RUN_TIME]),
        (
            "import jwt\njwt.decode(token, key, algorithms=[\"ES256\", \"PS384\"])",
            vec![ES256, PS384],
        ),
        ("import jwt as j\nALG = \"HS512\"\nj.encode(claims, key, algorithm=ALG)", vec![HS512]),
        (
            "from jwt import decode as d\nALLOWED = [\"RS256\"]\nd(token, key, algorithms=ALLOWED)",
            vec![RS256],
        ),
        // Without a check of the signature no algorithm is named.
        ("import jwt\njwt.decode(token, options={\"verify_signature\": False})", vec![]),
        ("from jose import jwt\njwt.encode(claims, key, algorithm='RS256')", vec![RS256]),
        (
            "from jose import jws\nfrom jose.constants import ALGORITHMS\njws.sign(p, key, algorithm=ALGORITHMS.ES256)",
            vec![ES256],
        ),
        (
            "from jose import jwe\njwe.encrypt(p, key, algorithm='RSA-OAEP-256', encryption='A128GCM')",
            vec!["AES-128-GCM", "RSA-OAEP-SHA-256"],
        ),
        (
            "from authlib.jose import jwt\nheader = {'alg': 'RS256'}\njwt.encode(header, claims, key)",
            vec![RS256],
        ),
        (
            "from authlib.jose import JsonWebEncryption\njwe = JsonWebEncryption()\njwe.serialize_compact({'alg': 'RSA-OAEP', 'enc': 'A256GCM'}, p, key)",
            vec!["AES-256-GCM", "RSA-OAEP-SHA-1"],
        ),
        ("from authlib.jose import JsonWebToken\nj = JsonWebToken(['ES256'])", vec![ES256]),
        ("from joserfc import jwt\njwt.encode({\"alg\": \"HS256\"}, claims, key)", vec![HS256]),
        (
            "from jwcrypto import jwt\nt = jwt.JWT(header={\"alg\": \"A256KW\", \"enc\": \"A256CBC-HS512\"}, claims=c)",
            vec!["AES-256-CBC-HMAC-SHA-512", "AES-256-KW"],
        ),
        (
            "from jwcrypto import jws\nt = jws.JWS(p)\nt.add_signature(key, None, json_encode({\"alg\": \"HS256\"}), None)",
            vec![HS256],
        ),
        ("import jwt\njwt.encode(claims, key, algorithm=\"FOO1\")", vec![NOT_REGISTERED]),
        ("import jwt\njwt.encode(claims, key, headers={\"alg\": \"ES256\"})", vec![ES256]),
        ("import jwt\njwt.encode(claims, key, headers=h)", vec![AT_RUN_TIME]),
        ("from jwt import PyJWK, encode\nencode(claims, PyJWK(k))", vec![AT_RUN_TIME]),
        ("from authlib.jose import JsonWebToken\njwt = JsonWebToken([\"RS256\"])\njwt.encode({}, claims, key)", vec![RS256]),
        // Another package, a variable, a text, a comment.
        ("from mine import jwt\njwt.encode(claims, key, algorithm=\"RS256\")", vec![]),
        ("import jwt\nalgorithm = \"RS256\"\n# jwt.encode(c, k, algorithm=\"RS256\")", vec![]),
        ("import jwt\nprint('jwt.encode(c, k, algorithm=\"RS256\")')", vec![]),
        ("import jwt\nencoder.encode(claims, key, algorithm=\"RS256\")", vec![]),
    ] {
        assert_eq!(names(Language::Python, text), expected, "{text}");
    }
}

#[test]
fn the_libraries_of_dotnet_php_ruby_and_rust() {
    for (language, text, expected) in [
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\nvar c = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);",
            vec![HS256],
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\nvar c = new SigningCredentials(key, \"RS256\");",
            vec![RS256],
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\nvar p = new TokenValidationParameters { ValidAlgorithms = new[] { \"ES256\" }, ValidateIssuer = true };",
            vec![ES256],
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\nvar c = new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);",
            vec!["AES-256-CBC-HMAC-SHA-512", "RSA-OAEP-SHA-1"],
        ),
        // The address of an XML signature does not say the curve or the
        // hash of the padding.
        (
            Language::CSharp,
            "x.SignatureAlgorithm = SecurityAlgorithms.EcdsaSha256Signature; y = SecurityAlgorithms.RsaOaepKeyWrap;",
            vec!["ECDSA-SHA-256", "RSA-OAEP"],
        ),
        (
            Language::CSharp,
            "using Jose;\nJose.JWT.Encode(payload, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM);",
            vec!["AES-256-GCM", "RSA-OAEP-SHA-256"],
        ),
        (
            Language::CSharp,
            "using Jose;\nvar t = JWT.Encode(payload, key, \"ES256\");",
            vec![ES256],
        ),
        (
            Language::CSharp,
            "using JWT.Algorithms;\nIJwtAlgorithm a = new RS256Algorithm(certificate); var b = new HMACSHA256Algorithm();",
            vec![HS256, RS256],
        ),
        (Language::CSharp, "var a = new RS256Algorithm();", vec![]),
        (
            Language::CSharp,
            "using static Microsoft.IdentityModel.Tokens.SecurityAlgorithms;\nvar c = new SigningCredentials(key, HmacSha256);",
            vec![HS256],
        ),
        // A type that the program defines, or takes in from its own modules
        (
            Language::Rust,
            "use jsonwebtoken::Header;\nenum Algorithm { RS256 }\nfn f() { g(Algorithm::RS256); }",
            vec![],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::Header;\nuse crate::keys::Algorithm;\nfn f() { g(Algorithm::RS256); }",
            vec![],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::encode;\nenum Algorithm { RS256 }\nfn f() { g(jsonwebtoken::Algorithm::RS256); }",
            vec![RS256],
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\nclass SecurityAlgorithms { }\nvar c = SecurityAlgorithms.HmacSha256;",
            vec![],
        ),
        // A line that only takes names in uses none.
        (Language::Rust, "use jsonwebtoken::Algorithm::RS256;", vec![]),
        (Language::Rust, "use jsonwebtoken::{Algorithm::{self, RS256}, Header};", vec![]),
        (
            Language::Rust,
            "use jsonwebtoken::{Algorithm::{self, RS256}, Header};\nfn f() { Header::new(RS256); }",
            vec![RS256],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::{Header, Algorithm::*};\nfn f() { Header::new(ES256); }",
            vec![ES256],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::Algorithm::*;\nconst RS256: &str = \"x\";\nenum Mine { ES256 }\nfn f() { g(RS256, ES256); }",
            vec![],
        ),
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT; use Firebase\\JWT\\Key;\n$t = JWT::encode($p, $key, 'RS256'); $d = JWT::decode($t, new Key($key, 'ES256'));",
            vec![ES256, RS256],
        ),
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT;\n$d = JWT::decode($t, $key, array('HS256'));",
            vec![HS256],
        ),
        (
            Language::Php,
            "<?php use Jose\\Component\\Signature\\Algorithm\\PS384;\n$m = new AlgorithmManager([new PS384()]);",
            vec![PS384],
        ),
        (
            Language::Php,
            "<?php use Lcobucci\\JWT\\Signer; use Lcobucci\\JWT\\Signer\\Rsa\\Sha256 as S;\n$a = Configuration::forSymmetricSigner(new Signer\\Hmac\\Sha512(), $k); $b = new S();",
            vec![HS512, RS256],
        ),
        (
            Language::Php,
            "<?php use Lcobucci\\JWT\\Signer\\{Ecdsa\\Sha256, Key};\n$a = Sha256::create(); $b = new \\Lcobucci\\JWT\\Signer\\RsaPss\\Sha384;",
            vec![ES256, PS384],
        ),
        (
            Language::Php,
            "<?php use Mine\\Signer\\Hmac\\Sha256; use Lcobucci\\JWT\\Builder;\n$a = new Sha256();",
            vec![],
        ),
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT; use Firebase\\JWT\\Key;\n$t = jwt::ENCODE($p, $key, 'RS256');\n$d = Jwt::Decode($t, NEW KEY($key, 'ES256'));\n$e = \\firebase\\jwt\\jwt::encode($p, $key, 'HS384');",
            vec![ES256, "HMAC-SHA-384", RS256],
        ),
        (
            Language::Php,
            "<?php\n$e = \\firebase\\jwt\\jwt::encode($p, $key, 'HS384');\n$f = mine\\jwt::encode($p, $key, 'HS256');",
            vec!["HMAC-SHA-384"],
        ),
        (
            Language::Php,
            "<?php use Firebase\\JWT as FJ;\n$e = FJ\\JWT::encode($p, $key, 'HS384');\n$f = \\Mine\\JWT::encode($p, $key, 'HS256');",
            vec!["HMAC-SHA-384"],
        ),
        (
            Language::Php,
            "<?php use Mine\\JWT;\n$t = JWT::encode($p, $key, 'RS256');",
            vec![],
        ),
        (
            Language::Ruby,
            "require 'jwt'\nJWT.encode payload, key, 'RS256'\nJWT.decode(t, key, true, { algorithm: 'ES256' })",
            vec![ES256, RS256],
        ),
        (Language::Ruby, "JWT.encode(payload, secret)", vec![HS256]),
        (
            Language::Ruby,
            "require 'jwt'\nt.sign!(algorithm: 'HS256', key: k)\nt.verify!(signature: { algorithm: ['HS512'], key: k })",
            vec![HS256, HS512],
        ),
        (
            Language::Ruby,
            "require 'json/jwt'\nJSON::JWT.new(claim).sign(private_key, :RS256)",
            vec![RS256],
        ),
        (Language::Ruby, "Coder.encode(payload, secret, 'HS256')", vec![]),
        // The key of another library signs data, not a token.
        (
            Language::Ruby,
            "require 'json/jwt'\npkey.sign(digest, data)",
            vec![],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::{encode, Header};\nfn f() { encode(&Header::default(), &c, &k) }",
            vec![HS256],
        ),
        (
            Language::Rust,
            "use jsonwebtoken::{encode, Algorithm, Header};\nfn f() { let mut v = Header::new(Algorithm::RS256); }",
            vec![RS256],
        ),
        (
            Language::Rust,
            "use jwt_simple::prelude::*;\nfn f() { let k = HS256Key::generate(); let p = ES256KeyPair::from_pem(x); }",
            vec![ES256, HS256],
        ),
        (
            Language::Rust,
            "use jwt_simple::prelude::*;\nfn f(k: &HS256Key) {}",
            vec![],
        ),
        (
            Language::Rust,
            "use mine::Algorithm;\nfn f() { let a = Algorithm::RS256; }",
            vec![],
        ),
    ] {
        assert_eq!(names(language, text), expected, "{text}");
    }
}

#[test]
fn the_name_of_a_setting_is_no_algorithm() {
    let python = "import jwt, os\n";
    let ruby = "require 'jwt'\n";
    let php = "<?php use Firebase\\JWT\\JWT; use Firebase\\JWT\\Key;\n";
    let dotnet = "using Microsoft.IdentityModel.Tokens;\n";
    let java = "import org.jose4j.jws.*;\n";
    let go = "import \"github.com/golang-jwt/jwt/v5\"\n";
    for (language, head, text) in [
        (
            Language::Python,
            python,
            "jwt.encode(c, k, algorithm=opts[\"algorithm\"])",
        ),
        (
            Language::Python,
            python,
            "jwt.encode(c, k, algorithm=os.environ[\"JWT_ALG\"])",
        ),
        (
            Language::Python,
            python,
            "jwt.encode(c, k, algorithm=os.getenv(\"JWT_ALG\"))",
        ),
        (
            Language::Python,
            python,
            "alg = os.getenv(\"JWT_ALG\")\njwt.encode(c, k, algorithm=alg)",
        ),
        (
            Language::Python,
            python,
            "NAME = \"JWT_ALG\"\njwt.encode(c, k, algorithm=os.getenv(NAME))",
        ),
        (
            Language::Python,
            python,
            "jwt.encode(c, k, opts[\"a\"][\"b\"])",
        ),
        (
            Language::Python,
            python,
            "jwt.decode(t, k, algorithms=[opts[\"algorithm\"]])",
        ),
        (
            Language::Python,
            python,
            "jwt.decode(t, k, algorithms=opts[\"algs\"].split(\",\"))",
        ),
        (
            Language::Python,
            python,
            "jwt.decode(t, k, algorithms=settings.get(\"ALGS\"))",
        ),
        (
            Language::Python,
            python,
            "x = {\"alg\": \"RS256\", \"b\": c}\njwt.encode(c, k, algorithm=x[\"b\"])",
        ),
        (
            Language::Python,
            python,
            "x = {\"verify\": True}\njwt.decode(t, k, **x)",
        ),
        (Language::Ruby, ruby, "JWT.encode(t, k, opts[:algorithm])"),
        (Language::Ruby, ruby, "JWT.encode(t, k, ENV['ALG'])"),
        (Language::Ruby, ruby, "JWT.encode(t, k, ENV.fetch('ALG'))"),
        (
            Language::Ruby,
            ruby,
            "JWT.decode(t, k, true, { algorithm: x })",
        ),
        (Language::Ruby, ruby, "JWT.decode t, k, true, algorithm: x"),
        (Language::Ruby, ruby, "JWT.decode(t, k, true, options)"),
        (Language::Php, php, "JWT::encode($a, $k, $config['alg']);"),
        (
            Language::Php,
            php,
            "JWT::encode($a, $k, config('jwt.alg'));",
        ),
        (
            Language::Php,
            php,
            "JWT::decode($t, new Key($k, $c['alg']));",
        ),
        (
            Language::CSharp,
            dotnet,
            "p.ValidAlgorithms = new[] { config[\"Jwt:Alg\"] };",
        ),
        (
            Language::CSharp,
            dotnet,
            "p.ValidAlgorithms = config[\"Jwt:Alg\"].Split(\",\");",
        ),
        (
            Language::CSharp,
            dotnet,
            "var c = new SigningCredentials(key, config[\"Jwt:Alg\"]);",
        ),
        (
            Language::Java,
            java,
            "jws.setAlgorithmHeaderValue(props.getProperty(\"jwt.alg\"));",
        ),
        (
            Language::Java,
            java,
            "jws.setAlgorithmHeaderValue(Map.of(\"a\", b).get(\"a\"));",
        ),
        (
            Language::Go,
            go,
            "func f() { jwt.GetSigningMethod(os.Getenv(\"ALG\")) }",
        ),
        (
            Language::Go,
            go,
            "func f() { jwt.WithValidMethods([]string{cfg[\"alg\"]}) }",
        ),
    ] {
        assert_eq!(
            names(language, &format!("{head}{text}")),
            [AT_RUN_TIME],
            "{text}"
        );
    }
    // The name of an algorithm counts, as a default and as a member.
    for (language, head, text, expected) in [
        (
            Language::Python,
            python,
            "jwt.encode(c, k, algorithm=os.getenv(\"JWT_ALG\", \"HS256\"))",
            HS256,
        ),
        (
            Language::Python,
            python,
            "x = {\"a\": \"RS256\", \"b\": \"HS512\"}\njwt.encode(c, k, algorithm=x[\"b\"])",
            HS512,
        ),
        (
            Language::Python,
            python,
            "x = {\"algorithms\": [\"RS256\"], \"issuer\": \"me\"}\njwt.decode(t, k, **x)",
            RS256,
        ),
        (
            Language::Python,
            python,
            "A = [\"RS256\"]\nB = [*A, *A]\njwt.decode(t, k, algorithms=B)",
            RS256,
        ),
        (
            Language::Python,
            python,
            "jwt.encode(c, k, algorithm=\"my-own\")",
            NOT_REGISTERED,
        ),
        (
            Language::Python,
            python,
            "x = {\"b\": \"my-own\"}\njwt.encode(c, k, algorithm=x[\"b\"])",
            NOT_REGISTERED,
        ),
        (
            Language::Ruby,
            ruby,
            "x = ['RS256']\nJWT.decode t, k, true, { algorithms: x }",
            RS256,
        ),
        (
            Language::Ruby,
            ruby,
            "ALGS = ['HS512'].freeze\nJWT.decode(t, k, true, algorithms: ALGS)",
            HS512,
        ),
        (
            Language::Ruby,
            ruby,
            "x = 'RS256'\nJWT.decode(t, k, true, { algorithm: x })",
            RS256,
        ),
        (
            Language::Ruby,
            ruby,
            "JWT.decode(t, k, true, { algorithm: :RS256 })",
            RS256,
        ),
        (
            Language::Ruby,
            ruby,
            "JWT.decode(t, k, true, { algorithms: %w[RS256] })",
            RS256,
        ),
        (
            Language::Ruby,
            ruby,
            "JWT.encode(t, k, ENV.fetch('ALG') { 'HS256' })",
            HS256,
        ),
        (
            Language::Php,
            php,
            "$x = ['alg' => 'HS256', 'typ' => 'JWT'];\nJWT::encode($a, $k, $x['alg']);",
            HS256,
        ),
        (
            Language::CSharp,
            dotnet,
            "p.ValidAlgorithms = new List<string> { \"RS256\" };",
            RS256,
        ),
        (
            Language::Java,
            java,
            "jws.setAlgorithmHeaderValue(props.getProperty(\"jwt.alg\", \"RS256\"));",
            RS256,
        ),
    ] {
        assert_eq!(
            names(language, &format!("{head}{text}")),
            [expected],
            "{text}"
        );
    }
}

#[test]
fn a_name_for_a_constant_and_a_method_that_is_not_known() {
    let dotnet = "using Microsoft.IdentityModel.Tokens;\n";
    let go = "import \"github.com/golang-jwt/jwt/v5\"\n";
    let rust = "use jsonwebtoken::*;\n";
    for (language, head, text, expected) in [
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT;\n",
            "class A { const ALG = 'HS512'; function f() { return JWT::encode($p, $k, self::ALG); } }",
            HS512,
        ),
        (
            Language::Rust,
            rust,
            "fn f() { Algorithm::from_str(\"HS512\"); }",
            HS512,
        ),
        (
            Language::CSharp,
            dotnet,
            "const string Alg = SecurityAlgorithms.HmacSha512;\nvar c = new SigningCredentials(key, Alg);",
            HS512,
        ),
        (Language::Go, go, "func f() {\nm := jwt.SigningMethodHS512\njwt.NewWithClaims(m, c)\n}", HS512),
        (Language::Go, go, "func f() { jwt.NewWithClaims(method, c) }", AT_RUN_TIME),
        (Language::Rust, rust, "fn f() { Validation::new(header.alg); }", AT_RUN_TIME),
        (Language::Rust, rust, "fn f() { let a: Algorithm = Algorithm::HS512; Header::new(a); }", HS512),
    ] {
        assert_eq!(names(language, &format!("{head}{text}")), [expected], "{text}");
    }
    // One entry of a list is known and another one is not.
    assert_eq!(
        names(
            Language::Go,
            &format!("{go}func f() {{ jwt.WithValidMethods([]string{{\"HS512\", other}}) }}")
        ),
        [HS512, AT_RUN_TIME]
    );
    // The header of a token can stand in a variable.
    assert_eq!(
        names(
            Language::Python,
            "from authlib.jose import jwt\ndef f(header):\n    return jwt.encode(header, claims, key)\n"
        ),
        [AT_RUN_TIME]
    );
    assert!(unsigned(
        "A.java",
        "import com.nimbusds.jwt.*;\nclass A { Object f() { return new PlainJWT(claims); } }"
    ));
    assert!(!unsigned(
        "A.java",
        "import a.PlainJWT;\nclass A { Object f() { return new PlainJWT(claims); } }"
    ));
}

#[test]
fn the_packages_of_javascript() {
    let jwt = "import jwt from 'jsonwebtoken';\n";
    let jose = "import * as jose from 'jose';\n";
    for (text, expected) in [
        (format!("{jwt}jwt.sign(claims, key, {{ algorithm: 'RS256' }})"), vec![RS256]),
        (format!("{jwt}jwt.sign(claims, key)"), vec![HS256]),
        (format!("{jwt}jwt.sign(claims, key, {{ expiresIn: '1h' }}, (e, t) => t)"), vec![HS256]),
        (format!("{jwt}jwt.sign(claims, key, (e, t) => t)"), vec![HS256]),
        (format!("{jwt}jwt.sign(claims, key, options)"), vec![AT_RUN_TIME]),
        (format!("{jwt}jwt.sign(...all)"), vec![AT_RUN_TIME]),
        (
            format!("{jwt}const O = {{ algorithms: ['ES256', 'PS384'] }}; jwt.verify(t, key, O)"),
            vec![ES256, PS384],
        ),
        (format!("{jwt}jwt.verify(t, key)"), vec![AT_RUN_TIME]),
        (
            "const { verify: check } = require('jsonwebtoken'); check(t, k, { algorithms: ['HS512'] })"
                .to_string(),
            vec![HS512],
        ),
        (
            format!("{jose}await new jose.SignJWT(c).setProtectedHeader({{ alg: 'ES256' }}).sign(k)"),
            vec![ES256],
        ),
        (
            format!("{jose}const h = {{ alg: ('ECDH-ES+A192KW'), enc: 'A192GCM' }}; new jose.CompactEncrypt(d).setProtectedHeader(h)"),
            vec!["AES-192-GCM", "AES-192-KW", "ECDHE"],
        ),
        (
            "import { SignJWT } from 'jose'; const j = new SignJWT(c); j.setProtectedHeader({ alg: 'HS256' });"
                .to_string(),
            vec![HS256],
        ),
        (format!("{jose}jose.jwtVerify(t, k, {{ algorithms: ['RS256'] }})"), vec![RS256]),
        (
            format!("{jose}jose.jwtDecrypt(t, k, {{ keyManagementAlgorithms: ['RSA-OAEP', 'dir'] }})"),
            vec!["RSA-OAEP-SHA-1"],
        ),
        (format!("{jose}jose.importSPKI(pem, 'ES256')"), vec![ES256]),
        (format!("{jose}jose.generateKeyPair(name)"), vec![AT_RUN_TIME]),
        (
            "const jws = require('jws'); jws.sign({ header: { alg: 'HS256' }, payload, secret })".to_string(),
            vec![HS256],
        ),
        (
            "import { expressjwt } from 'express-jwt'; expressjwt({ secret, algorithms: ['RS256'] })".to_string(),
            vec![RS256],
        ),
        (
            "const S = require('passport-jwt').Strategy; new S({ algorithms: ['RS256'] }, f)".to_string(),
            vec![RS256],
        ),
        (
            "import { createSigner } from 'fast-jwt'; createSigner({ algorithm: 'ES256', key })".to_string(),
            vec![ES256],
        ),
        (
            "const jose = require('node-jose'); jose.JWE.createEncrypt({ format: 'compact', fields: { alg: 'RSA-OAEP' } }, k)"
                .to_string(),
            vec!["RSA-OAEP-SHA-1"],
        ),
        // A function of the file, another module, an object that no call gets.
        (
            "import { SignJWT } from './mine'; new SignJWT(c).setProtectedHeader({ alg: 'ES256' })".to_string(),
            vec![],
        ),
        ("const importSPKI = (k, alg) => k; importSPKI(p, 'ES256')".to_string(), vec![]),
        (format!("{jwt}export const o = {{ algorithm: 'RS256' }};"), vec![]),
        ("return <p>jwt.sign(claims, key, 'RS256')</p>;".to_string(), vec![]),
        ("jwt.sign(claims, key, { algorithm: 'RS256' })".to_string(), vec![]),
    ] {
        assert_eq!(names(Language::JavaScript, &text), expected, "{text}");
    }
}

#[test]
fn an_accepted_none_is_a_finding_and_a_refused_one_is_not() {
    for (file, text) in [
        ("a.js", "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['none'] })"),
        ("a.js", "import { UnsecuredJWT } from 'jose';\nnew UnsecuredJWT(c).encode()"),
        ("a.py", "import jwt\njwt.decode(t, k, algorithms=[\"HS256\", \"none\"])"),
        ("a.rb", "require 'jwt'\nJWT.encode payload, nil, 'none'"),
        ("b.py", "import jwt\njwt.encode(c, None, algorithm=None)"),
        ("a.php", "<?php use Jose\\Component\\Signature\\Algorithm\\None;\n$m = new AlgorithmManager([new None()]);"),
        ("a.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc f() { jwt.NewWithClaims(jwt.SigningMethodNone, c) }"),
        ("a.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc f() any { return jwt.UnsafeAllowNoneSignatureType }"),
        ("a.go", "package a\nimport \"github.com/lestrrat-go/jwx/v2/jwa\"\nfunc f() { jws.Sign(p, jws.WithKey(jwa.NoSignature, nil)) }"),
        ("A.java", "import com.auth0.jwt.algorithms.Algorithm;\nclass A { void f() { JWT.create().sign(Algorithm.none()); } }"),
        ("A.java", "import io.jsonwebtoken.*;\nclass A { void f() { b.signWith(SignatureAlgorithm.NONE, k); } }"),
        ("a.cs", "using Microsoft.IdentityModel.Tokens;\nvar p = new TokenValidationParameters { RequireSignedTokens = false };"),
        ("a.cs", "using Jose;\nvar t = JWT.Encode(p, null, JwsAlgorithm.none);"),
    ] {
        assert!(unsigned(file, text), "{text}");
    }
    for (file, text) in [
        ("a.js", "import jwt from 'jsonwebtoken';\nif (h.alg === 'none') throw e; jwt.verify(t, k, { algorithms: ['RS256'] })"),
        ("a.py", "import jwt\nif jwt.get_unverified_header(t)['alg'] == 'none': raise E"),
        ("a.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc f() { if t.Method == jwt.SigningMethodNone { panic(1) } }"),
        ("A.java", "import io.jsonwebtoken.*;\nclass A { void f() { if (a.equals(SignatureAlgorithm.NONE)) throw e; } }"),
        ("a.cs", "using Microsoft.IdentityModel.Tokens;\nvar p = new TokenValidationParameters { RequireSignedTokens = true };"),
        ("a.cs", "var x = new Options { RequireSignedTokens = false, Name = \"none\" };"),
    ] {
        assert!(!unsigned(file, text), "{text}");
    }
}

/// Every library is found by a word of the quick look, and each of its calls
/// stands in the form that the reader takes apart.
#[test]
fn every_library_for_tokens_passes_the_quick_look() {
    tokens::check_tables();
}

#[test]
fn broken_and_hostile_programs_with_tokens_end() {
    let begun = crate::worktime::used();
    for (language, head, part) in [
        (Language::Python, "import jwt\n", "jwt.encode("),
        (
            Language::Python,
            "import jwt\n",
            "a = [a, a]\njwt.decode(t, k, algorithms=a)\n",
        ),
        (Language::Python, "import jwt\nx = {", "'alg': {"),
        (Language::Python, "import jwt\n", "jwt.encode(a, b, x["),
        (Language::Python, "import jwt\n", "jwt.encode(a, b, x.get("),
        (Language::Ruby, "require 'jwt'\n", "JWT.encode a, b, "),
        (
            Language::Go,
            "import \"github.com/golang-jwt/jwt\"\n",
            "jwt.New(jwt.SigningMethodHS256",
        ),
        (
            Language::Java,
            "import org.jose4j.jws.*;\n",
            "f(AlgorithmIdentifiers.NONE, ",
        ),
        (
            Language::CSharp,
            "using Jose;\n",
            "ValidAlgorithms = new[] { ",
        ),
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT;\n",
            "JWT::encode($a, [",
        ),
        (
            Language::Rust,
            "use jwt_simple::prelude::*;\n",
            "HS256Key::",
        ),
        (
            Language::JavaScript,
            "import jwt from 'jsonwebtoken';\n",
            "jwt.sign(a, b, {algorithm: ",
        ),
        (
            Language::JavaScript,
            "import {SignJWT} from 'jose';\n",
            "new SignJWT(a).setProtectedHeader(",
        ),
        (
            Language::Java,
            "import com.nimbusds.jose.*;\n",
            "import static ",
        ),
        (
            Language::Java,
            "import static com.nimbusds.jose.JWSAlgorithm.*;\n",
            "enum A { ES256 = ",
        ),
        (
            Language::Rust,
            "use jsonwebtoken::Algorithm::*;\n",
            "use jsonwebtoken::{",
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\n",
            "using static SecurityAlgorithms.",
        ),
    ] {
        let text = format!("{head}{}", part.repeat(400_000 / part.len()));
        let _ = finds(language, &text);
        let _ = finds(language, &format!("{head}{part}"));
    }
    // Lists that take each other in, each many times.
    for (language, head, open, close) in [
        (Language::Python, "import jwt\n", "[", "]\n"),
        (
            Language::Php,
            "<?php use Firebase\\JWT\\JWT;\n",
            "[",
            "];\n",
        ),
        (
            Language::CSharp,
            "using Microsoft.IdentityModel.Tokens;\n",
            "new[] {",
            "};\n",
        ),
    ] {
        let mut text = format!("{head}x0 = {open}'RS256'{close}");
        for level in 1..=4 {
            let before = format!("x{},", level - 1).repeat(300);
            text.push_str(&format!("x{level} = {open}{before}{close}"));
        }
        for call in [
            "jwt.decode(t, k, algorithms=x3)\n",
            "JWT::decode($t, $k, x3);\n",
            "ValidAlgorithms = x3;\n",
        ] {
            text.push_str(&call.repeat(2_000));
        }
        let _ = finds(language, &text);
    }
    let took = crate::worktime::used() - begun;
    assert!(took.as_secs() < 60, "{took:?}");
}

#[test]
fn a_secret_beside_an_algorithm_is_not_shown() {
    let secret = ["Zm9vYm", "FyMTIz", "NDU2Nz", "g5MA"].concat();
    for (file, text) in [
        ("a.py", format!("import jwt\njwt.encode(c, '{secret}', '{secret}')\njwt.decode(t, '{secret}', algorithms='{secret}')\n")),
        ("a.js", format!("import jwt from 'jsonwebtoken';\njwt.sign(c, '{secret}', {{ algorithm: '{secret}' }})\n")),
        ("a.rb", format!("require 'jwt'\nJWT.encode(c, '{secret}', '{secret}')\n")),
        ("b.js", format!("import jws from 'jws';\njws.verify(t, '{secret}'); jws.verify(t, '{secret}', k)\n")),
    ] {
        let inv = scanned(&[(file, text.as_str())], &ScanOptions::at(NOW));
        let all = format!("{:?}{:?}", inv.assets().collect::<Vec<_>>(), inv.findings);
        assert!(!all.contains(&secret), "{file}");
    }
}

#[test]
fn another_name_for_a_class_of_firebase_is_followed() {
    for (text, expected) in [
        ("<?php use Firebase\\JWT\\JWT as MyJwt;\n$t = MyJwt::encode($p, $k, 'HS256');", &["HMAC-SHA-256"][..]),
        ("<?php use Firebase\\JWT\\{JWT as Token, Key as K};\n$t = Token::encode($p, $k, 'HS256'); $d = token::decode($t, new K($k, 'HS512'));", &["HMAC-SHA-256", "HMAC-SHA-512"]),
        // The program has a class of the same name: that is why it renames.
        ("<?php namespace App; use Firebase\\JWT\\JWT as Base;\nclass JWT { function f($p, $k) { return Base::encode($p, $k, 'HS256'); } }", &["HMAC-SHA-256"]),
        ("<?php namespace App; use Firebase\\JWT\\JWT as Base;\n$t = JWT::encode($p, $k, 'HS256');", &[]),
        ("<?php use Mine\\JWT; use Firebase\\JWT\\JWT as Base;\n$t = JWT::encode($p, $k, 'HS256');", &[]),
        ("<?php use Mine\\JWT as Token; use Firebase\\JWT\\JWT;\n$t = Token::encode($p, $k, 'HS256');", &[]),
        ("<?php // use Firebase\\JWT\\JWT as MyJwt;\n$t = MyJwt::encode($p, $k, 'HS256');", &[]),
        ("<?php $t = \\Firebase\\JWT\\JWT::encode($p, $k, 'HS256');", &["HMAC-SHA-256"]),
    ] {
        assert_eq!(names(Language::Php, text), expected, "{text}");
    }
}

#[test]
fn firebase_makes_no_token_without_a_signature() {
    for call in [
        "JWT::encode($p, '', 'none')",
        "\\Firebase\\JWT\\JWT::encode($p, '', 'none')",
        "MyJwt::encode($p, '', 'none')",
        "JWT::decode($t, new Key('', 'none'))",
    ] {
        let text = format!(
            "<?php use Firebase\\JWT\\JWT; use Firebase\\JWT\\Key; use Firebase\\JWT\\JWT as MyJwt;\n$a = {call};"
        );
        let mut code = Code::new(
            Language::Php,
            text.as_bytes(),
            split(Language::Php, text.as_bytes()),
        );
        code.look();
        assert!(code.finds.is_empty(), "{call}");
        assert!(code.jose.unsecured.is_empty(), "{call}");
    }
}
