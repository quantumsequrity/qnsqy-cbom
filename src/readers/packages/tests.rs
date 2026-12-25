use super::*;
use crate::limits::Limits;

/// One file of each form, for the tests with damaged input.
pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("package.json", "{\"dependencies\": {\"crypto-js\": \"^4.1.1\", \"x\": \"npm:jose@4.1.0\", \"jws\": \"git+https://example.org/a.git#b\"}}"),
        ("node_modules/jws/package.json", "{\"name\": \"jws\", \"version\": \"3.2.2\"}"),
        ("package-lock.json", "{\"packages\": {\"\": {}, \"node_modules/jws\": {\"version\": \"3.2.2\", \"resolved\": \"https://a/jws/-/jws-3.2.2.tgz\"}}, \"dependencies\": {\"a\": {\"dependencies\": {\"jwa\": {\"version\": \"1.4.1\"}}}}}"),
        ("yarn.lock", "# yarn lockfile v1\n\n\"@noble/hashes@^1.3.1\", jws@^3:\n  version \"1.3.3\"\n\n\"jose@npm:^4\":\n  version: 4.1.0\n"),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  '@noble/hashes@1.3.3':\n    x: 1\n\n  /ssh2/1.11.0_a@1.0:\n    y: 2\n"),
        ("requirements.txt", "cryptography[ssh]==42.0.5 ; python_version >= \"3.8\" \\\n    --hash=sha256:0a\nPyNaCl>=1.4,<2 # x\nrsa @ https://example.org/a\n"),
        ("pyproject.toml", "[project]\ndependencies = [\"cryptography>=41\", 'rsa']\n[tool.poetry.dependencies]\npynacl = {version = \"^1.5\"}\nbcrypt = \"\"\"4\"\"\"\nd = 1979-05-27 07:32:00\n"),
        ("Pipfile.lock", "{\"_meta\": {}, \"default\": {\"rsa\": {\"version\": \"==4.9\"}}}"),
        ("poetry.lock", "[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n[package.source]\ntype = \"git\"\n[metadata]\nlock-version = \"2.1\"\n"),
        ("Cargo.lock", "[[package]]\nname = \"aes\"\nversion = \"0.8.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        ("Cargo.toml", "[dependencies]\nsha2 = \"0.10\"\nx = { package = \"blake3\", version = \"=1.5.0\" }\n[target.'cfg(unix)'.dependencies.rsa]\nversion = \"0.9\"\n"),
        ("go.mod", "module a\nrequire (\n\tgolang.org/x/crypto v0.31.0 // indirect\n\tfilippo.io/age v1.1.1\n)\nreplace filippo.io/age => ../age\n"),
        ("vendor/modules.txt", "# golang.org/x/crypto v0.31.0\n## explicit\n# filippo.io/age v1.1.1 => ../age\n"),
        ("pom.xml", "<project><properties><v>1.78</v></properties><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${v}</version></dependency></dependencies></project>"),
        ("build.gradle", "dependencies {\n implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n api group: 'org.mindrot', name: 'jbcrypt', version: '0.4' /* x\n */\n}\n"),
        ("gradle.lockfile", "org.bouncycastle:bcprov-jdk18on:1.78=compileClasspath\n"),
        ("libs.versions.toml", "[versions]\nbc = { strictly = \"1.78\" }\n[libraries]\na = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\n"),
        ("App.csproj", "<Project><PropertyGroup><V>2.4.0</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"),
        ("packages.config", "<packages><package id=\"BouncyCastle\" version=\"1.8.9\" /></packages>"),
        ("packages.lock.json", "{\"dependencies\": {\"net8.0\": {\"BouncyCastle.Cryptography\": {\"resolved\": \"2.4.0\"}}}}"),
        ("var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.2-1)\nVersion: 3.0.2-1\n\nPackage: nss\nVersion: 1:3.68-1\n"),
        ("lib/apk/db/installed", "P:libcrypto3\nV:3.1.4-r5\no:openssl\n\nP:nss\nV:3.1-r0\n"),
        ("a.dist-info/METADATA", "Metadata-Version: 2.1\nName: cryptography\nVersion: 42.0.5\n\nText\n"),
        ("a.jar!/META-INF/maven/a/b/pom.properties", "version=9.37\ngroupId=com.nimbusds\nartifactId=nimbus-jose-jwt\n"),
        ("composer.lock", "{\"packages\": [{\"name\": \"phpseclib/phpseclib\", \"version\": \"3.0.37\", \"dist\": {\"type\": \"zip\"}}]}"),
        ("composer.json", "{\"require\": {\"phpseclib/phpseclib\": \"~3.0\"}}"),
        ("Gemfile.lock", "GEM\n  specs:\n    bcrypt (3.1.20-java)\n      a (= 1)\n"),
        ("mix.lock", "%{\n  \"jose\": {:hex, :jose, \"1.11.6\", \"0a\", [:mix], [], \"hexpm\", \"0a\"},\n}\n"),
        ("Package.resolved", "{\"pins\": [{\"location\": \"https://github.com/apple/swift-crypto.git\", \"state\": {\"version\": \"3.2.0\"}}]}"),
        ("conan.lock", "{\"requires\": [\"openssl/3.2.0#0a%1.0\"]}"),
        ("conanfile.txt", "[requires]\nopenssl/[>=3.0 <4]\n"),
        ("vcpkg.json", "{\"dependencies\": [\"libsodium\", {\"name\": \"openssl\", \"version>=\": \"3.0.8#1\"}]}"),
        ("App.deps.json", "{\"libraries\": {\"BouncyCastle.Cryptography/2.4.0\": {\"type\": \"package\"}}}"),
    ]
    .into_iter()
    .map(|(name, text)| (name, text.as_bytes().to_vec()))
    .collect()
}

/// What is found in a file: the name of each entry, its line and its library,
/// and whether the file was read whole.
pub(super) fn found(name: &str, text: &str) -> (Vec<String>, bool) {
    let (all, partly) = assets(name, text.as_bytes());
    let list = all
        .iter()
        .map(|asset| {
            let AssetKind::Library(library) = &asset.kind else {
                panic!("only libraries are found here");
            };
            let place = &asset.occurrences[0];
            assert_eq!(place.location, name);
            assert!(asset.spec().is_none(), "no algorithm from a name");
            assert_eq!(
                library.version.is_some(),
                !asset.properties.contains_key(ASKED_FOR) && !asset.name.contains("not settled")
            );
            assert!(asset.name.starts_with(&library.library));
            format!("{} {}", place.line.unwrap(), asset.name)
        })
        .collect();
    (list, !partly)
}

pub(super) fn assets(name: &str, data: &[u8]) -> (Vec<Asset>, bool) {
    let limits = Limits::default();
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_798_000_000,
    };
    let mut view = FileView::from_bytes(name, data.to_vec(), &limits);
    let mut out = Found::new();
    read(&mut view, &cx, &mut out).unwrap();
    (out.assets, out.partly_read)
}

pub(super) fn whole(name: &str, text: &str) -> Vec<String> {
    let (list, whole) = found(name, text);
    assert!(whole, "{name} was read in part");
    list
}

#[test]
fn package_json_says_what_is_asked_for_and_a_range_stays_a_range() {
    let text = r#"{
  "name": "crypto-js",
  "version": "9.9.9",
  "scripts": { "crypto-js": "node build.js" },
  "dependencies": {
    "crypto-js": "^4.1.1",
    "@noble/hashes": "1.3.3",
    "left-pad": "^1.3.0",
    "crypto-jss": "^1.0.0",
    "node-forge": ">=1.0.0 <2",
    "my-hash": "npm:sha.js@~2.4.11",
    "tweetnacl": "git+https://user:SECRET@example.org/tweetnacl.git#main",
    "bcrypt": "file:../bcrypt",
    "jose": "workspace:*"
  },
  "devDependencies": { "elliptic": "=6.5.4", "jsonwebtoken": "latest" },
  "peerDependencies": { "argon2": "*" },
  "bundledDependencies": ["openpgp"]
}"#;
    assert_eq!(
        whole("app/package.json", text),
        [
            "6 crypto-js ^4.1.1 (npm, asked for)",
            "7 @noble/hashes 1.3.3 (npm)",
            "10 node-forge >=1.0.0 <2 (npm, asked for)",
            "11 sha.js ~2.4.11 (npm, asked for)",
            "12 tweetnacl (package not from npm, version not settled)",
            "16 elliptic 6.5.4 (npm)",
            "16 jsonwebtoken latest (npm, asked for)",
            "17 argon2 * (npm, asked for)",
        ]
    );
    // Nothing of an address reaches an entry: it can hold a password.
    let (all, _) = assets("app/package.json", text.as_bytes());
    assert!(!format!("{all:?}").contains("SECRET"));
    assert!(!format!("{all:?}").contains("example.org"));
    let of = |name: &str| {
        all.iter()
            .find(|asset| asset.properties[PACKAGE] == name)
            .unwrap()
    };
    assert_eq!(
        of("@noble/hashes").properties[PURL],
        "pkg:npm/%40noble/hashes@1.3.3"
    );
    assert_eq!(of("crypto-js").properties[PURL], "pkg:npm/crypto-js");
    assert_eq!(of("crypto-js").properties[ASKED_FOR], "^4.1.1");
    assert!(of("crypto-js").properties[NOT_MAINTAINED].starts_with("npm marks it as deprecated"));
    assert!(!of("elliptic").properties.contains_key(NOT_MAINTAINED));
    // From somewhere else it is not the package of the registry.
    assert!(!of("tweetnacl").properties.contains_key(PURL));
    assert_eq!(of("tweetnacl").properties[FROM_ELSEWHERE], "true");
}

#[test]
fn an_installed_package_speaks_for_itself_only() {
    let text = r#"{"name": "jws", "version": "3.2.2", "dependencies": {"jwa": "^1.4.1"}}"#;
    assert_eq!(
        whole("app/node_modules/jws/package.json", text),
        ["1 jws 3.2.2 (npm)"]
    );
    let scoped = r#"{"version": "1.3.3", "name": "@noble/hashes"}"#;
    assert_eq!(
        whole(
            "node_modules/a/node_modules/@noble/hashes/package.json",
            scoped
        ),
        ["1 @noble/hashes 1.3.3 (npm)"]
    );
    // A file for the tests of a package is not a package.
    for path in [
        "node_modules/resolve/test/jws/package.json",
        "node_modules/@noble/hashes/esm/package.json",
    ] {
        assert_eq!(whole(path, text), Vec::<String>::new());
    }
    assert_eq!(
        whole("node_modules/jws/package.json", "{\"type\": \"module\"}"),
        Vec::<String>::new()
    );
}

#[test]
fn package_lock_settles_the_version_in_every_form_of_the_file() {
    let third = r#"{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": { "name": "app", "dependencies": { "crypto-js": "^4.0.0" } },
    "node_modules/crypto-js": {
      "version": "4.2.0",
      "resolved": "https://registry.npmjs.org/crypto-js/-/crypto-js-4.2.0.tgz",
      "integrity": "sha512-KALDyEYgpY+Rlob/iriUtjV6d5Eq+Y191A5g4UqLAi8CyGP9N1+FdVbkc1SxKc2r4YAYqG8JzO2KGL+AizD70Q=="
    },
    "node_modules/jws/node_modules/jwa": { "version": "1.4.1", "license": "MIT" },
    "node_modules/my-hash": { "name": "sha.js", "version": "2.4.11" },
    "node_modules/local": { "resolved": "packages/bcrypt", "link": true },
    "node_modules/bcrypt": { "resolved": "packages/bcrypt", "link": true },
    "packages/bcrypt": { "name": "bcrypt", "version": "1.0.0" },
    "node_modules/elliptic": {
      "version": "6.5.4", "resolved": "git+ssh://git@github.com/x/elliptic.git#0a1b2c"
    }
  },
  "dependencies": { "crypto-js": { "version": "4.2.0" } }
}"#;
    let expected = [
        "6 crypto-js 4.2.0 (npm)",
        "10 jwa 1.4.1 (npm)",
        "11 sha.js 2.4.11 (npm)",
        "16 elliptic 6.5.4 (package not from npm)",
    ];
    assert_eq!(whole("package-lock.json", third), expected);
    assert_eq!(whole("npm-shrinkwrap.json", third), expected);
    let first = r#"{
  "name": "app", "lockfileVersion": 1,
  "dependencies": {
    "jws": {
      "version": "3.2.2",
      "requires": { "jwa": "^1.4.1" },
      "dependencies": { "jwa": { "version": "1.4.1", "dev": true } }
    },
    "my-hash": { "version": "npm:sha.js@2.4.11" },
    "bcrypt": { "version": "git+https://github.com/x/bcrypt.git#0a1b2c" },
    "version": { "version": "0.1.2" }
  }
}"#;
    assert_eq!(
        whole("package-lock.json", first),
        [
            "7 jwa 1.4.1 (npm)",
            "5 jws 3.2.2 (npm)",
            "9 sha.js 2.4.11 (npm)",
            "10 bcrypt (package not from npm, version not settled)",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>()
        .tap_sorted(&whole("package-lock.json", first))
    );
}

/// The order in which the entries of a file come does not matter.
trait Sorted {
    fn tap_sorted(self, like: &[String]) -> Vec<String>;
}

impl Sorted for Vec<String> {
    fn tap_sorted(self, like: &[String]) -> Vec<String> {
        let mut own = self.clone();
        let mut other = like.to_vec();
        own.sort();
        other.sort();
        if own == other {
            like.to_vec()
        } else {
            self
        }
    }
}

#[test]
fn yarn_lock_is_read_in_both_forms() {
    let first = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n\
\"@noble/hashes@^1.3.1\", \"@noble/hashes@^1.3.2\":\n  version \"1.3.3\"\n  resolved \"https://registry.yarnpkg.com/@noble/hashes/-/hashes-1.3.3.tgz#39\"\n\n\
crypto-js@^4.1.1, crypto-js@^4.2.0:\n  version \"4.2.0\"\n  dependencies:\n    version \"^1.0.0\"\n\n\
\"my-hash@npm:sha.js@^2.4.0\":\n  version \"2.4.11\"\n\n\
left-pad@^1.3.0:\n  version \"1.3.0\"\n";
    assert_eq!(
        whole("yarn.lock", first),
        [
            "6 @noble/hashes 1.3.3 (npm)",
            "10 crypto-js 4.2.0 (npm)",
            "15 sha.js 2.4.11 (npm)",
        ]
    );
    let second = "# This file is generated by running \"yarn install\"\n\n__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
\"@noble/hashes@npm:^1.3.1, @noble/hashes@npm:^1.3.2\":\n  version: 1.3.3\n  resolution: \"@noble/hashes@npm:1.3.3\"\n  languageName: node\n\n\
\"bcrypt@workspace:packages/bcrypt\":\n  version: 0.0.0-use.local\n\n\
\"crypto-js@npm:4.2.0\":\n  version: 4.2.0\n\n\
\"elliptic@https://github.com/x/elliptic.git#commit=0a1b\":\n  version: 6.5.4\n";
    assert_eq!(
        whole("yarn.lock", second),
        [
            "8 @noble/hashes 1.3.3 (npm)",
            "16 crypto-js 4.2.0 (npm)",
            "19 elliptic 6.5.4 (package not from npm)",
        ]
    );
    // Some other file with this name is not taken for one that was read.
    assert!(!found("yarn.lock", "locked by yarn\n").1);
}

#[test]
fn pnpm_lock_is_read_with_the_keys_of_every_version() {
    let ninth = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      crypto-js:\n        specifier: ^4.1.1\n        version: 4.2.0\n\n\
packages:\n\n  '@noble/hashes@1.3.3':\n    resolution: {integrity: sha512-x==}\n\n  crypto-js@4.2.0:\n    resolution: {integrity: sha512-x==}\n\n\
\x20 elliptic@https://codeload.github.com/x/elliptic/tar.gz/0a1b:\n    version: 6.5.4\n\nsnapshots:\n\n  crypto-js@4.2.0: {}\n";
    assert_eq!(
        whole("pnpm-lock.yaml", ninth),
        [
            "13 @noble/hashes 1.3.3 (npm)",
            "16 crypto-js 4.2.0 (npm)",
            "20 elliptic 6.5.4 (package not from npm)",
        ]
    );
    let sixth = "lockfileVersion: '6.0'\npackages:\n\n  /@noble/hashes@1.3.3:\n    dev: false\n\n  /jose@4.15.4(typescript@5.0.0):\n    dev: true\n";
    assert_eq!(
        whole("pnpm-lock.yaml", sixth),
        ["4 @noble/hashes 1.3.3 (npm)", "7 jose 4.15.4 (npm)",]
    );
    let fifth = "lockfileVersion: 5.4\npackages:\n\n  /@noble/hashes/1.3.3:\n    dev: false\n\n  /ssh2/1.11.0_react@17.0.2:\n    dev: true\n";
    assert_eq!(
        whole("pnpm-lock.yaml", fifth),
        ["4 @noble/hashes 1.3.3 (npm)", "7 ssh2 1.11.0 (npm)",]
    );
}

#[test]
fn requirements_are_read_as_pip_reads_them() {
    let text = "# cryptography==1.0\n-r base.txt\n--index-url https://user:SECRET@example.org/simple\n\
cryptography==42.0.5 ; python_version >= \"3.8\" \\\n    --hash=sha256:0a1b \\\n    --hash=sha256:2c3d\n\
PyNaCl>=1.4,<2  # the box\nPy_JWT[crypto]~=2.8\nparamiko\nrsa @ https://example.org/rsa.zip\n\
bcrypt (>=3.2)\npyOpenSSL==23.*\nrequests==2.31.0\ncryptography is needed\necdsa===0.18.0\n\
-e git+https://example.org/x.git#egg=pycrypto\npycrypto-sha3==1\n";
    let expected = [
        "4 pyca/cryptography 42.0.5 (PyPI package cryptography)",
        "7 PyNaCl >=1.4,<2 (PyPI, asked for)",
        "9 paramiko (PyPI, version not settled)",
        "10 Python-RSA (package rsa not from PyPI, version not settled)",
        "11 bcrypt >=3.2 (PyPI, asked for)",
        "12 pyOpenSSL ==23.* (PyPI, asked for)",
        "15 python-ecdsa 0.18.0 (PyPI package ecdsa)",
        "16 PyCrypto (package not from PyPI, version not settled)",
    ];
    for name in [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements/base.txt",
        "app/constraints.txt",
        "test-requirements.txt",
    ] {
        let list = whole(name, text);
        assert_eq!(list, expected, "{name}");
    }
    // `Py_JWT` is no name of PyJWT: the registry keeps the dash.
    assert_eq!(
        whole("requirements.txt", "PyJWT[crypto]~=2.8\n"),
        ["1 PyJWT ~=2.8 (PyPI, asked for)"]
    );
    assert_eq!(whole("notes.txt", text), Vec::<String>::new());
}

#[test]
fn pyproject_names_packages_in_the_tables_of_each_tool() {
    let text = "[build-system]\nrequires = [\"setuptools>=61\", \"cffi\"]\n\n[project]\nname = \"cryptography\"\nversion = \"1.0\"\n\
dependencies = [\n  \"cryptography>=41.0.0,<43\", # why\n  \"requests\",\n  \"PyJWT[crypto]==2.8.0 ; python_version > '3.8'\",\n]\n\n\
[project.optional-dependencies]\nssh = [\"paramiko~=3.4\"]\n\n[dependency-groups]\ntest = [\"rsa==4.9\", {include-group = \"x\"}]\n\n\
[tool.poetry.dependencies]\npython = \"^3.8\"\npynacl = \"^1.5\"\nbcrypt = { version = \">=4\", optional = true }\n\
ecdsa = { git = \"https://user:SECRET@example.org/ecdsa.git\" }\n\n[tool.poetry.group.dev.dependencies]\npgpy = \"0.6.0\"\n";
    assert_eq!(
        whole("pyproject.toml", text),
        [
            "8 pyca/cryptography >=41.0.0,<43 (PyPI package cryptography, asked for)",
            "10 PyJWT 2.8.0 (PyPI)",
            "14 paramiko ~=3.4 (PyPI, asked for)",
            "17 Python-RSA 4.9 (PyPI package rsa)",
            "21 PyNaCl ^1.5 (PyPI, asked for)",
            "22 bcrypt >=4 (PyPI, asked for)",
            "23 python-ecdsa (package ecdsa not from PyPI, version not settled)",
            "26 PGPy 0.6.0 (PyPI)",
        ]
    );
    let pipfile = "[[source]]\nurl = \"https://pypi.org/simple\"\nname = \"pypi\"\n\n[packages]\ncryptography = \"*\"\nrsa = {version = \"==4.9\"}\n\n\
[dev-packages]\nparamiko = \">=3\"\n\n[requires]\npython_version = \"3.11\"\n";
    assert_eq!(
        whole("Pipfile", pipfile),
        [
            "6 pyca/cryptography * (PyPI package cryptography, asked for)",
            "7 Python-RSA 4.9 (PyPI package rsa)",
            "10 paramiko >=3 (PyPI, asked for)",
        ]
    );
}

#[test]
fn the_lock_files_of_python_settle_the_version() {
    let poetry = "# This file is automatically @generated by Poetry 1.8.2\n\n[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\noptional = false\n\n\
[package.dependencies]\ncffi = {version = \">=1.12\", markers = \"x\"}\nversion = \"9\"\n\n[package.extras]\nssh = [\"bcrypt (>=3.1.5)\"]\n\n\
[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://example.org/rsa.git\"\n\n\
[metadata]\nlock-version = \"2.0\"\n";
    assert_eq!(
        whole("poetry.lock", poetry),
        [
            "5 pyca/cryptography 42.0.5 (PyPI package cryptography)",
            "17 Python-RSA 4.9 (package rsa not from PyPI)",
        ]
    );
    let (all, _) = assets("poetry.lock", poetry.as_bytes());
    assert_eq!(all[0].properties[PURL], "pkg:pypi/cryptography@42.0.5");
    assert!(!all[1].properties.contains_key(PURL));
    let uv = "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"bcrypt\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\
dependencies = [\n    { name = \"pynacl\" },\n]\n\n[[package]]\nname = \"pynacl\"\nversion = \"1.5.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\
sdist = { url = \"https://files.pythonhosted.org/x.tar.gz\", hash = \"sha256:8a\", size = 3392854 }\nwheels = [\n    { url = \"https://files.pythonhosted.org/x.whl\", size = 349920 },\n]\n";
    let (all, _) = assets("uv.lock", uv.as_bytes());
    assert_eq!(whole("uv.lock", uv), ["14 PyNaCl 1.5.0 (PyPI)"]);
    assert_eq!(all[0].properties[PURL], "pkg:pypi/pynacl@1.5.0");
    let pipenv = r#"{
    "_meta": { "hash": { "sha256": "0a1b" }, "sources": [ { "name": "pypi" } ] },
    "default": {
        "cryptography": {
            "hashes": [ "sha256:0a1b" ],
            "index": "pypi",
            "version": "==42.0.5"
        },
        "requests": { "version": "==2.31.0" }
    },
    "develop": { "rsa": { "git": "https://example.org/rsa.git" } }
}"#;
    assert_eq!(
        whole("Pipfile.lock", pipenv),
        [
            "7 pyca/cryptography 42.0.5 (PyPI package cryptography)",
            "11 Python-RSA (package rsa not from PyPI, version not settled)",
        ]
    );
}

#[test]
fn cargo_files_name_crates_and_not_the_parts_of_the_project() {
    let lock = "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"aes\"\nversion = \"0.8.4\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"0a1b\"\ndependencies = [\n \"cipher\",\n]\n\n\
[[package]]\nname = \"ring\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.5\"\n\
source = \"git+https://user:SECRET@example.org/rustls#0a1b\"\n\n[[package]]\nname = \"sha2-hasher\"\nversion = \"0.10.8\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    assert_eq!(
        whole("Cargo.lock", lock),
        [
            "6 aes 0.8.4 (crates.io)",
            "19 rustls 0.23.5 (package not from crates.io)",
        ]
    );
    let (all, _) = assets("Cargo.lock", lock.as_bytes());
    assert_eq!(all[0].properties[PURL], "pkg:cargo/aes@0.8.4");
    assert!(!all[1].properties.contains_key(PURL));
    assert!(!format!("{all:?}").contains("SECRET"));
    let manifest = "[package]\nname = \"ring\"\nversion = \"0.1.0\"\n\n[dependencies]\nsha2 = \"0.10\"\nserde = \"1\"\n\
hash = { package = \"blake3\", version = \"1.5\" }\naes = { version = \"=0.8.4\", features = [\"hazmat\"] }\nrsa = { path = \"../rsa\" }\n\
p256 = { git = \"https://example.org/p256\" }\nhmac.version = \"0.12\"\n\n[dependencies.ed25519-dalek]\nversion = \"2\"\ndefault-features = false\n\n\
[target.'cfg(unix)'.dependencies]\nopenssl = \"0.10.60\"\n\n[dev-dependencies]\nhkdf.workspace = true\n\n[workspace.dependencies]\nring = \"0.17\"\n";
    assert_eq!(
        whole("Cargo.toml", manifest),
        [
            "6 sha2 0.10 (crates.io, asked for)",
            "8 blake3 1.5 (crates.io, asked for)",
            "9 aes 0.8.4 (crates.io)",
            "11 p256 (package not from crates.io, version not settled)",
            "12 hmac 0.12 (crates.io, asked for)",
            "15 ed25519-dalek 2 (crates.io, asked for)",
            "19 rust-openssl 0.10.60 (crates.io package openssl, asked for)",
            "25 ring 0.17 (crates.io, asked for)",
        ]
    );
    // A copy of a published package speaks for itself only.
    let copy = "# THIS FILE IS AUTOMATICALLY GENERATED BY CARGO\n#\n[package]\nname = \"sha2\"\nversion = \"0.10.8\"\n\n[dependencies.digest]\nversion = \"0.10\"\n\n[dev-dependencies.hmac]\nversion = \"0.12\"\n";
    assert_eq!(
        whole("vendor/sha2/Cargo.toml", copy),
        ["5 sha2 0.10.8 (crates.io)"]
    );
}

#[test]
fn go_mod_names_modules_and_what_stands_in_for_them() {
    let text = "module golang.org/x/crypto\n\ngo 1.22\n\ntoolchain go1.22.1\n\nrequire golang.org/x/crypto v0.31.0\n\nrequire (\n\
\tgithub.com/golang-jwt/jwt/v5 v5.2.1 // indirect\n\tgithub.com/cloudflare/circl v1.3.7\n\tgithub.com/stretchr/testify v1.9.0\n\
\tfilippo.io/age v1.1.1\n\tgithub.com/quic-go/quic-go v0.0.0-20190308221718-c2843e01d9a2\n)\n\n\
replace filippo.io/age => ../age\n\nreplace (\n\tgithub.com/cloudflare/circl v1.3.7 => github.com/cloudflare/circl v1.3.8\n\
\tgolang.org/x/crypto v0.1.0 => example.org/crypto v0.1.0\n)\n\nexclude golang.org/x/crypto v0.30.0\n";
    assert_eq!(
        whole("go.mod", text),
        [
            "7 golang.org/x/crypto v0.31.0",
            "10 github.com/golang-jwt/jwt v5.2.1",
            "11 github.com/cloudflare/circl v1.3.8",
            "13 filippo.io/age (Go module, another one stands in for it, version not settled)",
            "14 github.com/quic-go/quic-go v0.0.0-20190308221718-c2843e01d9a2",
        ]
    );
    let (all, _) = assets("go.mod", text.as_bytes());
    // The entry of the same module in a compiled program.
    assert_eq!(all[0].bom_ref, "crypto/library/golang.org-x-crypto-v0.31.0");
    assert_eq!(
        all[0].properties[PURL],
        "pkg:golang/golang.org/x/crypto@v0.31.0"
    );
    assert_eq!(
        all[1].properties[PURL],
        "pkg:golang/github.com/golang-jwt/jwt/v5@v5.2.1"
    );
    // The rule at the end has nothing below it: it had no effect.
    let vendored = "# golang.org/x/crypto v0.31.0\n## explicit; go 1.20\ngolang.org/x/crypto/chacha20\n# filippo.io/age v1.1.1 => ../age\n## explicit\nfilippo.io/age\n# filippo.io/age => ../age\n";
    assert_eq!(
        whole("vendor/modules.txt", vendored),
        [
            "1 golang.org/x/crypto v0.31.0",
            "4 filippo.io/age (Go module, another one stands in for it, version not settled)",
        ]
    );
    assert_eq!(whole("notes/modules.txt", vendored), Vec::<String>::new());
}

#[test]
fn a_dependency_has_the_version_that_the_same_pom_sets_for_it() {
    let of = |name: &str, version: &str| {
        format!("<dependency><groupId>org.bouncycastle</groupId><artifactId>{name}</artifactId>{version}</dependency>")
    };
    let text = format!(
        "<project>\n<properties><bc>1.78</bc></properties>\n<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\n<dependencies>{}\n{}</dependencies>\n</project>\n",
        of("bcprov-jdk18on", "<version>${bc}</version>"),
        of("bcprov-jdk18on", ""),
        of("bcpkix-jdk18on", ""),
    );
    let list = whole("pom.xml", &text);
    assert!(
        list.iter()
            .filter(|line| line.contains(":bcprov-jdk18on"))
            .all(|line| line.contains(" 1.78 ") && !line.contains("not settled")),
        "{list:?}"
    );
    let open: Vec<&String> = list
        .iter()
        .filter(|line| line.contains("not settled"))
        .collect();
    assert!(open.len() == 1 && open[0].contains("bcpkix"), "{list:?}");
}

#[test]
fn a_pom_is_read_with_its_own_properties() {
    let text = "<?xml version=\"1.0\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <groupId>org.bouncycastle</groupId>\n  <artifactId>bcprov-jdk18on</artifactId>\n  <version>9.9</version>\n  <properties>\n    <bc.version>1.78</bc.version>\n    <jwt>${missing}</jwt>\n  </properties>\n\
  <dependencyManagement><dependencies>\n    <dependency><groupId>com.nimbusds</groupId><artifactId>nimbus-jose-jwt</artifactId>\n      <version>9.37</version></dependency>\n  </dependencies></dependencyManagement>\n  <dependencies>\n\
    <dependency>\n      <groupId>org.bouncycastle</groupId>\n      <artifactId>bcprov-jdk18on</artifactId>\n      <version>${bc.version}</version>\n    </dependency>\n\
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcpkix-jdk18on</artifactId><version>[1.70,2)</version></dependency>\n\
    <dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId><version>${jwt}</version></dependency>\n\
    <dependency><groupId>org.mindrot</groupId><artifactId>jbcrypt</artifactId></dependency>\n\
    <dependency><groupId>com.example</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency>\n  </dependencies>\n</project>\n";
    let list = whole("pom.xml", text);
    assert_eq!(
        list,
        [
            "12 Nimbus JOSE + JWT 9.37 (Maven package com.nimbusds:nimbus-jose-jwt)",
            "18 Bouncy Castle for Java 1.78 (Maven package org.bouncycastle:bcprov-jdk18on)",
            "20 Bouncy Castle for Java [1.70,2) (Maven package org.bouncycastle:bcpkix-jdk18on, asked for)",
            "21 JJWT (Maven package io.jsonwebtoken:jjwt-api, version not settled)",
            "22 jBCrypt (Maven package org.mindrot:jbcrypt, version not settled)",
        ]
    );
    let (all, _) = assets("pom.xml", text.as_bytes());
    assert_eq!(
        all[1].properties[PURL],
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"
    );
    assert!(all[0].occurrences[0]
        .context
        .as_ref()
        .unwrap()
        .contains("that ask for it"));
    assert!(!found("pom.xml", "<project><dependencies></project>").1);
}

#[test]
fn gradle_files_say_what_is_asked_for_and_their_lock_file_what_is_taken() {
    let groovy = "dependencies {\n    // implementation 'org.bouncycastle:bcprov-jdk15on:1.60'\n    implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n\
    api \"com.nimbusds:nimbus-jose-jwt:$joseVersion\"\n    implementation group: 'org.mindrot', name: 'jbcrypt', version: '0.4'\n\
    /* testImplementation 'com.auth0:java-jwt:4.4.0'\n    testImplementation 'com.auth0:java-jwt:4.4.0' */\n    runtimeOnly(\"io.jsonwebtoken:jjwt-impl\")\n    implementation 'com.google.guava:guava:33.0-jre'\n}\n";
    assert_eq!(
        whole("app/build.gradle", groovy),
        [
            "3 Bouncy Castle for Java 1.78 (Maven package org.bouncycastle:bcprov-jdk18on, asked for)",
            "4 Nimbus JOSE + JWT (Maven package com.nimbusds:nimbus-jose-jwt, version not settled)",
            "5 jBCrypt 0.4 (Maven package org.mindrot:jbcrypt, asked for)",
            "8 JJWT (Maven package io.jsonwebtoken:jjwt-impl, version not settled)",
        ]
    );
    let kotlin = "dependencies {\n    implementation(\"com.google.crypto.tink:tink:1.13.0\")\n    implementation(group = \"org.jasypt\", name = \"jasypt\", version = \"1.9.3\")\n}\n";
    assert_eq!(
        whole("build.gradle.kts", kotlin),
        [
            "2 Tink for Java 1.13.0 (Maven package com.google.crypto.tink:tink, asked for)",
            "3 Jasypt 1.9.3 (Maven package org.jasypt:jasypt, asked for)",
        ]
    );
    let lock = "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\norg.bouncycastle:bcprov-jdk18on:1.78=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n";
    assert_eq!(
        whole("gradle.lockfile", lock),
        ["3 Bouncy Castle for Java 1.78 (Maven package org.bouncycastle:bcprov-jdk18on)"]
    );
    let catalog = "[versions]\nbc = \"1.78\"\ntink = { strictly = \"1.13.0\" }\n\n[libraries]\nbcprov = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\n\
tink = { group = \"com.google.crypto.tink\", name = \"tink\", version = { ref = \"tink\" } }\njwt = \"com.auth0:java-jwt:4.4.0\"\njbcrypt = { module = \"org.mindrot:jbcrypt\" }\n\n[plugins]\nx = { id = \"org.bouncycastle\", version = \"1\" }\n";
    assert_eq!(
        whole("gradle/libs.versions.toml", catalog),
        [
            "6 Bouncy Castle for Java 1.78 (Maven package org.bouncycastle:bcprov-jdk18on, asked for)",
            "7 Tink for Java 1.13.0 (Maven package com.google.crypto.tink:tink, asked for)",
            "8 Auth0 Java JWT 4.4.0 (Maven package com.auth0:java-jwt, asked for)",
            "9 jBCrypt (Maven package org.mindrot:jbcrypt, version not settled)",
        ]
    );
}

#[test]
fn the_files_of_dotnet_name_packages_of_nuget() {
    let project = "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <BcVersion>2.4.0</BcVersion>\n  </PropertyGroup>\n  <ItemGroup>\n\
    <PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(BcVersion)\" />\n    <PackageReference Include=\"bcrypt.net-next\" Version=\"[4.0.3]\" />\n\
    <PackageReference Include=\"NSec.Cryptography\">\n      <Version>24.*</Version>\n    </PackageReference>\n    <PackageReference Include=\"SSH.NET\" />\n\
    <PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />\n  </ItemGroup>\n</Project>\n";
    assert_eq!(
        whole("App/App.csproj", project),
        [
            "6 Bouncy Castle for .NET 2.4.0 (NuGet package BouncyCastle.Cryptography, asked for)",
            "7 BCrypt.Net 4.0.3 (NuGet package BCrypt.Net-Next)",
            "8 NSec 24.* (NuGet package NSec.Cryptography, asked for)",
            "11 SSH.NET (NuGet, version not settled)",
        ]
    );
    let central = "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"Portable.BouncyCastle\" Version=\"1.9.0\" />\n  </ItemGroup>\n</Project>\n";
    assert_eq!(
        whole("Directory.Packages.props", central),
        ["3 Bouncy Castle for .NET 1.9.0 (NuGet package Portable.BouncyCastle, asked for)"]
    );
    let config = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<packages>\n  <package id=\"BouncyCastle\" version=\"1.8.9\" targetFramework=\"net48\" />\n</packages>\n";
    assert_eq!(
        whole("packages.config", config),
        ["3 Bouncy Castle for .NET 1.8.9 (NuGet package BouncyCastle)"]
    );
    let lock = r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "BouncyCastle.Cryptography": {
        "type": "Direct",
        "requested": "[2.4.0, )",
        "resolved": "2.4.0",
        "contentHash": "SwXsAV3sMvAU/Nn31pbjhWurYSjJ+/giI/0n6tCrYoupEK34iIHCuk3STAd9fx8yudM85KkLSVdn951vTng/vQ=="
      },
      "common": { "type": "Project", "dependencies": { "SSH.NET": "[2023.0.0, )" } }
    }
  }
}"#;
    assert_eq!(
        whole("packages.lock.json", lock),
        ["8 Bouncy Castle for .NET 2.4.0 (NuGet package BouncyCastle.Cryptography)"]
    );
    let deps = r#"{
  "targets": { ".NETCoreApp,Version=v8.0": { "BouncyCastle.Cryptography/2.4.0": {} } },
  "libraries": {
    "App/1.0.0": { "type": "project", "serviceable": false },
    "BouncyCastle.Cryptography/2.4.0": { "type": "package", "serviceable": true },
    "NSec.Cryptography/1.0.0": { "type": "project" }
  }
}"#;
    assert_eq!(
        whole("bin/App.deps.json", deps),
        ["5 Bouncy Castle for .NET 2.4.0 (NuGet package BouncyCastle.Cryptography)"]
    );
}

#[test]
fn a_file_that_does_not_follow_its_form_is_said_to_be_read_in_part() {
    for (name, text) in [
        ("package.json", "{\"dependencies\": {\"crypto-js\": \"^4\""),
        ("package-lock.json", "not json"),
        ("Cargo.lock", "[[package]\nname = \"aes\""),
        ("poetry.lock", "[[package]]\nname = \"rsa"),
        ("pnpm-lock.yaml", "packages:\n  crypto-js@4.2.0:\n"),
        ("go.mod", "require golang.org/x/crypto v0.1.0\n"),
        ("App.csproj", "<Project><ItemGroup></Project>"),
        ("packages.lock.json", "[1, 2"),
    ] {
        assert!(!found(name, text).1, "{name}");
        // An empty file names nothing, and hides nothing.
        assert!(found(name, "\n").1, "{name}");
    }
    let (_, partly) = assets(
        "package.json",
        b"{\"dependencies\": {\"crypto-js\": \"\xff\"}}",
    );
    assert!(partly);
}

#[test]
fn a_version_that_no_version_looks_like_is_not_shown() {
    for text in [
        "https://user:pass@example.org/x.tgz",
        "$(Version)",
        "${version}",
        "../folder",
        "a\u{1}b",
        "",
        "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "1.0 && rm",
        "1.0\n2.0",
    ] {
        assert_eq!(version(text), None, "{text}");
    }
    for text in [
        "$x",
        "git@host:x",
        "a/b",
        "{1.0}",
        "",
        "\u{1f600}",
        "ghp_0a1b2c3d4e5f6071",
    ] {
        assert_eq!(range(text), None, "{text}");
    }
    for text in [
        "1.0",
        "v0.31.0",
        "1:2.4.47-2+b1",
        "3.0.0~rc1",
        "2!1.0",
        "20240101",
        "1.0.0-beta.1",
    ] {
        assert_eq!(version(text).as_deref(), Some(text));
    }
    let long = format!("1.{}", "0".repeat(200));
    assert_eq!(version(&long), None);
    assert_eq!(range(&long), None);
}

#[test]
fn a_file_with_a_million_parts_is_gone_through_in_bounded_time() {
    let before = crate::worktime::used();
    let mut text = String::from("{\"packages\": {");
    for index in 0..300_000 {
        text.push_str(&format!(
            "\"node_modules/p{index}\": {{\"version\": \"1.0.{index}\"}},"
        ));
    }
    text.push_str("\"node_modules/jws\": {\"version\": \"3.2.2\"}}}");
    assert_eq!(whole("package-lock.json", &text), ["1 jws 3.2.2 (npm)"]);
    // More libraries than are listed: that is said.
    let mut text = String::from("{\"packages\": {");
    for index in 0..30_000 {
        text.push_str(&format!(
            "\"a{index}/node_modules/jws\": {{\"version\": \"3.2.{index}\"}},"
        ));
    }
    text.push_str("\"\": {}}}");
    let (list, whole) = found("package-lock.json", &text);
    assert_eq!((list.len(), whole), (MOST_PARTS, false));
    let used = crate::worktime::used() - before;
    assert!(used.as_secs() < 20, "{used:?}");
}

#[test]
fn installed_packages_are_known_by_the_package_that_they_were_built_from() {
    let dpkg = "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.2-0ubuntu1.15\nDescription: a library\n Version: 9\n\n\
Package: libgcrypt20\nStatus: install ok installed\nVersion: 1.9.4-3ubuntu3\n\n\
Package: libnss3\nStatus: deinstall ok config-files\nSource: nss\nVersion: 2:3.68.2-0ubuntu1.2\n\n\
Package: libssl-doc-tools\nStatus: install ok installed\nVersion: 1.0\n\n\
Package: libhogweed6\nStatus: install ok installed\nSource: nettle (3.7.3-1build2)\nVersion: 3.7.3-1build2+x\n";
    assert_eq!(
        whole("var/lib/dpkg/status", dpkg),
        [
            "5 OpenSSL 3.0.2-0ubuntu1.15 (dpkg package)",
            "11 Libgcrypt 1.9.4-3ubuntu3 (dpkg package libgcrypt20)",
            "25 nettle 3.7.3-1build2 (dpkg package)",
        ]
    );
    // The file does not say whose system it is from.
    let (all, _) = assets("var/lib/dpkg/status", dpkg.as_bytes());
    assert!(all.iter().all(|asset| !asset.properties.contains_key(PURL)));
    let one = "Package: libssl1.1\nSource: openssl\nVersion: 1.1.1n-0+deb11u5\n";
    assert_eq!(
        whole("var/lib/dpkg/status.d/libssl1", one),
        ["3 OpenSSL 1.1.1n-0+deb11u5 (dpkg package)"]
    );
    assert_eq!(
        whole("var/lib/dpkg/status.d/libssl1.md5sums", one),
        Vec::<String>::new()
    );
    let apk = "C:Q1x=\nP:libcrypto3\nV:3.1.4-r5\nA:x86_64\no:openssl\nF:lib\nR:libcrypto.so.3\n\nP:musl\nV:1.2.4-r2\no:musl\n\nP:mbedtls\nV:3.6.0-r0\n";
    assert_eq!(
        whole("lib/apk/db/installed", apk),
        [
            "3 OpenSSL 3.1.4-r5 (apk package)",
            "14 Mbed TLS 3.6.0-r0 (apk package mbedtls)",
        ]
    );
    for (name, text) in [
        ("var/lib/dpkg/status", "no list\n"),
        ("lib/apk/db/installed", "no list\n"),
        ("a.dist-info/METADATA", "no list\n"),
    ] {
        assert!(!found(name, text).1, "{name}");
    }
    assert_eq!(whole("proc/1/status", dpkg), Vec::<String>::new());
}

#[test]
fn an_installed_library_says_its_own_name() {
    let text = "Metadata-Version: 2.1\nName: cryptography\nVersion: 42.0.5\nRequires-Dist: bcrypt >=3.1.5 ; extra == 'ssh'\n\nName: rsa\nVersion: 1\n";
    for name in [
        "lib/python3.12/site-packages/cryptography-42.0.5.dist-info/METADATA",
        "site-packages/cryptography.egg-info/PKG-INFO",
    ] {
        assert_eq!(
            whole(name, text),
            ["3 pyca/cryptography 42.0.5 (PyPI package cryptography)"]
        );
    }
    assert_eq!(whole("docs/METADATA", text), Vec::<String>::new());
    let jar = "app.jar!/META-INF/maven/com.nimbusds/nimbus-jose-jwt/pom.properties";
    let text =
        "#Generated by Maven\nversion=9.37\ngroupId=com.nimbusds\nartifactId=nimbus-jose-jwt\n";
    assert_eq!(
        whole(jar, text),
        ["2 Nimbus JOSE + JWT 9.37 (Maven package com.nimbusds:nimbus-jose-jwt)"]
    );
    // What a library asks for itself is not what the program is made of.
    let pom = "<project><dependencies><dependency><groupId>org.mindrot</groupId><artifactId>jbcrypt</artifactId><version>0.4</version></dependency></dependencies></project>";
    assert_eq!(
        whole("app.jar!/META-INF/maven/a/b/pom.xml", pom),
        Vec::<String>::new()
    );
}

#[test]
fn the_other_lock_files_settle_the_version_too() {
    let composer = r#"{
  "packages": [
    { "name": "phpseclib/phpseclib", "version": "3.0.37",
      "require": { "paragonie/random_compat": "^1.4" }, "dist": { "type": "zip" } },
    { "name": "phpseclib/phpseclib-lookalike", "version": "1.0.0" },
    { "name": "firebase/php-jwt", "version": "1.0.0", "dist": { "type": "path" } }
  ],
  "packages-dev": [ { "name": "paragonie/halite", "version": "dev-main" } ]
}"#;
    assert_eq!(
        whole("composer.lock", composer),
        [
            "3 phpseclib 3.0.37 (Packagist package phpseclib/phpseclib)",
            "8 paragonie/halite (Packagist, version not settled)",
        ]
    );
    let gems = "GIT\n  remote: https://user:SECRET@example.org/rbnacl.git\n  revision: 0a1b\n  specs:\n    rbnacl (7.1.1)\n      ffi\n\n\
PATH\n  remote: .\n  specs:\n    ed25519 (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    bcrypt (3.1.20-java)\n    bcrypt_pbkdf (1.1.1)\n    \
net-ssh (7.2.1)\n      ed25519 (~> 1.2)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  bcrypt (~> 3.1.11)\n";
    let list = whole("Gemfile.lock", gems);
    assert!(
        list.contains(&"5 rbnacl 7.1.1 (package not from RubyGems)".to_string()),
        "{list:?}"
    );
    assert!(
        list.contains(&"16 bcrypt-ruby 3.1.20 (RubyGems package bcrypt)".to_string()),
        "{list:?}"
    );
    assert!(
        list.iter().all(|entry| !entry.contains("ed25519")),
        "{list:?}"
    );
    let mix = "%{\n  \"jose\": {:hex, :jose, \"1.11.6\", \"0a1b\", [:mix, :rebar3], [], \"hexpm\", \"0a1b\"},\n  \
\"finch\": {:git, \"https://example.org/finch.git\", \"0a1b\", []},\n  \"bcrypt_elixir\": {:git, \"https://example.org/b.git\", \"0a1b\", []},\n}\n";
    assert_eq!(
        whole("mix.lock", mix),
        [
            "2 erlang-jose 1.11.6 (Hex package jose)",
            "4 bcrypt_elixir (package not from Hex, version not settled)",
        ]
    );
    let swift = r#"{
  "originHash" : "0a1b",
  "pins" : [
    { "identity" : "swift-crypto", "kind" : "remoteSourceControl",
      "location" : "https://user:SECRET@github.com/apple/swift-crypto.git",
      "state" : { "revision" : "0a1b", "version" : "3.2.0" } },
    { "identity" : "swift-crypto", "kind" : "remoteSourceControl",
      "location" : "https://github.com/mine/swift-crypto.git",
      "state" : { "revision" : "0a1b", "version" : "3.2.0" } }
  ],
  "version" : 3
}"#;
    assert_eq!(
        whole("Package.resolved", swift),
        ["6 Swift Crypto 3.2.0 (Swift package github.com/apple/swift-crypto)"]
    );
    let (all, _) = assets("Package.resolved", swift.as_bytes());
    assert!(!format!("{all:?}").contains("SECRET"));
    let older = r#"{ "object": { "pins": [ { "package": "swift-crypto",
  "repositoryURL": "https://github.com/apple/swift-crypto.git",
  "state": { "branch": null, "revision": "0a1b", "version": "2.6.0" } } ] }, "version": 1 }"#;
    assert_eq!(
        whole("Package.resolved", older),
        ["3 Swift Crypto 2.6.0 (Swift package github.com/apple/swift-crypto)"]
    );
}

#[test]
fn the_files_of_conan_and_vcpkg_name_libraries_of_c() {
    let lock = r#"{
    "version": "0.5",
    "requires": [
        "openssl/3.2.0#905c3f0babc520684c84127378fefdd0%1675278126.05",
        "zlib/1.3.1#0a1b%1.0",
        "libsodium/1.0.19@mine/stable#0a1b",
        "botan/3.6.1@_/_"
    ],
    "build_requires": []
}"#;
    assert_eq!(
        whole("conan.lock", lock),
        [
            "4 OpenSSL 3.2.0 (Conan)",
            "6 libsodium 1.0.19 (package not from Conan)",
            "7 Botan 3.6.1 (Conan)",
        ]
    );
    // The form of version 1 is said not to be read.
    assert!(!found("conan.lock", "{\"graph_lock\": {\"nodes\": {}}}").1);
    let file = "[requires]\nopenssl/[>=3.0 <4]\nmbedtls/3.6.0 # why\nzlib/1.3.1\n\n[options]\nopenssl/*:shared=True\n";
    assert_eq!(
        whole("conanfile.txt", file),
        [
            "2 OpenSSL >=3.0 <4 (Conan, asked for)",
            "3 Mbed TLS 3.6.0 (Conan package mbedtls)",
        ]
    );
    let vcpkg = r#"{
  "name": "openssl",
  "dependencies": [
    "libsodium",
    { "name": "openssl", "version>=": "3.0.8#1", "default-features": false },
    { "name": "zlib" }
  ],
  "overrides": [ { "name": "mbedtls", "version": "3.6.0" } ],
  "features": { "botan": { "description": "x", "dependencies": [ "botan" ] } }
}"#;
    assert_eq!(
        whole("vcpkg.json", vcpkg),
        [
            "4 libsodium (vcpkg, version not settled)",
            "5 OpenSSL >=3.0.8 (vcpkg, asked for)",
            "8 Mbed TLS 3.6.0 (vcpkg package mbedtls)",
            "9 Botan (vcpkg, version not settled)",
        ]
    );
    let json = r#"{ "require": { "phpseclib/phpseclib": "~3.0", "php": ">=8" } }"#;
    assert_eq!(
        whole("composer.json", json),
        ["1 phpseclib ~3.0 (Packagist package phpseclib/phpseclib, asked for)"]
    );
}

/// The four names of a version in an override of vcpkg.
#[test]
fn an_override_of_vcpkg_has_its_version_under_each_of_its_names() {
    let one = |body: &str| format!("{{\n \"overrides\": [\n  {{ {body} }}\n ]\n}}");
    for (body, version) in [
        (r#""name": "botan", "version": "3.6.1#2""#, "3.6.1"),
        (r#""name": "botan", "version-semver": "3.6.1""#, "3.6.1"),
        (
            r#""name": "botan", "version-date": "2024-01-01""#,
            "2024-01-01",
        ),
        (
            r#""version-date": "2024-01-01.2#7", "name": "botan""#,
            "2024-01-01.2",
        ),
        (
            r#""$why": "x", "port-version": 3, "version-date": "2024-01-01", "name": "botan""#,
            "2024-01-01",
        ),
        (
            r#""name": "botan", "version-string": "2024-01-01""#,
            "2024-01-01",
        ),
    ] {
        assert_eq!(
            whole("vcpkg.json", &one(body)),
            [format!("3 Botan {version} (vcpkg)")],
            "{body}"
        );
    }
    // Nothing that says a version, or not one of an override.
    for body in [
        r#""name": "botan""#,
        r#""name": "botan", "version-string": "vista""#,
        r#""name": "botan", "version-date": 20240101"#,
        r#""name": "botan", "$version-date": "2024-01-01""#,
        r#""name": "botan", "version>=": "2024-01-01""#,
    ] {
        assert_eq!(
            whole("vcpkg.json", &one(body)),
            ["3 Botan (vcpkg, version not settled)"],
            "{body}"
        );
    }
    // vcpkg refuses two versions, whichever names they have.
    for body in [
        r#""name": "botan", "version": "3.6.1", "version-date": "2024-01-01""#,
        r#""version-date": "2024-01-01", "name": "botan", "version-date": "2023-01-01""#,
    ] {
        assert_eq!(
            found("vcpkg.json", &one(body)),
            (
                vec!["3 Botan (vcpkg, version not settled)".to_string()],
                false
            ),
            "{body}"
        );
    }
}

/// A package may stand in the overrides once, before or behind the
/// dependencies.
#[test]
fn overrides_of_vcpkg_that_are_set_twice_or_cut_off_settle_nothing() {
    let text = r#"{
  "overrides": [
    { "name": "botan", "version-date": "2024-01-01" },
    { "name": "libsodium", "version": "1.0.19" },
    { "name": "botan", "version-date": "2023-01-01" }
  ],
  "dependencies": [ { "name": "openssl", "version>=": "3.0.8" }, "botan" ]
}"#;
    assert_eq!(
        found("vcpkg.json", text),
        (
            [
                "3 Botan (vcpkg, version not settled)",
                "4 libsodium 1.0.19 (vcpkg)",
                "5 Botan (vcpkg, version not settled)",
                "7 OpenSSL >=3.0.8 (vcpkg, asked for)",
                "7 Botan (vcpkg, version not settled)",
            ]
            .map(String::from)
            .to_vec(),
            false
        )
    );
    // Cut off behind the first override, and in the middle of it.
    let first = text.find("},").unwrap();
    assert_eq!(
        found("vcpkg.json", &text[..first + 1]),
        (vec!["3 Botan 2024-01-01 (vcpkg)".to_string()], false)
    );
    assert_eq!(found("vcpkg.json", &text[..first - 5]), (Vec::new(), false));
}

#[test]
fn a_module_in_a_program_and_in_go_mod_is_one_entry_in_every_order() {
    use crate::readers::program;
    let text = "module a\nrequire golang.org/x/crypto v0.41.0\n";
    let of_file = || assets("go.mod", text.as_bytes()).0.remove(0);
    // As the reader of programs makes it.
    let of_program = || {
        let title = "golang.org/x/crypto v0.41.0";
        Asset::new(
            program::library_ref(title),
            title.to_string(),
            AssetKind::Library(LibraryAsset {
                library: "golang.org/x/crypto".to_string(),
                version: Some("v0.41.0".to_string()),
            }),
            Basis::Mentioned,
            Occurrence::at("bin/app"),
        )
        .with(FOUND_BY, program::PROGRAM)
    };
    for program_first in [true, false] {
        let mut inventory = crate::model::Inventory::new(50);
        let mut pair = vec![of_program(), of_file()];
        if !program_first {
            pair.reverse();
        }
        for asset in pair {
            let mut found = Found::new();
            found.add(asset);
            inventory.absorb(found);
        }
        let all: Vec<_> = inventory.assets().collect();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "golang.org/x/crypto v0.41.0");
        assert_eq!(all[0].occurrences.len(), 2);
        assert_eq!(all[0].properties[FOUND_BY], program::PROGRAM);
        assert_eq!(crate::plan::evidence(all[0]), "linked");
        assert_eq!(
            all[0].properties[PURL],
            "pkg:golang/golang.org/x/crypto@v0.41.0"
        );
    }
}

#[test]
fn a_report_has_the_package_url_and_no_algorithm() {
    use crate::output::cyclonedx::{component, SpecVersion};
    let text = "[[package]]\nname = \"ml-kem\"\nversion = \"0.2.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let (all, _) = assets("Cargo.lock", text.as_bytes());
    let value = component(&all[0], &[], SpecVersion::V1_7);
    assert_eq!(value["type"], "library");
    assert_eq!(value["name"], "ml-kem 0.2.1 (crates.io)");
    assert_eq!(value["version"], "0.2.1");
    assert_eq!(value["purl"], "pkg:cargo/ml-kem@0.2.1");
    // The name of the package holds that of an algorithm, and none is claimed.
    assert!(value.get("cryptoProperties").is_none());
    let method = &value["evidence"]["identity"][0]["methods"][0];
    assert_eq!(method["technique"], "manifest-analysis");
    assert_eq!(value["evidence"]["occurrences"][0]["line"], 3);
    let words = statement(1);
    assert!(words.starts_with("Package files: 1 file was read, for cryptographic libraries only"));
    assert!(!words.to_ascii_lowercase().contains("sbom"));
}

#[test]
fn a_list_of_requirements_has_the_rows_that_pip_sees() {
    let both = [
        "1 bcrypt 4.1.2 (PyPI)",
        "1 pyca/cryptography 42.0.5 (PyPI package cryptography)",
    ];
    for end in [
        '\r', '\u{0B}', '\u{0C}', '\u{1C}', '\u{1D}', '\u{1E}', '\u{85}', '\u{2028}', '\u{2029}',
    ] {
        let at = end.escape_unicode();
        for name in ["requirements.txt", "constraints.txt"] {
            let text = format!("bcrypt==4.1.2{end}cryptography==42.0.5\n");
            assert_eq!(whole(name, &text), both, "{name} {at}");
        }
        // Options on a row of their own, and a comment that ends there.
        let text = format!("bcrypt==4.1.2{end}--hash=sha256:0a\n# old{end}cryptography==42.0.5\n");
        assert_eq!(
            whole("requirements.txt", &text),
            [
                both[0],
                "2 pyca/cryptography 42.0.5 (PyPI package cryptography)"
            ],
            "{at}"
        );
        // Each row has a comment of its own.
        let text = format!("# bcrypt==4.1.2{end}#cryptography==42.0.5\nrsa==4.9\n");
        assert_eq!(
            whole("requirements.txt", &text),
            ["2 Python-RSA 4.9 (PyPI package rsa)"],
            "{at}"
        );
        // A page of its own, and one that a row goes on behind.
        let text = format!("{end}\nbcrypt==4.1.2 \\{end} --hash=sha256:0a\n{end}");
        assert_eq!(
            whole("requirements.txt", &text),
            ["2 bcrypt 4.1.2 (PyPI)"],
            "{at}"
        );
    }
    // A tab and a space that does not break end no row.
    for blank in ['\t', '\u{A0}'] {
        let text = format!("# old{blank}bcrypt==4.1.2\n");
        assert_eq!(whole("requirements.txt", &text), Vec::<String>::new());
    }
}
