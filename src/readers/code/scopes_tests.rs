//! Which value a name has at a place: the one of its own block and of its own
//! object, and none where the file does not settle it.

use super::tests::found;

const OPEN: &str = "Unknown (chosen at run time)";

/// Each file with what is found in it, as `algorithm@line`.
fn all(cases: &[(&str, &str, &[&str])]) {
    for (name, text, want) in cases {
        assert_eq!(found(name, text), *want, "{name}: {text}");
    }
}

/// The body of a method of Java behind the import that it needs.
fn java(members: &str) -> String {
    format!("import java.security.MessageDigest;\nclass A {{\n{members}\n}}\n")
}

fn go(rest: &str) -> String {
    format!("package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\n{rest}\n")
}

fn c(rest: &str) -> String {
    format!("#include <openssl/rsa.h>\n{rest}\n")
}

#[test]
fn the_member_of_another_object_is_no_constant_of_the_file() {
    let open = format!("{OPEN}@3");
    let open = open.as_str();
    all(&[
        ("a.go", &go("const bits = 1024\nfunc f(c conf) { rsa.GenerateKey(rand.Reader, c.bits) }"), &["RSA@4"]),
        ("a.go", &go("const bits = 4096\nfunc f(c conf) { rsa.GenerateKey(rand.Reader, c.bits) }"), &["RSA@4"]),
        ("a.go", &go("const Bits = 1024\nfunc f() { rsa.GenerateKey(rand.Reader, config.Bits) }"), &["RSA@4"]),
        ("a.c", &c("static const int bits = 1024;\nvoid f(struct cfg *c) { RSA_generate_key_ex(r, c->bits, e, NULL); }"), &["RSA@3"]),
        ("a.js", "const crypto = require('crypto');\nconst alg = 'md5';\ncrypto.createHash(config.alg);\n", &[open]),
        ("a.py", "import hashlib\nALG = \"md5\"\nhashlib.new(settings.ALG)\n", &[open]),
        ("a.kt", "import java.security.MessageDigest\nconst val ALG = \"MD5\"\nfun f(o: Options) { MessageDigest.getInstance(o.ALG) }\n", &[open]),
        ("a.rb", "require 'openssl'\nALG = 'md5'\nOpenSSL::Digest.new(Config::ALG)\n", &[open]),
        ("a.rs", "use rsa::RsaPrivateKey;\nconst BITS: usize = 1024;\nfn f() { RsaPrivateKey::new(&mut rng, other::BITS); }\n", &["RSA@3"]),
        ("a.rs", "use rsa::RsaPrivateKey;\n\nfn f() { let bits = 1024; RsaPrivateKey::new(&mut rng, self.bits); }\n", &["RSA@3"]),
        ("a.pl", "use Digest;\nuse constant ALG => 'MD5';\nDigest->new(Other::ALG);\n", &[open]),
        ("a.php", "<?php\nconst ALG = \"md5\";\nhash(Other::ALG, $x);\n", &[open]),
        ("a.php", "<?php\n$alg = \"md5\";\nhash($o->alg, $x);\n", &[open]),
    ]);
    let other = java(
        "private String alg = \"MD5\";\nvoid f(Options o) { MessageDigest.getInstance(o.alg); }",
    );
    assert_eq!(found("A.java", &other), [format!("{OPEN}@4")]);
}

#[test]
fn the_members_of_the_file_itself_still_have_their_value() {
    let member = |name: &str| {
        java(&format!(
            "static final String ALG = \"MD5\";\nvoid f() {{ MessageDigest.getInstance({name}); }}"
        ))
    };
    for name in ["ALG", "this.ALG", "A.ALG"] {
        assert_eq!(found("A.java", &member(name)), ["MD5@4"], "{name}");
    }
    all(&[
        ("a.kt", "import java.security.MessageDigest\nobject Config { const val ALG = \"MD5\" }\nfun f() { MessageDigest.getInstance(Config.ALG) }\n", &["MD5@3"]),
        ("a.kt", "import java.security.MessageDigest\nclass A { companion object { const val ALG = \"MD5\" }\nfun f() = MessageDigest.getInstance(ALG) }\nfun g() = MessageDigest.getInstance(A.ALG)\n", &["MD5@3", "MD5@4"]),
        ("a.php", "<?php\nclass A { const ALG = 'md5'; private $alg = 'sha1';\nfunction f($x) { hash(self::ALG, $x); }\nfunction g($x) { hash(static::ALG, $x); }\nfunction h($x) { hash($this->alg, $x); } }\nhash(A::ALG, $x);\n", &["MD5@3", "MD5@4", "MD5@6", "SHA-1@5"]),
        ("a.rs", "use rsa::RsaPrivateKey;\nmod config { pub const BITS: usize = 1024; }\nfn f() { RsaPrivateKey::new(&mut rng, config::BITS); }\nstruct A;\nimpl A { const BITS: usize = 2048;\nfn g() { RsaPrivateKey::new(&mut rng, Self::BITS); } }\n", &["RSA-1024@3", "RSA-2048@6"]),
        ("a.rb", "require 'openssl'\nmodule Config\n  ALG = 'md5'\nend\nOpenSSL::Digest.new(Config::ALG)\n", &["MD5@5"]),
        ("a.rb", "require 'openssl'\nclass A\n  def initialize\n    @alg = 'md5'\n  end\n  def f\n    OpenSSL::Digest.new(@alg)\n  end\nend\n", &["MD5@7"]),
        ("a.py", "import hashlib\nclass A:\n    ALG = \"md5\"\n    def f(self):\n        hashlib.new(self.ALG)\n        hashlib.new(A.ALG)\n", &["MD5@5", "MD5@6"]),
        ("a.js", "const crypto = require('crypto');\nclass A { constructor() { this.alg = 'md5'; }\nf() { return crypto.createHash(this.alg); } }\n", &["MD5@3"]),
        ("a.cpp", "#include <openssl/rsa.h>\nstruct A { static const int bits = 1024; void f(); };\nvoid A::f() { RSA_generate_key_ex(r, bits, e, NULL); }\nvoid g() { RSA_generate_key_ex(r, A::bits, e, NULL); }\n", &["RSA-1024@3", "RSA-1024@4"]),
        ("a.cpp", "#include <openssl/rsa.h>\nnamespace n { struct A { static const int bits = 1024; void f(); };\nvoid A::f() { RSA_generate_key_ex(r, bits, e, NULL); }\nvoid g() { RSA_generate_key_ex(r, bits, e, NULL); } }\n", &["RSA-1024@3", "RSA@4"]),
        ("a.go", &go("func f(c *conf) { c.bits = 1024\nrsa.GenerateKey(rand.Reader, c.bits) }"), &["RSA-1024@4"]),
    ]);
    // Constants of an interface that a class of the file takes on.
    let above = "import java.security.MessageDigest;\ninterface Names { String ALG = \"MD5\"; }\nclass A implements Names { void f() { MessageDigest.getInstance(ALG); } }\nclass B { void f() { MessageDigest.getInstance(ALG); } }\n";
    assert_eq!(
        found("A.java", above),
        ["MD5@3".to_string(), format!("{OPEN}@4")]
    );
}

#[test]
fn a_class_below_that_sets_another_value_leaves_it_open() {
    let open2 = format!("{OPEN}@2");
    let open2 = open2.as_str();
    let open4 = format!("{OPEN}@4");
    all(&[
        ("a.php", "<?php\nclass A { protected $alg = 'md5'; function f($x) { return hash($this->alg, $x); } }\nclass B extends A { protected $alg = 'sha256'; }\n", &[open2]),
        ("a.php", "<?php\nclass A { const ALG = 'md5'; function f($x) { return hash(static::ALG, $x); } }\nclass B extends A { const ALG = 'sha256'; }\n", &[open2]),
        ("a.php", "<?php\nclass A { const ALG = 'md5'; function f($x) { return hash(self::ALG, $x); } }\nclass B extends A { const ALG = 'sha256'; }\n", &["MD5@2"]),
        ("a.php", "<?php\nclass A { protected $alg = 'md5'; function f($x) { return hash($this->alg, $x); } }\nclass B extends A { function __construct() { $this->alg = 'sha256'; } }\n", &[open2]),
        ("a.kt", "import java.security.MessageDigest\nopen class A { open val alg = \"MD5\"; fun f() = MessageDigest.getInstance(alg) }\nclass B : A() { override val alg = \"SHA-256\" }\n", &[open2]),
        ("a.kt", "import java.security.MessageDigest\nabstract class A { abstract val alg: String; fun f() = MessageDigest.getInstance(alg) }\nclass B : A() { override val alg = \"MD5\" }\n", &["MD5@2"]),
        ("a.js", "const crypto = require('crypto');\nclass A { constructor() { this.alg = 'md5'; } f() { return crypto.createHash(this.alg); } }\nclass B extends A { constructor() { super(); this.alg = 'sha256'; } }\n", &[open2]),
        ("a.rb", "require 'openssl'\nclass A\n  def initialize; @alg = 'md5'; end\n  def f; OpenSSL::Digest.new(@alg); end\nend\nclass B < A\n  def initialize; @alg = 'sha256'; end\nend\n", &[&open4]),
        ("a.py", "import hashlib\nclass A:\n    alg = \"md5\"\n    def f(self): return hashlib.new(self.alg)\nclass B(A):\n    alg = \"sha256\"\n", &[&open4]),
        ("a.cpp", &c("struct A { int bits = 1024; void f() { RSA_generate_key_ex(r, bits, e, NULL); } };\nstruct B : A { B() { bits = 4096; } };"), &["RSA@2"]),
        ("a.rs", "use rsa::RsaPrivateKey;\ntrait T { const BITS: usize = 1024; fn f() { RsaPrivateKey::new(&mut rng, Self::BITS); } }\nimpl T for A { const BITS: usize = 4096; }\n", &["RSA@2"]),
    ]);
    for (set, right) in [
        ("class B extends A { B() { alg = \"SHA-256\"; } }", open2),
        (
            "class B extends A { B() { this.alg = \"SHA-256\"; } }",
            open2,
        ),
        (
            "class C extends B { C() { alg = \"SHA-256\"; } } class B extends A { }",
            open2,
        ),
        // One that has nothing to do with it.
        (
            "class B { String alg; B() { alg = \"SHA-256\"; } }",
            "MD5@2",
        ),
        (
            "class B extends Other { B() { alg = \"SHA-256\"; } }",
            "MD5@2",
        ),
    ] {
        let text = format!("import java.security.MessageDigest;\nclass A {{ protected String alg = \"MD5\"; void f() {{ MessageDigest.getInstance(alg); }} }}\n{set}\n");
        assert_eq!(found("A.java", &text), [right], "{set}");
    }
    // So many that it is not looked at them all.
    let many: String = (0..200)
        .map(|n| format!("class B{n} extends A {{ }}\n"))
        .collect();
    let base = "import java.security.MessageDigest;\nclass A { String alg = \"MD5\"; void f() { MessageDigest.getInstance(alg); } }\n";
    assert_eq!(found("A.java", &format!("{base}{many}")), [open2]);
}

#[test]
fn a_field_belongs_to_its_class() {
    let open3 = format!("{OPEN}@3");
    let open3 = open3.as_str();
    let open5 = format!("{OPEN}@5");
    let open5 = open5.as_str();
    all(&[
        ("a.php", "<?php\nclass A { protected $alg = 'md5'; }\nclass B { protected $alg; function f($x) { return hash($this->alg, $x); } }\n", &[open3]),
        ("a.php", "<?php\nclass A { protected $alg = 'md5'; function f($x) { return hash($this->alg, $x); } }\nclass B { protected $alg = 'sha256'; function f($x) { return hash($this->alg, $x); } }\n", &["MD5@2", "SHA-256@3"]),
        ("a.js", "const crypto = require('crypto');\nclass A { constructor() { this.alg = 'md5'; } f() { return crypto.createHash(this.alg); } }\nclass B { constructor() { this.alg = 'sha256'; } f() { return crypto.createHash(this.alg); } }\n", &["MD5@2", "SHA-256@3"]),
        ("a.js", "const crypto = require('crypto');\nclass A { constructor() { this.alg = 'md5'; } }\nclass B { f() { return crypto.createHash(this.alg); } }\n", &[open3]),
        ("a.rb", "require 'openssl'\nclass A\n  def initialize; @alg = 'md5'; end\n  def f; OpenSSL::Digest.new(@alg); end\nend\nclass B\n  def initialize; @alg = 'sha256'; end\n  def f; OpenSSL::Digest.new(@alg); end\nend\n", &["MD5@4", "SHA-256@8"]),
        ("a.py", "import hashlib\nclass A:\n    alg = \"md5\"\n    def f(self): return hashlib.new(self.alg)\nclass B:\n    alg = \"sha256\"\n    def f(self): return hashlib.new(self.alg)\n", &["MD5@4", "SHA-256@7"]),
        ("a.py", "import hashlib\nclass A:\n    alg = \"md5\"\nclass B:\n    def f(self): return hashlib.new(self.alg)\n", &[open5]),
        ("a.py", "import hashlib\nclass A:\n    def __init__(self): self.alg = \"md5\"\nclass B(Base):\n    def f(self): return hashlib.new(self.alg)\n", &[open5]),
        ("a.py", "import hashlib\nclass A:\n    alg = \"md5\"\nclass B(A):\n    def f(self): return hashlib.new(self.alg)\n", &["MD5@5"]),
        ("a.py", "import hashlib\nclass A:\n    ALG = \"md5\"\nclass B:\n    ALG = \"sha256\"\nhashlib.new(A.ALG)\nhashlib.new(B.ALG)\n", &["MD5@6", "SHA-256@7"]),
        // Another object, which may be one of this class.
        ("a.py", "import hashlib\nclass A:\n    def f(self): return hashlib.new(self.alg)\nall[0].alg = \"md5\"\n", &[open3]),
        ("a.py", "import hashlib; from a import b\nclass A: alg = \"md5\"\ndef f(a): a.alg = \"sha1\"; A.f = lambda self: hashlib.new(self.alg)\n", &[open3]),
        ("a.py", "import hashlib\nclass A:\n    def f(self):\n        for self.alg in x: hashlib.new(self.alg)\n        self.alg = \"md5\"\n", &[&format!("{OPEN}@4")]),
    ]);
}

#[test]
fn a_class_inside_another_has_the_fields_of_what_it_builds_on() {
    let open2 = format!("{OPEN}@2");
    let open2 = open2.as_str();
    let open3 = format!("{OPEN}@3");
    let open3 = open3.as_str();
    let open4 = format!("{OPEN}@4");
    let open4 = open4.as_str();
    let get = "void f() { MessageDigest.getInstance(alg); }";
    let this = "void f() { MessageDigest.getInstance(this.alg); }";
    let base = "class Base { String alg = \"MD5\"; }\n";
    for (text, right) in [
        // The field of the class above it, and not that of the one around it.
        (format!("{base}class Outer {{ String alg = \"SHA-1\"; class Inner extends Base {{ {get} }} }}"), vec!["MD5@3"]),
        (format!("{base}class Outer {{ String alg = \"SHA-1\"; class Inner {{ {get} }} }}"), vec!["SHA-1@3"]),
        (format!("{base}class A extends Base {{ }} class B extends A {{ }}\nclass Outer {{ String alg = \"SHA-1\"; class Inner extends B {{ {get} }} }}"), vec!["MD5@4"]),
        (format!("{base}class Outer extends Base {{ class Inner {{ {get} }} }}"), vec!["MD5@3"]),
        (format!("{base}class Outer {{ String alg = \"SHA-1\"; {get}\nclass Inner extends Base {{ Inner() {{ alg = \"SHA-256\"; }} {get} }} }}"), vec!["SHA-1@3", open4]),
        (format!("{base}class Outer extends Base {{ {get} class Inner {{ void g() {{ alg = \"SHA-256\"; }} }} }}"), vec![open3]),
        // `Outer.this`
        (format!("class Outer {{ String alg = \"MD5\"; class Inner {{ String alg = \"SHA-1\"; {} }} }}", this.replace("this", "Outer.this")), vec!["MD5@2"]),
        // Classes without a name.
        (format!("{base}class Outer {{ String alg = \"SHA-1\"; void g() {{ new Base() {{ {get} }}; }} }}"), vec!["MD5@3"]),
        (format!("{base}class Outer {{ String alg = \"SHA-1\"; void g() {{ new Base() {{ {this} }}; }} }}"), vec!["MD5@3"]),
        (format!("{base}class Outer {{ void g() {{ String alg = \"SHA-1\"; new Base() {{ {get} }}; }} }}"), vec!["MD5@3"]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ new Other() {{ {get} }}; }} }}"), vec!["SHA-1@2"]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ new Other() {{ {this} }}; }} }}"), vec![open2]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ new Map<K, List<V>>(1)\n{{ String alg = \"MD5\"; {this} }}; }} }}"), vec!["MD5@3"]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ new A(new B() {{ String alg = \"MD5\"; {this} }}) {{ String alg = \"SHA-256\";\n{this} }}; }} }}"), vec!["MD5@2", "SHA-256@3"]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ new A() {{ String alg = \"MD5\"; }};\nnew A() {{ {get} }}; }} }}"), vec!["SHA-1@3"]),
        (format!("class Outer {{ String alg = \"SHA-1\"; void g() {{ String[] a = new String[] {{ \"x\" }}; }} {this} }}"), vec!["SHA-1@2"]),
        // What stands in the brackets of a head is nothing that it builds on.
        (format!("{base}class B extends Other<Base> {{ {get} }}"), vec![open3]),
        // An object of which nothing is known may be one of this class.
        (format!("class A {{ String alg = \"MD5\"; {get} }} class B {{ void g() {{ make().alg = \"SHA-1\"; }} }}"), vec![open2]),
    ] {
        let text = format!("import java.security.MessageDigest;\n{text}\n");
        assert_eq!(found("A.java", &text), right, "{text}");
    }
    let kotlin = "import java.security.MessageDigest\nopen class Base { val alg = \"MD5\" }\n";
    let use_it = "fun f() = MessageDigest.getInstance(alg)";
    all(&[
        ("a.kt", &format!("{kotlin}class Outer {{ val alg = \"SHA-1\"\ninner class Inner : Base() {{ {use_it} }} }}\n"), &["MD5@4"]),
        ("a.kt", &format!("{kotlin}class Outer {{ val alg = \"SHA-1\"\nfun g() = object : Base() {{ {use_it} }} }}\n"), &["MD5@4"]),
        ("a.kt", &format!("{kotlin}class B<T : Base>(t: T) : Other(Base()) {{ {use_it} }}\n"), &[open3]),
        ("a.scala", "import java.security.MessageDigest\nclass Outer { val alg = \"MD5\"\ndef g = new Base with Other { val alg = \"SHA-256\"\ndef f = MessageDigest.getInstance(this.alg) } }\n", &["SHA-256@4"]),
        // The function of a class of C++ that stands outside it.
        ("a.cpp", &c("static const int bits = 1024;\nstruct A { static const int bits = 4096; void f(); };\nvoid A::f() { RSA_generate_key_ex(r, bits, e, NULL); }\nvoid g() { RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA-1024@5", "RSA-4096@4"]),
        ("a.cpp", &c("namespace n { const int bits = 1024;\nstruct A { static const int bits = 4096; void f(); };\nvoid A::f() { RSA_generate_key_ex(r, bits, e, NULL); } }"), &["RSA-4096@4"]),
        ("a.cpp", &c("struct A { static const int bits = 4096; void f(); };\nvoid A::f() { const int bits = 1024; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA-1024@3"]),
        // A class without a name defines none under the name of its base.
        ("A.java", "import org.bouncycastle.crypto.digests.MD5Digest;\nclass A { void f() { new MD5Digest() { }; MD5Digest b = new MD5Digest(); } }\n", &["MD5@2"]),
    ]);
}

#[test]
fn traits_and_modules_share_the_fields_of_the_classes_that_take_them_in() {
    let open2 = format!("{OPEN}@2");
    let open3 = format!("{OPEN}@3");
    let open6 = format!("{OPEN}@6");
    let (open2, open3, open6) = (open2.as_str(), open3.as_str(), open6.as_str());
    let uses = "trait T { function f($x) { return hash($this->alg, $x); } }";
    all(&[
        ("a.php", &format!("<?php\n{uses}\nclass A {{ use T; private $alg = 'md5'; }}\n"), &["MD5@2"]),
        ("a.php", &format!("<?php\n{uses}\nclass A {{ use T; private $alg = 'md5'; }}\nclass B {{ use T; private $alg = 'sha1'; }}\n"), &[open2]),
        ("a.php", &format!("<?php\n{uses}\ntrait U {{ protected $alg = 'md5'; }}\nclass A {{ use U, T; }}\n"), &["MD5@2"]),
        // Brackets of a function without a name take in variables, no traits.
        ("a.php", "<?php\nclass T { public $alg = 'md5'; }\nclass A { function f($x) { $g = function () use ($T) { return hash($this->alg, $x); }; } }\n", &[open3]),
        ("a.rb", "require 'openssl'\nmodule T\n  def f; OpenSSL::Digest.new(@alg); end\nend\nclass A\n  include T\n  def initialize; @alg = 'md5'; end\nend\n", &["MD5@3"]),
        ("a.rb", "require 'openssl'\nmodule T\n  ALG = 'md5'\nend\nclass A\n  include T\n  def f; OpenSSL::Digest.new(ALG); end\nend\n", &["MD5@7"]),
        ("a.rb", "require 'openssl'\nclass A\n  attr_writer :alg\n  def initialize; @alg = 'md5'; end\n  def g; self.alg = 'sha256'; end\n  def f; OpenSSL::Digest.new(@alg); end\nend\n", &[open6]),
        ("a.rb", "require 'openssl'\nclass A\n  def initialize(alg); @alg = 'md5'; alg = 'x'; end\n  def f; OpenSSL::Digest.new(@alg); end\nend\n", &["MD5@4"]),
        ("a.py", "import hashlib\nclass T:\n    def f(self): return hashlib.new(self.alg)\nclass U:\n    alg = \"md5\"\nclass A(T, U): pass\n", &["MD5@3"]),
        ("a.py", "import hashlib\nclass Base: pass\nclass A(Base):\n    alg = \"md5\"\nclass B(Base):\n    def f(self): return hashlib.new(self.alg)\n", &[open6]),
        ("a.py", "import hashlib\nclass A:\n    alg = \"md5\"\n    alg += \"x\"\n    pass\n    def f(self): return hashlib.new(self.alg)\n", &[open6]),
    ]);
}

#[test]
fn this_is_another_object_in_a_method_of_an_object() {
    let open2 = format!("{OPEN}@2");
    let open2 = open2.as_str();
    let hash = "return crypto.createHash(this.alg);";
    for (body, right) in [
        (
            format!("m() {{ return {{ alg: 'x', f() {{ {hash} }} }}; }}"),
            open2,
        ),
        (
            format!("m() {{ return {{ alg: 'x', f: function () {{ {hash} }} }}; }}"),
            open2,
        ),
        // Those of the class.
        (
            format!("m() {{ return {{ f: () => {{ {hash} }} }}; }}"),
            "MD5@2",
        ),
        (
            format!("m() {{ return list.map(function (x) {{ {hash} }}.bind(this)); }}"),
            "MD5@2",
        ),
        (
            format!("async m(x) {{ if (x) {{ for (const y of x) {{ {hash} }} }} }}"),
            "MD5@2",
        ),
        (
            "m() { return run({ data: crypto.createHash(this.alg) }); }".to_string(),
            "MD5@2",
        ),
    ] {
        let text = format!("const crypto = require('crypto');\nclass A {{ constructor() {{ this.alg = 'md5'; }} {body} }}\n");
        assert_eq!(found("a.js", &text), [right], "{body}");
    }
    let unnamed = format!("const crypto = require('crypto');\nconst A = class {{ constructor() {{ this.alg = 'md5'; }} f() {{ {hash} }} }};\nconst B = class extends C {{ constructor() {{ this.alg = 'sha256'; }} f() {{ {hash} }} }};\n");
    assert_eq!(found("a.js", &unnamed), ["MD5@2", "SHA-256@3"]);
}

#[test]
fn a_field_that_is_set_says_nothing_of_the_plain_name() {
    let set = java("void f(Other o) { o.alg = \"MD5\"; MessageDigest.getInstance(alg); }");
    assert_eq!(found("A.java", &set), [format!("{OPEN}@3")]);
    let two =
        java("void f(Other o, Other p) { o.alg = \"MD5\"; MessageDigest.getInstance(p.alg); }");
    assert_eq!(found("A.java", &two), [format!("{OPEN}@3")]);
    let open = format!("{OPEN}@3");
    all(&[
        ("a.go", &go("func f() { c.bits = 1024; rsa.GenerateKey(rand.Reader, bits) }"), &["RSA@3"]),
        ("a.go", &go("func f() { test.Bits = 1024; rsa.GenerateKey(rand.Reader, prod.Bits) }"), &["RSA@3"]),
        ("a.go", &go("func f(c *conf) { c.bits = 1024 }\nfunc g(c *conf) { rsa.GenerateKey(rand.Reader, c.bits) }"), &["RSA@4"]),
        ("a.c", &c("void f(void) { x->bits = 1024; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.c", &c("struct cfg c = { .bits = 1024 };\nvoid f(void) { RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@3"]),
        ("a.kt", "import java.security.MessageDigest\nfun g() { log(alg = \"MD5\") }\nfun f() { MessageDigest.getInstance(alg) }\n", &[&open]),
    ]);
}

#[test]
fn an_argument_a_loop_and_a_lambda_hide_a_name_from_outside() {
    let hidden = |rest: &str| {
        java(&format!(
            "void a() {{ String alg = \"MD5\"; log(alg); }}\n{rest}"
        ))
    };
    for rest in [
        "byte[] b(String alg, byte[] d) throws Exception { return MessageDigest.getInstance(alg).digest(d); }",
        "void b(final String alg) throws A, B { MessageDigest.getInstance(alg); }",
        "void b(@NonNull String alg, int x) { MessageDigest.getInstance(alg); }",
        "void b(List<String> all) { for (String alg : all) MessageDigest.getInstance(alg); }",
        "void b(List<String> all) { for (String alg : all) { MessageDigest.getInstance(alg); } }",
        "void b() { x.forEach(alg -> MessageDigest.getInstance(alg)); }",
        "void b() { x.forEach((n, alg) -> { MessageDigest.getInstance(alg); }); }",
        "void b() { MessageDigest.getInstance(alg); }",
        "A(String alg) { MessageDigest.getInstance(alg); }",
    ] {
        assert_eq!(found("A.java", &hidden(rest)), [format!("{OPEN}@4")], "{rest}");
    }
    // The strong value hides a weak one as easily.
    let strong = java("void a() { int bits = 4096; log(bits); }\nvoid b(int bits) throws E { var k = java.security.KeyPairGenerator.getInstance(\"RSA\"); k.initialize(bits); }");
    assert_eq!(found("A.java", &strong), ["RSA@4"]);
    let field = java("private static final String alg = \"MD5\";\nbyte[] b(String alg) throws E { return MessageDigest.getInstance(alg).digest(); }\nbyte[] c() throws E { return MessageDigest.getInstance(alg).digest(); }");
    assert_eq!(
        found("A.java", &field),
        ["MD5@5".to_string(), format!("{OPEN}@4")]
    );
    let open = format!("{OPEN}@3");
    let open = open.as_str();
    all(&[
        ("a.kt", "import java.security.MessageDigest\nfun a() { val alg = \"MD5\"; log(alg) }\nfun b(l: List<String>) { for (alg in l) MessageDigest.getInstance(alg) }\n", &[open]),
        ("a.kt", "import java.security.MessageDigest\nfun a() { val alg = \"MD5\"; log(alg) }\nfun b(l: List<String>) { l.forEach { alg -> MessageDigest.getInstance(alg) } }\n", &[open]),
        ("a.kt", "import java.security.MessageDigest\nfun a() { val alg = \"MD5\"; log(alg) }\nfun b(alg: String) = MessageDigest.getInstance(alg)\n", &[open]),
        ("a.rb", "require 'openssl'\nalg = 'md5'\nnames.each { |alg| OpenSSL::Digest.new(alg) }\n", &[open]),
        ("a.rb", "require 'openssl'\nalg = 'md5'; names.each do |n, alg|\n  OpenSSL::Digest.new(alg)\nend\n", &[open]),
        ("a.pl", "use Digest;\nmy $alg = \"MD5\";\nsub f { my ($alg) = @_; return Digest->new($alg); }\n", &[open]),
        ("a.pl", "use Digest;\nmy $alg = \"MD5\";\nforeach my $alg (@all) { Digest->new($alg); }\n", &[open]),
        ("a.rs", "use rsa::RsaPrivateKey;\nconst bits: usize = 1024;\nfn f(bits: usize) { RsaPrivateKey::new(&mut rng, bits); }\n", &["RSA@3"]),
        ("a.rs", "use rsa::RsaPrivateKey;\nconst bits: usize = 1024;\nfn f() { all.iter().map(|bits| RsaPrivateKey::new(&mut rng, bits)); }\n", &["RSA@3"]),
        ("a.go", &go("const bits = 1024\nfunc f() { for _, bits := range all { rsa.GenerateKey(rand.Reader, bits) } }"), &["RSA@4"]),
    ]);
}

#[test]
fn each_function_has_its_own_value() {
    let two = java("void a() { String alg = \"MD5\"; MessageDigest.getInstance(alg); }\nvoid b() { String alg = \"SHA-1\"; MessageDigest.getInstance(alg); }\nvoid c(String alg) throws E { MessageDigest.getInstance(alg); }");
    assert_eq!(
        found("A.java", &two),
        [
            "MD5@3".to_string(),
            "SHA-1@4".to_string(),
            format!("{OPEN}@5")
        ]
    );
    all(&[
        ("a.go", &go("func a() { bits := 1024; rsa.GenerateKey(rand.Reader, bits) }\nfunc b() { bits := 2048; rsa.GenerateKey(rand.Reader, bits) }"), &["RSA-1024@3", "RSA-2048@4"]),
        ("a.c", &c("static void a(void) { int bits = 1024; RSA_generate_key_ex(r, bits, e, NULL); }\nstatic void b(void) { int bits = 2048; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA-1024@2", "RSA-2048@3"]),
        ("a.rs", "use rsa::RsaPrivateKey;\nfn f() { let bits = 1024; RsaPrivateKey::new(&mut rng, bits); let bits = 2048;\nRsaPrivateKey::new(&mut rng, bits); }\n", &["RSA-1024@2", "RSA-2048@3"]),
        ("a.php", "<?php\nfunction a($x) { $alg = 'md5'; hash($alg, $x); }\nfunction b($x) { $alg = 'sha1'; hash($alg, $x); }\n", &["MD5@2", "SHA-1@3"]),
        ("a.php", "<?php\n$alg = 'md5';\nfunction a($x) { global $alg; hash($alg, $x); }\n$f = function ($x) use ($alg) { return hash($alg, $x); };\n", &["MD5@3", "MD5@4"]),
    ]);
}

#[test]
fn a_second_value_that_comes_in_another_way_is_seen() {
    let open3 = format!("{OPEN}@3");
    let open4 = format!("{OPEN}@4");
    all(&[
        ("a.go", &go("func test() { bits := 1024; _ = bits }\nfunc gen(o opts) { bits, err := o.get(); _ = err; rsa.GenerateKey(rand.Reader, bits) }"), &["RSA@4"]),
        ("a.go", &go("func gen(o opts) { bits := 1024; o.fill(&bits); rsa.GenerateKey(rand.Reader, bits) }"), &["RSA@3"]),
        ("a.go", &go("func gen() { x, bits := 1, 1024; rsa.GenerateKey(rand.Reader, bits) }"), &["RSA-1024@3"]),
        ("a.c", &c("static void a(void){ int bits = 1024; log(bits); }\nstatic void b(struct o *o){ int bits; get(o, &bits); RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@3"]),
        ("a.c", &c("int main(int c, char **v){ int bits = 1024; if (c > 1) sscanf(v[1], \"%d\", &bits); RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.c", &c("void f(void){ int bits = 512; for (; bits < 4096; bits <<= 1) ; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.c", &c("void f(void){ int bits = 512; bits++; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.c", &c("void f(void){ int bits = 512; --bits; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.js", "const crypto = require('crypto');\nlet alg = 'md5';\n[alg] = pick();\ncrypto.createHash(alg);\n", &[&open4]),
        ("a.js", "const crypto = require('crypto');\nlet alg = 'md5';\n({ alg } = opts);\ncrypto.createHash(alg);\n", &[&open4]),
        ("a.js", "const crypto = require('crypto');\nlet bits = 1024; bits++;\ncrypto.generateKeyPairSync('rsa', { modulusLength: bits });\n", &["RSA@3"]),
        ("a.js", "const crypto = require('crypto');\nlet bits = 1024; ++bits;\ncrypto.generateKeyPairSync('rsa', { modulusLength: bits });\n", &["RSA@3"]),
        // The name in the line behind a counter is another one.
        ("a.js", "var crypto = require('crypto');\nvar i = 0\ni++\ncrypto.createHash('md5')\n", &["MD5@4"]),
        ("a.php", "<?php\n$alg = \"md5\";\nlist($alg) = pick();\nhash($alg, $x);\n", &[&open4]),
        ("a.php", "<?php\n$alg = \"md5\"; [$n, $alg] = pick();\nhash($alg, $x);\n", &[&open3]),
    ]);
}

#[test]
fn a_value_that_holds_only_if_none_was_given_is_not_the_only_one() {
    let read = java("void f(Reader in) { String alg = \"MD5\"; while ((alg = in.next()) != null) { MessageDigest.getInstance(alg); } }");
    assert_eq!(found("A.java", &read), [format!("{OPEN}@3")]);
    let open = format!("{OPEN}@2");
    let open = open.as_str();
    all(&[
        ("a.php", "<?php\nfunction f($alg, $x) { if (!$alg) $alg = 'md5'; return hash($alg, $x); }\n", &[open]),
        ("a.php", "<?php\nfunction f($all, $x) { $alg = 'md5'; foreach ($all as $alg) { } return hash($alg, $x); }\n", &[open]),
        ("a.rb", "require 'openssl'\ndef f(alg) alg = 'md5' if alg.nil?; OpenSSL::Digest.new(alg); end\n", &[open]),
        ("a.c", &c("void f(int bits) { if (!bits) bits = 1024; RSA_generate_key_ex(r, bits, e, NULL); }"), &["RSA@2"]),
        ("a.go", &go("func f(bits int) { if bits == 0 { bits = 1024 }; rsa.GenerateKey(rand.Reader, bits) }"), &["RSA@3"]),
        ("a.go", &go("func f(c *conf) { c.bits = 1024; flag.IntVar(&c.bits, \"bits\", 0, \"\"); rsa.GenerateKey(rand.Reader, c.bits) }"), &["RSA@3"]),
        ("a.pl", "use Digest;\nsub f { my ($alg) = @_; $alg = 'MD5' unless $alg; return Digest->new($alg); }\n", &[open]),
        ("a.py", "alg = \"md5\"; import hashlib\nwith open(\"f\") as alg: hashlib.new(alg)\n", &[open]),
        ("a.py", "import hashlib; other.alg = \"md5\"\ndef f(self): return hashlib.new(self.alg)\n", &[open]),
        ("a.lua", "local openssl = require \"openssl.digest\"; local alg = \"md5\"\nfunction f(alg) if alg then print(alg) end return openssl.new(alg) end\n", &[open]),
        ("a.lua", "local openssl = require \"openssl.digest\"; local alg = \"md5\"\nfunction f(x) if x then print(x) end return openssl.new(alg) end\n", &["MD5@2"]),
        ("a.php", "<?php\nfunction a() { global $alg; $alg = 'sha1'; } $alg = 'md5'; hash($alg, $x);\n", &[open]),
    ]);
}

#[test]
fn names_that_go_round_in_a_circle_end() {
    for text in [
        "class a {} class b {} void f() { a.b.a.b = \"MD5\"; MessageDigest.getInstance(a.b.a.b); }",
        "class a { a a = a.a.a; } class b extends a { } class a extends b { String a = \"MD5\"; void f() { MessageDigest.getInstance(a); } }",
    ] {
        found("A.java", &java(text));
        found("a.kt", text);
    }
    for text in [
        "mut", "mut alg", "&mut alg", "alg", "= alg", "|alg|", ")alg(", "alg ->", "in alg", "++alg",
    ] {
        for name in [
            "a.rs", "A.java", "a.go", "a.c", "a.php", "a.rb", "a.swift", "a.dart", "a.pl",
        ] {
            found(name, text);
            found(
                name,
                &format!("{text} = \"MD5\"; MessageDigest.getInstance({text}"),
            );
        }
    }
}

#[test]
fn many_values_and_deep_blocks_end_soon() {
    let start = crate::worktime::used();
    let many = "bits = 1024; RSA_generate_key_ex(r, bits, e, NULL);\n".repeat(20_000);
    found("a.c", &c(&format!("void f(void) {{\n{many}}}")));
    let functions: String = (0..20_000)
        .map(|n| format!("void f{n}(int bits) {{ RSA_generate_key_ex(r, bits, e, NULL); }}\n"))
        .collect();
    found("a.c", &c(&functions));
    let deep = format!(
        "class A {{ void f() {{ String alg = \"MD5\"; {} MessageDigest.getInstance(alg); {} }} }}",
        "if (x) { ".repeat(20_000),
        "}".repeat(20_000)
    );
    found("A.java", &deep);
    let objects = "a.b.alg = \"MD5\"; MessageDigest.getInstance(a.b.alg);\n".repeat(10_000);
    found("A.java", &java(&format!("void f() {{\n{objects}}}")));
    // Many names, each in a loop without an end or in many blocks.
    let loops: String = (0..20_000)
        .map(|n| format!("for a{n} in b\nOpenSSL::Digest.new(a{n})\na{n} = 'md5'\n"))
        .collect();
    found("a.rb", &format!("require 'openssl'\n{loops}"));
    let names: String = (0..20_000)
        .map(|n| format!("$a{n} = 'md5'; hash($a{n}, $x);\n"))
        .collect();
    let blocks = "if ($x) { ".repeat(60);
    found(
        "a.php",
        &format!("<?php\nfunction f($x) {{ {blocks}\n{names}"),
    );
    for broken in [
        "alg = \"MD5\" (alg, [alg] = {alg -> |alg|",
        "for (alg in for (alg :",
        "(((alg)))= \"MD5\"",
    ] {
        for name in [
            "A.java", "a.kt", "a.go", "a.rs", "a.php", "a.pl", "a.rb", "a.c", "a.swift", "a.lua",
            "a.dart", "a.js", "a.py",
        ] {
            found(
                name,
                &format!("MessageDigest.getInstance(alg); md5(alg); {broken}"),
            );
        }
    }
    let took = crate::worktime::used().saturating_sub(start);
    assert!(took.as_secs() < 60, "{took:?}");
}
