//! Members of a class that are called without its name, by a static import.

use super::tests::{found, scanned, NOW};
use crate::scan::ScanOptions;

const DES: &str = "getInstance(\"DES/ECB/PKCS5Padding\")";
const OPEN: &str = "Unknown (chosen at run time)";

fn all(cases: &[(&str, &str, &[&str])]) {
    for (name, text, right) in cases {
        assert_eq!(found(name, text), *right, "{name}: {text}");
    }
}

#[test]
fn a_static_import_of_one_name_is_followed() {
    let one = "import static javax.crypto.Cipher.getInstance;\n";
    let class = |body: &str| format!("{one}class A {{ void f() throws Exception {{\n{body} }} }}");
    all(&[
        ("A.java", &class(&format!("{DES};")), &["DES-ECB@3"]),
        ("A.java", &class(&format!("Cipher c = {DES};")), &["DES-ECB@3"]),
        ("A.java", &class(&format!("return x ? null : {DES};")), &["DES-ECB@3"]),
        ("A.java", &class("getInstance(name);"), &[&format!("{OPEN}@3")]),
        ("A.java", "import static javax.crypto.KeyGenerator.getInstance;\nclass A { void f() { KeyGenerator g = getInstance(\"DESede\"); g.init(112); } }", &["3DES-112@2"]),
        ("A.java", "import static org.apache.commons.codec.digest.DigestUtils.md5Hex;\nclass A { String f(String x) {\nString md5Hex = md5Hex(x); return md5Hex; } }", &["MD5@3"]),
        ("A.java", "import static org.apache.commons.codec.digest.Crypt.*;\nclass A { String f(String x) {\nreturn crypt(x, \"$1$abcdefgh\"); } }", &found("A.java", "import org.apache.commons.codec.digest.Crypt;\nclass A { String f(String x) {\nreturn Crypt.crypt(x, \"$1$abcdefgh\"); } }").iter().map(String::as_str).collect::<Vec<_>>()),
        // Any white space and comments, and several lines
        ("A.java", "import\tstatic\n  javax . crypto /* a */ .\n  Cipher // b\n  . getInstance ;\nclass A { void f() {\n getInstance\n (\"DES/ECB/PKCS5Padding\"); } }", &["DES-ECB@6"]),
    ]);
}

#[test]
fn an_import_of_all_members_is_followed() {
    let hash = "import static java.security.MessageDigest.*;\n";
    let call = "class A { void f() { getInstance(\"MD5\"); } }";
    all(&[
        ("A.java", &format!("{hash}{call}"), &["MD5@2"]),
        ("A.java", &format!("{hash}import static org.junit.Assert.*;\n{call}"), &["MD5@3"]),
        ("A.java", &format!("{hash}import static java.util.Calendar.*;\n{call}"), &["MD5@3"]),
        // The one of `Calendar`
        ("A.java", &format!("{hash}import static java.util.Calendar.*;\nclass A {{ void f() {{ getInstance(); getInstance(zone); }} }}"), &[]),
        // That of one name hides only those with the same parameters.
        ("A.java", &format!("{hash}import static java.util.Calendar.getInstance;\n{call}"), &["MD5@3"]),
        ("A.java", &format!("{hash}import static javax.crypto.Mac.getInstance;\nclass A {{ void f() {{ getInstance(\"HmacMD5\"); }} }}"), &["HMAC-MD5@3"]),
        ("A.java", &format!("{hash}import static com.acme.Store.getInstance;\n{call}"), &[]),
        ("A.java", &format!("{hash}import static java.util.Currency.getInstance;\n{call}"), &[]),
        // No program: the call could be either's.
        ("A.java", &format!("{hash}import static javax.crypto.Cipher.*;\n{call}"), &[]),
        // Without `static` only the classes inside are imported.
        ("A.java", &format!("import java.security.MessageDigest.*;\n{call}"), &[]),
        ("A.java", "import static java.security.spec.NamedParameterSpec.*;\nclass A { void f() {\ng.initialize(X25519); } }", &["x25519@3"]),
        ("A.java", "import static java.security.spec.NamedParameterSpec.*;\nclass A { static final Object X25519 = null; void f() {\ng.initialize(X25519); } }", &[]),
        ("A.java", "import static java.security.spec.NamedParameterSpec.*;\nenum Curve { X448, X25519 }", &[]),
    ]);
}

#[test]
fn two_imports_of_one_name_are_told_apart_or_left_out() {
    let calendar = "import static java.util.Calendar.getInstance;\n";
    let hash = "import static java.security.MessageDigest.getInstance;\n";
    let call = "class A { void f() { getInstance(\"MD5\"); } }";
    all(&[
        ("A.java", &format!("{calendar}{call}"), &[]),
        ("A.java", &format!("{calendar}{hash}{call}"), &["MD5@3"]),
        ("A.java", &format!("{hash}{calendar}{call}"), &["MD5@3"]),
        ("A.java", &format!("{hash}{calendar}class A {{ static final String ALG = \"MD5\"; void f() {{\ngetInstance(ALG); }} }}"), &["MD5@4"]),
        ("A.java", &format!("{hash}{calendar}class A {{ void f() {{ getInstance(); getInstance(zone); }} }}"), &[]),
        ("A.java", &format!("{hash}import static javax.crypto.Cipher.getInstance;\n{call}"), &[]),
        ("A.java", &format!("{hash}{hash}{call}"), &["MD5@3"]),
    ]);
}

#[test]
fn a_class_of_another_package_is_not_the_one_of_java() {
    let call = "class A { void f() { getInstance(\"MD5\"); } }";
    for import in [
        "com.acme.MessageDigest.getInstance",
        "com.acme.MessageDigest.*",
        "com.acme.Outer.MessageDigest.getInstance",
    ] {
        let text = format!("import static {import};\n{call}");
        assert!(found("A.java", &text).is_empty(), "{text}");
    }
}

#[test]
fn an_own_method_of_a_class_inside_does_not_hide_the_import_outside() {
    let inside = "class In { Object getInstance(String s) { return s; } }";
    let text = |f: &str| {
        format!("import static java.security.MessageDigest.getInstance;\nclass A {{ static {inside}\n{f}\n}}")
    };
    all(&[
        (
            "A.java",
            &text("void f() { getInstance(\"MD5\"); new In().getInstance(\"SHA-1\"); }"),
            &["MD5@3"],
        ),
        (
            "A.java",
            &text("void f() { new In() { void g() { getInstance(\"MD5\"); } }; }"),
            &[],
        ),
        (
            "A.java",
            &text("void f() { new In<String>() { void g() { getInstance(\"MD5\"); } }; }"),
            &[],
        ),
        (
            "A.java",
            &text("class B extends In { void g() { getInstance(\"MD5\"); } }"),
            &[],
        ),
        // A class that takes the method over does not hide the import in the
        // rest of the file either.
        (
            "A.java",
            &text(
                "class B extends In implements C { void g() { getInstance(\"MD5\"); } }\n\
                 void f() { getInstance(\"SHA-1\"); }",
            ),
            &["SHA-1@4"],
        ),
        (
            "A.java",
            &text(
                "void f() { new In() { void g() { getInstance(\"MD5\"); } };\n\
                 getInstance(\"SHA-1\"); }",
            ),
            &["SHA-1@4"],
        ),
        // One class from the other, in any order, and in a circle
        (
            "A.java",
            &text(
                "class C extends B { void g() { getInstance(\"MD5\"); } }\n\
                 class B extends In { void g() { getInstance(\"MD4\"); } }\n\
                 void f() { getInstance(\"SHA-1\"); }",
            ),
            &["SHA-1@5"],
        ),
        (
            "A.java",
            "import static java.security.MessageDigest.getInstance;\n\
             class A extends B { Object getInstance(String s) { return s; } }\n\
             class B extends A { void f() { getInstance(\"MD5\"); } }\n\
             class C { void f() { getInstance(\"SHA-1\"); } }",
            &["SHA-1@4"],
        ),
        // The class around the call takes it over itself.
        (
            "A.java",
            "import static java.security.MessageDigest.getInstance;\n\
             class A extends In { void f() { getInstance(\"MD5\"); }\n\
             static class In { static Object getInstance(String s) { return s; } } }",
            &[],
        ),
        // Without a body, what stands behind is no part of it.
        (
            "A.kt",
            "import java.security.MessageDigest.getInstance\n\
             open class In { fun getInstance(s: String) = s }\n\
             class B : In()\n\
             fun f() { getInstance(\"SHA-1\") }",
            &["SHA-1@4"],
        ),
    ]);
}

/// Java Language Specification, sections 4.4 and 4.5.1: `extends` gives a type a
/// bound too, and nothing is inherited there. In Kotlin a function names the
/// type of its answer behind a colon.
#[test]
fn a_bound_and_the_type_of_an_answer_are_no_class_built_upon_another() {
    let java = "import static java.security.MessageDigest.getInstance;\n\
                class In { static Object getInstance(String s) { return s; } }\n";
    let kotlin = "import java.security.MessageDigest.getInstance\n\
                  open class In { fun getInstance(s: String) = s }\n";
    let call = "getInstance(\"SHA-1\")";
    for (name, head, text) in [
        (
            "A.java",
            java,
            "class A { void f(List<? extends In> all) { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A { <T extends In> void f(T one) { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A { <S, T extends In> void f(T one) { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A<T extends In> { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A { Object[] a = new In[] { CALL }; }",
        ),
        (
            "A.java",
            java,
            "class A { void f() { new In(); { CALL; } } }",
        ),
        ("A.kt", kotlin, "fun f(): In { CALL; return In() }"),
        (
            "A.kt",
            kotlin,
            "class A(val a: Int) { fun f(): In { CALL } }",
        ),
        ("A.kt", kotlin, "fun <T> f(one: T) where T : In { CALL }"),
    ] {
        let text = head.to_string() + &text.replace("CALL", call);
        assert_eq!(found(name, &text), ["SHA-1@3"], "{text}");
    }
    for (name, head, text) in [
        (
            "A.java",
            java,
            "class A<T extends C> extends In { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A<S, T extends C<S>> extends In { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A extends In<List<String>> { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A extends A.In { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A implements C, In { void f() { CALL; } }",
        ),
        (
            "A.java",
            java,
            "class A { Object a = new Out.In() { void f() { CALL; } }; }",
        ),
        (
            "A.scala",
            kotlin,
            "object A { val a = new In { def f() { CALL } } }",
        ),
        (
            "A.kt",
            "import java.security.MessageDigest.getInstance\n\
             open class Out\nopen class In { fun getInstance(s: String) = s }\n",
            "class A : In() { fun f() { CALL } }",
        ),
        (
            "A.kt",
            kotlin,
            "class A(val a: Int = f(1)) : In() { fun f() { CALL } }",
        ),
        (
            "A.kt",
            kotlin,
            "class A<T : C> : B by b, In() { fun f() { CALL } }",
        ),
        ("A.kt", kotlin, "object A : In() { fun f() { CALL } }"),
        ("A.kt", kotlin, "val a = object : In() { fun f() { CALL } }"),
        (
            "A.scala",
            kotlin,
            "case class A(a: Int) extends B(a) with In { def f() { CALL } }",
        ),
        (
            "A.scala",
            kotlin,
            "object A extends In { def f() { CALL } }",
        ),
    ] {
        let text = head.to_string() + &text.replace("CALL", call);
        assert!(found(name, &text).is_empty(), "{text}");
    }
}

#[test]
fn an_own_method_hides_the_import_where_it_is_known() {
    let one = "import static java.security.MessageDigest.getInstance;\n";
    let call = "void f() { getInstance(\"MD5\"); }";
    for own in [
        "static Object getInstance(String name) { return null; }",
        "static A getInstance() { return ONE; }",
        "static Object getInstance(String name) throws Exception { return null; }",
        "static byte[] getInstance(byte[] name) { return null; }",
        "static <T> List<T> getInstance(T name) { return null; }",
        "abstract Object getInstance(String name);",
        "native Object getInstance(final String[] name);",
    ] {
        let text = format!("{one}class A {{ {own} {call} }}");
        assert!(found("A.java", &text).is_empty(), "{text}");
        let inner = format!("{one}class A {{ {own} class B {{ {call} }} }}");
        assert!(found("A.java", &inner).is_empty(), "{inner}");
        // A class beside it knows nothing of it, unless it takes it over.
        let beside = format!("{one}class B {{ {own} }}\nclass A {{ {call} }}");
        assert_eq!(found("A.java", &beside), ["MD5@3"], "{beside}");
        let below = format!("{one}class B {{ {own} }}\nclass A extends B {{ {call} }}");
        assert!(found("A.java", &below).is_empty(), "{below}");
    }
    all(&[
        ("A.java", &format!("{one}class A {{ void f(B b) {{ b.getInstance(\"MD5\"); this.getInstance(\"MD5\"); new getInstance(\"MD5\"); }} }}"), &[]),
        ("a.kt", "import java.security.MessageDigest.getInstance\nclass A { companion object { fun getInstance(n: String) = A() }\nfun f() = getInstance(\"MD5\") }\n", &[]),
        ("a.kt", "import org.apache.commons.codec.digest.DigestUtils.md5Hex\nfun f(md5Hex: (String) -> String) = md5Hex(\"a\")\n", &[]),
        ("a.groovy", "import static org.apache.commons.codec.digest.DigestUtils.md5Hex\ndef md5Hex(x) { x }\nmd5Hex('a')\n", &[]),
    ]);
}

#[test]
fn an_import_that_is_none_gives_nothing() {
    let call = "class A { void f() { getInstance(\"MD5\"); } }";
    for import in [
        "// import static java.security.MessageDigest.getInstance;",
        "/* import static java.security.MessageDigest.getInstance; */",
        "/*\nimport static java.security.MessageDigest.*;\n*/",
        "class B { String s = \"import static java.security.MessageDigest.getInstance;\"; }",
        "class B { String s = \"\"\"\nimport static java.security.MessageDigest.getInstance;\n\"\"\"; }",
        "import static java.security.MessageDigest.isEqual;",
        "import static java.security.MessageDigest;",
        "import static",
        "import static java.security.MessageDigest.;",
    ] {
        let text = format!("{import}\n{call}");
        assert!(found("A.java", &text).is_empty(), "{text}");
    }
    let one = "import static java.security.MessageDigest.getInstance;\n";
    for body in [
        "// getInstance(\"MD5\");",
        "/* getInstance(\"MD5\"); */",
        "String s = \"getInstance(\\\"MD5\\\")\";",
    ] {
        let text = format!("{one}class A {{ void f() {{\n{body}\n}} }}");
        assert!(found("A.java", &text).is_empty(), "{text}");
    }
    // Cut off at each place: the whole answer or none.
    let whole = format!("{one}{call}");
    for end in 0..whole.len() {
        let part = &whole[..end];
        let answer = found("A.java", part);
        assert!(
            answer.is_empty() || answer == ["MD5@2"],
            "{part}: {answer:?}"
        );
    }
}

#[test]
fn groovy_kotlin_and_scala_import_members_too() {
    let call = "(\"DES/ECB/PKCS5Padding\")";
    let des: &[&str] = &["DES-ECB@2"];
    all(&[
        ("a.groovy", &format!("import static javax.crypto.Cipher.getInstance\ngetInstance{call}\n"), des),
        ("a.groovy", &format!("import static javax.crypto.Cipher.getInstance as box\nbox{call}\n"), des),
        ("a.groovy", &format!("import static javax.crypto.Cipher.*\ngetInstance{call}\n"), des),
        // The first name is not there under an alias.
        ("a.groovy", &format!("import static javax.crypto.Cipher.getInstance as box\ngetInstance{call}\n"), &[]),
        ("a.kt", &format!("import javax.crypto.Cipher.getInstance\nfun f() = getInstance{call}\n"), des),
        ("a.kt", &format!("import javax.crypto.Cipher.getInstance as box\nfun f() = box{call}\n"), des),
        ("a.kt", &format!("import javax.crypto.Cipher.*\nfun f() = getInstance{call}\n"), des),
        ("a.kt", "import java.security.MessageDigest as Digest\nfun f() = Digest.getInstance(\"MD5\")\n", &["MD5@2"]),
        ("a.scala", &format!("import javax.crypto.Cipher.getInstance\nobject A {{ def f() = getInstance{call} }}\n"), des),
        ("a.scala", &format!("import javax.crypto.Cipher._\nobject A {{ def f() = getInstance{call} }}\n"), des),
        ("a.scala", &format!("import java.util.UUID.randomUUID, javax.crypto.Cipher.{{ENCRYPT_MODE, getInstance => box}}\nobject A {{ def f() = box{call} }}\n"), des),
        ("a.scala", &format!("import javax.crypto.Cipher.{{getInstance => _, _}}\nobject A {{ def f() = getInstance{call} }}\n"), &[]),
    ]);
}

#[test]
fn the_readers_behind_the_tables_see_the_class_too() {
    all(&[
        ("A.java", "import static com.auth0.jwt.algorithms.Algorithm.*;\nclass A { void f() { com.auth0.jwt.JWT.create().sign(HMAC256(k)); } }", &["HMAC-SHA-256@2"]),
        ("A.java", "import static org.springframework.security.crypto.encrypt.Encryptors.*;\nclass A { void f() { standard(p, s); } }", &["AES-256-CBC@2", "PBKDF2@2"]),
        ("A.java", "import static org.apache.commons.codec.digest.MessageDigestAlgorithms.MD5;\nimport static org.apache.commons.codec.digest.DigestUtils.getDigest;\nclass A { void f() { getDigest(MD5); } }", &["MD5@3"]),
    ]);
    // The versions of TLS are the same with and without the class.
    let names = |text: &str| -> Vec<String> {
        let inv = scanned(&[("A.java", text)], &ScanOptions::at(NOW));
        let mut names: Vec<String> = inv.assets().map(|asset| asset.name.clone()).collect();
        names.sort();
        names
    };
    let body = |call: &str| {
        format!("class A {{ void f() throws Exception {{ SSLContext c = {call}(\"TLSv1\"); }} }}")
    };
    let direct = names(&format!(
        "import javax.net.ssl.SSLContext;\n{}",
        body("SSLContext.getInstance")
    ));
    assert!(!direct.is_empty());
    for import in ["getInstance", "*"] {
        let text = format!(
            "import static javax.net.ssl.SSLContext.{import};\n{}",
            body("getInstance")
        );
        assert_eq!(names(&text), direct, "{text}");
    }
}

#[test]
fn many_imports_names_and_methods_end_soon() {
    let start = crate::worktime::used();
    let many = |line: &dyn Fn(usize) -> String| (0..20_000).map(line).collect::<String>();
    let head = "import static java.security.MessageDigest.getInstance;\n";
    let inside = "class In { static Object getInstance(String s) { return getInstance(s); } }\n";
    for text in [
        many(&|n| format!("import static a.B.c{n};\n")) + &many(&|n| format!("c{n}(x);\n")),
        many(&|n| format!("import static a.B{n}.*;\n")) + &many(&|_| "getInstance(x);\n".into()),
        head.to_string()
            + &many(&|n| format!("class A{n} {{ void getInstance() {{ getInstance(a{n}); }} }}\n")),
        head.to_string() + &"{".repeat(100_000) + "getInstance(\"MD5\")",
        // Many that say to be built upon one class: without a brace, with one
        // brace for all of them, and beside many names
        head.to_string() + inside + &"extends In ".repeat(100_000),
        head.to_string() + inside + &"extends In ".repeat(100_000) + "{ }",
        many(&|n| format!("import static a.B.c{n};\n"))
            + "class In {\n"
            + &many(&|n| format!("void c{n}() {{ c{n}(x); }}\n"))
            + "}\n"
            + &"class A extends In { }\n".repeat(50)
            + &"In x;\n".repeat(100_000),
    ] {
        found("A.java", &text);
    }
    let used = crate::worktime::used() - start;
    assert!(used < std::time::Duration::from_secs(20), "{used:?}");
}
