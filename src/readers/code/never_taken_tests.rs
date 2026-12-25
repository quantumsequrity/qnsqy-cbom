//! Names that get constants of libraries, more than one too, and that nothing
//! takes: which of them are not reported, and which still are.

use std::time::{Duration, Instant};

use super::constants_tests::{all, said, OPEN};

/// Functions, each with two values for a variable of its own that nothing
/// takes.
#[test]
fn a_variable_of_a_function_that_is_only_set_is_not_reported() {
    let of_c = "#include <CommonCrypto/CommonCryptor.h>\nvoid f(int x) {\n    CCAlgorithm alg = kCCAlgorithmDES;\n    if (x) alg = kCCAlgorithmAES;\n}\n";
    all(&[
        ("a.c", of_c, &[]),
        ("a.m", of_c, &[]),
        ("a.cpp", of_c, &[]),
        ("a.h", of_c, &[]),
        (
            "a.swift",
            "import CommonCrypto\nfunc f(flag: Bool) {\n    var alg = CCAlgorithm(kCCAlgorithmDES)\n    if flag { alg = CCAlgorithm(kCCAlgorithmAES) }\n}\n",
            &[],
        ),
        (
            "a.cs",
            "class A {\n void F(bool old) {\n  uint alg = CALG_MD5;\n  if (old) alg = CALG_DES;\n }\n}\n",
            &[],
        ),
        (
            "a.pas",
            "procedure F(Old: Boolean);\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  if Old then ALG := CALG_DES;\nend;\n",
            &[],
        ),
        (
            "a.pas",
            "procedure F;\nbegin\n  var Alg: ALG_ID := CALG_MD5;\n  Alg := CALG_DES;\nend;\n",
            &[],
        ),
        // Declared without a value, in two branches, one behind the other.
        ("a.c", "void f(void) { ALG_ID alg; alg = CALG_MD5; }\n", &[]),
        (
            "a.c",
            "void f(int x) {\n ALG_ID one, alg;\n if (x) { alg = CALG_MD5; } else alg = CALG_DES;\n switch (x) { case 1: alg = (ALG_ID)\n  CALG_RC4; }\n}\n",
            &[],
        ),
        (
            "a.c",
            "void f(int x) {\n ALG_ID alg;\n#ifdef OLD\n alg = CALG_MD5;\n#else\n alg = CALG_SHA_256;\n#endif\n}\n",
            &[],
        ),
        (
            "a.swift",
            "func f(flag: Bool) {\n let alg: CCAlgorithm\n if flag {\n  alg = CCAlgorithm(kCCAlgorithmDES)\n } else {\n  alg = CCAlgorithm(kCCAlgorithmAES)\n }\n}\n",
            &[],
        ),
        (
            "a.cs",
            "class A {\n void F(bool old) {\n  uint alg;\n#if OLD\n  alg = CALG_MD5;\n#else\n  alg = CALG_DES;\n#endif\n }\n}\n",
            &[],
        ),
        // The use is commented out.
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n alg = CALG_DES;\n // CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &[],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  { CryptCreateHash(P, Alg, 0, 0, H); }\nend;\n",
            &[],
        ),
    ]);
}

#[test]
fn a_variable_with_two_values_that_is_used_is_reported_with_both() {
    let of_c = |use_of_it: &str| {
        format!("ALG_ID f(int x, struct s *ctx) {{\n ALG_ID alg = CALG_MD5;\n if (x) alg = CALG_DES;\n {use_of_it}\n}}\n")
    };
    for (use_of_it, open) in [
        ("CryptCreateHash(p, alg, 0, 0, &h);", true),
        ("return alg;", false),
        ("our_own(&alg);", false),
        ("ctx->alg = alg;", false),
        ("ALG_ID *there = &alg;", false),
        ("ALG_ID other = alg;", false),
        ("alg = x ? alg : 0;", false),
        ("alg |= 1;", false),
        ("alg = alg + 1;", false),
        ("x = alg = 0;", false),
        ("if ((alg = 0)) x = 1;", false),
        ("x = ({ alg = 0; });", false),
        ("int all[] = { x * 2, alg, 3 };", false),
        ("RETURN alg;", false),
        ("co_return alg;", false),
        ("run([&] { our_own(alg); });", false),
        ("run([alg] { });", false),
        ("run(^{ our_own(alg); });", false),
        ("asm(\"\" : : \"r\"(alg));", false),
    ] {
        let text = of_c(use_of_it);
        let mut want = vec!["MD5@2 set".to_string(), "DES@3 set".to_string()];
        if open {
            want.push(format!("{OPEN}@4"));
        }
        assert_eq!(said("a.cpp", &text), want, "{text}");
    }
    all(&[
        // What is given to these goes to another place.
        (
            "a.cpp",
            "void f(struct s *ctx) {\n ALG_ID &alg = ctx->alg;\n alg = CALG_MD5;\n}\n",
            &["MD5@3 set"],
        ),
        (
            "a.c",
            "void f(ALG_ID *alg) {\n *alg = CALG_MD5;\n}\n",
            &["MD5@2 set"],
        ),
        (
            "a.c",
            "void f(void) {\n extern ALG_ID alg;\n alg = CALG_MD5;\n}\n",
            &["MD5@3 set"],
        ),
        (
            "a.cs",
            "class A {\n void F(S s, out uint two) {\n  ref uint alg = ref s.Alg;\n  alg = CALG_MD5;\n  two = CALG_DES;\n }\n}\n",
            &["MD5@4 set", "DES@5 set"],
        ),
        (
            "a.cs",
            "class A {\n S F() {\n  uint Alg = CALG_DES;\n  return new S { Alg = CALG_MD5 };\n }\n}\n",
            &["DES@3 set", "MD5@4 set"],
        ),
        (
            "a.cs",
            "class A {\n void F() {\n  uint alg = CALG_MD5;\n  alg = CALG_DES;\n  Log($\"with {alg}\");\n }\n}\n",
            &["MD5@3 set", "DES@4 set"],
        ),
        // A macro of the file takes it.
        (
            "a.c",
            "#define HASH() CryptCreateHash(p, alg, 0, 0, &h)\nvoid f(void) {\n ALG_ID alg = CALG_MD5;\n alg = CALG_DES;\n HASH();\n}\n",
            &["MD5@3 set", "DES@4 set"],
        ),
        // Cut off in front of what may use it.
        (
            "a.c",
            "void f(int x) {\n ALG_ID alg = CALG_MD5;\n if (x) alg = CALG_DES;\n",
            &["MD5@2 set", "DES@3 set"],
        ),
    ]);
}

#[test]
fn a_variable_of_swift_with_two_values_that_is_used_is_reported_with_both() {
    for use_of_it in [
        "our_own(alg)",
        "our_own(&alg)",
        "return alg",
        "self.alg = alg",
        "alg = alg + 1",
        "alg += 1",
        "run { our_own(alg) }",
        "run { [alg] in }",
        "print(\"with \\(alg)\")",
        "if let alg { our_own() }",
    ] {
        let text = format!("func f(flag: Bool) {{\n var alg = CCAlgorithm(kCCAlgorithmDES)\n if flag {{ alg = CCAlgorithm(kCCAlgorithmAES) }}\n {use_of_it}\n}}\n");
        assert_eq!(said("a.swift", &text), ["DES@2 set", "AES@3 set"], "{text}");
    }
    all(&[
        // Code runs when it is set.
        (
            "a.swift",
            "func f() {\n var alg = CCAlgorithm(kCCAlgorithmDES) {\n  willSet { our_own(newValue) }\n }\n alg = CCAlgorithm(kCCAlgorithmAES)\n}\n",
            &["AES@5 set"],
        ),
        (
            "a.swift",
            "func f(flag: Bool) {\n var alg = CCAlgorithm(kCCAlgorithmDES)\n if flag { alg = CCAlgorithm(kCCAlgorithmAES)\n",
            &["DES@2 set", "AES@3 set"],
        ),
        // It gets its value from outside.
        (
            "a.swift",
            "func f(alg: inout CCAlgorithm) {\n alg = CCAlgorithm(kCCAlgorithmDES)\n}\n",
            &["DES@2 set"],
        ),
    ]);
}

#[test]
fn a_variable_of_pascal_that_is_used_is_reported() {
    for use_of_it in [
        "OurOwn(alg)",
        "Result := Alg",
        "Self.Alg := Alg",
        "Alg := Alg + 1",
        "There := @Alg",
        "for Alg := 1 to 2 do Run",
        "Run(procedure begin OurOwn(Alg) end)",
        "with List do Alg := 1",
    ] {
        let text = format!("function F: ALG_ID;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  Alg := CALG_DES;\n  {use_of_it};\nend;\n");
        assert_eq!(said("a.pas", &text), ["MD5@4 set", "DES@5 set"], "{text}");
    }
    all(&[
        (
            "a.pas",
            "procedure F(var Alg: ALG_ID; out Two: ALG_ID);\nbegin\n  Alg := CALG_MD5;\n  Two := CALG_DES;\nend;\n",
            &["MD5@3 set", "DES@4 set"],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID absolute Other;\nbegin\n  Alg := CALG_MD5;\nend;\n",
            &["MD5@4 set"],
        ),
        // A procedure inside of it takes it.
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\n  procedure G;\n  begin\n    OurOwn(Alg);\n  end;\nbegin\n  Alg := CALG_MD5;\n  G;\nend;\n",
            &["MD5@8 set"],
        ),
        // Cut off.
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  if Old then begin Alg := CALG_DES; end;\n",
            &["MD5@4 set", "DES@5 set"],
        ),
        // A field of a class, and a variable that other files know.
        (
            "a.pas",
            "unit U;\ninterface\ntype T = class\n  Alg: ALG_ID;\n  procedure F;\nend;\nvar Other: ALG_ID;\nimplementation\nprocedure T.F;\nbegin\n  Alg := CALG_MD5;\n  Other := CALG_DES;\nend;\nend.\n",
            &["MD5@11 set", "DES@12 set"],
        ),
    ]);
}

/// The same name in two functions is two variables.
#[test]
fn a_name_of_another_function_is_another_variable() {
    all(&[
        (
            "a.c",
            "void f(int x) {\n ALG_ID alg = CALG_MD5;\n if (x) alg = CALG_RC4;\n}\nvoid g(void) {\n ALG_ID alg = CALG_DES;\n our_own(alg);\n}\n",
            &["DES@6 set"],
        ),
        (
            "a.c",
            "void f(ALG_ID alg) { our_own(alg); }\nvoid g(struct s *ctx) {\n ALG_ID alg = CALG_MD5;\n our_own(ctx->alg);\n}\n",
            &[],
        ),
        (
            "a.swift",
            "func f() {\n var alg = CCAlgorithm(kCCAlgorithmDES)\n alg = CCAlgorithm(kCCAlgorithmRC4)\n}\nfunc g() {\n let alg = CCAlgorithm(kCCAlgorithmAES)\n our_own(alg)\n}\n",
            &["AES@6 set"],
        ),
        (
            "a.cs",
            "class A {\n void F() { uint alg = CALG_MD5; alg = CALG_RC4; }\n void G() {\n  uint alg = CALG_DES;\n  OurOwn(alg);\n }\n}\n",
            &["DES@4 set"],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\nend;\nprocedure G;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_DES;\n  OurOwn(Alg);\nend;\n",
            &["DES@9 set"],
        ),
        // The one inside is used, the one around it is not: both are kept.
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n {\n  ALG_ID alg = CALG_DES;\n  our_own(alg);\n }\n}\n",
            &["MD5@2 set", "DES@4 set"],
        ),
        // The one inside is not used, the one around it is.
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n {\n  ALG_ID alg = CALG_DES;\n  alg = CALG_RC4;\n }\n our_own(alg);\n}\n",
            &["MD5@2 set"],
        ),
    ]);
}

#[test]
fn a_name_of_a_file_that_is_only_set_is_reported_where_others_see_it() {
    let of_c = "ALG_ID alg = CALG_MD5;\nvoid f(void) { alg = CALG_DES; }\n";
    let own = format!("static {of_c}");
    all(&[
        ("a.c", &own, &[]),
        ("a.h", &own, &["MD5@1 set", "DES@2 set"]),
        ("a.c", of_c, &["MD5@1 set", "DES@2 set"]),
        (
            "a.c",
            &format!("{own}ALG_ID g(void) {{ return alg; }}\n"),
            &["MD5@1 set", "DES@2 set"],
        ),
        (
            "a.cpp",
            &format!("namespace {{\n{of_c}}}\n"),
            &[],
        ),
        (
            "a.cpp",
            "class K {\n static ALG_ID alg;\n void f() { alg = CALG_DES; }\n};\n",
            &["DES@3 set"],
        ),
        (
            "a.swift",
            "class A {\n private var alg = CCAlgorithm(kCCAlgorithmDES)\n func f() { alg = CCAlgorithm(kCCAlgorithmRC4) }\n}\n",
            &[],
        ),
        (
            "a.swift",
            "class A {\n var alg = CCAlgorithm(kCCAlgorithmDES)\n func f() { alg = CCAlgorithm(kCCAlgorithmRC4) }\n}\n",
            &["DES@2 set", "RC4@3 set"],
        ),
        // Only this file sets it, and others read it.
        (
            "a.swift",
            "class A {\n private(set) var alg = CCAlgorithm(kCCAlgorithmDES)\n func f() { alg = CCAlgorithm(kCCAlgorithmRC4) }\n}\n",
            &["DES@2 set", "RC4@3 set"],
        ),
        (
            "a.swift",
            "class A {\n private(set) var alg = CCAlgorithm(kCCAlgorithmDES)\n}\n",
            &["DES@2 set"],
        ),
        (
            "a.cs",
            "class A {\n private uint alg = CALG_MD5;\n void F() { alg = CALG_DES; }\n}\n",
            &[],
        ),
        (
            "a.cs",
            "class A {\n private protected uint alg = CALG_MD5;\n void F() { alg = CALG_DES; }\n}\n",
            &["MD5@2 set", "DES@3 set"],
        ),
        (
            "a.cs",
            "class A {\n private uint alg = CALG_MD5;\n void F() { alg = CALG_DES; }\n uint G() { return this.alg; }\n}\n",
            &["MD5@2 set", "DES@3 set"],
        ),
        (
            "a.pas",
            "unit U;\ninterface\nimplementation\nvar Alg: ALG_ID;\nprocedure F;\nbegin\n  Alg := CALG_MD5;\n  Alg := CALG_DES;\nend;\nend.\n",
            &[],
        ),
        (
            "a.dpr",
            "program P;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  Alg := CALG_DES;\nend.\n",
            &[],
        ),
        // Cut off behind the procedure.
        (
            "a.pas",
            "unit U;\ninterface\nimplementation\nvar Alg: ALG_ID;\nprocedure F;\nbegin\n  Alg := CALG_MD5;\nend;\n",
            &["MD5@7 set"],
        ),
    ]);
}

/// A field that a method sets is no variable of a function, however the head
/// of its type is written.
#[test]
fn a_field_of_a_type_with_an_unusual_head_is_kept() {
    for head in [
        "struct __attribute__((packed)) K",
        "class [[nodiscard]] K",
        "struct alignas(8) K",
        "class EXPORT(x) K final : public B<int>",
        "template <class T> struct K<T*>",
        "union K",
        "inline namespace v1",
        "namespace a::inline b",
        "extern \"C++\"",
        "MODULE_BEGIN",
        "@implementation K",
    ] {
        let text = format!("{head} {{\n ALG_ID alg;\n void f() {{ alg = CALG_MD5; }}\n}};\nvoid g(K *k) {{ our_own(k->alg); }}\n");
        assert_eq!(said("a.mm", &text), ["MD5@3 set"], "{text}");
    }
    for head in ["actor K", "extension K where T: P", "public final class K"] {
        let text = format!("{head} {{\n var alg: CCAlgorithm\n func f() {{ alg = CCAlgorithm(kCCAlgorithmDES) }}\n}}\n");
        assert_eq!(said("a.swift", &text), ["DES@3 set"], "{text}");
    }
    for head in [
        "record struct K(int X)",
        "file class K<T>",
        "class K(int x) : B(x)",
    ] {
        let text = format!("{head} {{\n internal uint alg;\n void F() {{ alg = CALG_MD5; }}\n}}\n");
        assert_eq!(said("a.cs", &text), ["MD5@3 set"], "{text}");
    }
    // Functions that give back a `struct`, or belong to an object.
    for head in [
        "static struct one *f(void)",
        "- (void)f",
        "K::K() : one(1)",
        "auto f() const -> int",
    ] {
        let text =
            format!("{head} {{\n ALG_ID alg = CALG_MD5;\n if (x) {{ alg = CALG_DES; }}\n}}\n");
        assert_eq!(said("a.mm", &text), [""; 0], "{text}");
    }
    let of_a_class = "class K {\n class func f() {\n  var alg = CCAlgorithm(kCCAlgorithmDES)\n  alg = CCAlgorithm(kCCAlgorithmRC4)\n }\n}\n";
    assert_eq!(said("a.swift", of_a_class), [""; 0]);
}

#[test]
fn many_names_and_values_end_soon() {
    let functions =
        |open: &str, close: &str, one: &str| format!("{open}{}{close}", one.repeat(1_500));
    let began = Instant::now();
    for (name, text) in [
        ("a.c", functions("void f(void) { ALG_ID alg;\n", "}\n", "alg = CALG_MD5;\n")),
        ("a.c", functions("", "", "void f(void) { ALG_ID alg = CALG_MD5; alg = CALG_DES; }\n")),
        ("a.c", functions("static ALG_ID alg;\n", "", "void f(void) { alg = CALG_DES; }\n")),
        ("a.c", functions("", "", "void f(void) { ALG_ID alg; { alg = CALG_DES;\n")),
        ("a.c", functions("", "", "#define X alg = CALG_DES\n")),
        ("a.cs", functions("class A {\n", "}\n", "void F() { uint alg = CALG_MD5; alg = CALG_DES; }\n")),
        ("a.swift", functions("", "", "func f() { var alg = CCAlgorithm(kCCAlgorithmDES); alg = CCAlgorithm(kCCAlgorithmAES) }\n")),
        ("a.pas", functions("", "", "procedure F; var Alg: ALG_ID; begin Alg := CALG_MD5; end;\n")),
        ("a.pas", functions("", "", "procedure F; var Alg: ALG_ID;\n")),
        ("a.pas", functions("procedure F; var Alg: ALG_ID; begin\n", "end;\n", "Alg := CALG_MD5;\n")),
    ] {
        said(name, &text);
    }
    assert!(
        began.elapsed() < Duration::from_secs(90),
        "{:?}",
        began.elapsed()
    );
}

/// One of the parts of a condition is compiled: where they do not close what
/// they open, the end of the function cannot be told.
#[test]
fn a_block_that_a_condition_of_the_compiler_ends_is_open() {
    let of_c = |first: &str, second: &str| {
        format!("void f(int x) {{\n ALG_ID alg = CALG_MD5;\n if (x) {{\n#ifdef A\n {first}\n#else\n {second}\n#endif\n our_own(alg);\n}}\n")
    };
    all(&[
        (
            "a.c",
            &of_c("alg = CALG_DES; }", "alg = CALG_RC4; }"),
            &["MD5@2 set", "DES@5 set", "RC4@7 set"],
        ),
        (
            "a.c",
            &of_c("}", "x = 1; }"),
            &["MD5@2 set"],
        ),
        // Each part is whole: nothing uses the name.
        (
            "a.c",
            "void f(int x) {\n ALG_ID alg = CALG_MD5;\n#ifdef A\n if (x) { alg = CALG_DES; }\n#else\n { alg = CALG_RC4; }\n#endif\n}\n",
            &[],
        ),
        // A condition stands inside of a part that is whole.
        (
            "a.c",
            "void f(int x) {\n ALG_ID alg = CALG_MD5;\n#ifdef A\n if (x) {\n#ifdef B\n  alg = CALG_DES;\n#endif\n }\n#else\n x = 1;\n#endif\n}\n",
            &[],
        ),
        // It stands in another function, and around the functions.
        (
            "a.c",
            "#ifdef __cplusplus\nextern \"C\" {\n#endif\nvoid g(int x) {\n if (x) {\n#ifdef A\n }\n#else\n x = 1; }\n#endif\n}\nvoid f(int x) {\n ALG_ID alg = CALG_MD5;\n if (x) alg = CALG_DES;\n}\n#ifdef __cplusplus\n}\n#endif\n",
            &[],
        ),
        (
            "a.cs",
            "class A {\n void F(bool x) {\n  uint alg = CALG_MD5;\n  if (x) {\n#if OLD\n  }\n#else\n  alg = CALG_DES; }\n#endif\n  OurOwn(alg);\n }\n}\n",
            &["MD5@3 set", "DES@8 set"],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  if X then begin\n  {$IFDEF A}\n  Alg := CALG_MD5; end;\n  (*$else*)\n  Alg := CALG_DES; end;\n  {$ENDIF}\n  OurOwn(Alg);\nend;\n",
            &["MD5@6 set", "DES@8 set"],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  {$IFDEF A}\n  Alg := CALG_MD5;\n  {$ELSE}\n  begin Alg := CALG_DES; end;\n  {$ENDIF}\nend;\n",
            &[],
        ),
    ]);
}

#[test]
fn a_file_that_is_taken_in_behind_a_name_can_use_it() {
    all(&[
        (
            "a.c",
            "static ALG_ID alg = CALG_MD5;\n#include \"use.inc\"\n",
            &["MD5@1 set"],
        ),
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n alg = CALG_DES;\n# include \"body.inc\"\n}\n",
            &["MD5@2 set", "DES@3 set"],
        ),
        (
            "a.c",
            "#include <wincrypt.h>\nstatic ALG_ID one = CALG_MD5;\nvoid f(void) { ALG_ID alg = CALG_DES; }\n// #include \"use.inc\"\n",
            &[],
        ),
        // Behind the end of the function the name does not count.
        (
            "a.c",
            "void f(void) { ALG_ID alg = CALG_DES; }\n#include \"use.inc\"\n",
            &[],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  {$I body.inc}\nend;\n",
            &["MD5@4 set"],
        ),
        (
            "a.pas",
            "unit U;\ninterface\nimplementation\nvar Alg: ALG_ID;\nprocedure F;\nbegin\n  Alg := CALG_MD5;\nend;\n{$INCLUDE more.inc}\nend.\n",
            &["MD5@7 set"],
        ),
        // Switches, a text, a comment and a string.
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  {$I+} {$I-} {$I %DATE%} { $I one.inc } // {$I two.inc}\n  Log('{$I three.inc}');\nend;\n",
            &[],
        ),
    ]);
}

#[test]
fn a_static_name_of_a_file_that_is_cut_off_in_a_block_is_reported() {
    all(&[
        (
            "a.c",
            "static ALG_ID alg = CALG_MD5;\nvoid s(void) { alg = CALG_DES; }\nvoid g(int x) {\n if (",
            &["MD5@1 set", "DES@2 set"],
        ),
        (
            "a.c",
            "static const ALG_ID alg = CALG_MD5;\nvoid g(int x) {\n if (x) x = 1;\n",
            &["MD5@1 set"],
        ),
        (
            "a.swift",
            "private let alg = CCAlgorithm(kCCAlgorithmDES)\nfunc g() {\n",
            &["DES@1 set"],
        ),
        (
            "a.cs",
            "class A {\n private uint alg = CALG_MD5;\n void G() {\n",
            &["MD5@2 set"],
        ),
    ]);
}

#[test]
fn a_macro_that_puts_a_name_together_can_use_it() {
    let one = "static const ALG_ID alg_md5 = CALG_MD5;\n";
    for (define, reported) in [
        ("#define E(n) { #n, alg_##n }", true),
        ("#define E(n) use(n##_md5)", true),
        ("#define CAT(a, b) a ## b", true),
        ("#define E(n) { #n, key_##n }", false),
        ("#define E(n) use(n##_sha1)", false),
        ("#define LOG(f, ...) printf(f, ##__VA_ARGS__)", false),
        ("// #define E(n) alg_##n", false),
    ] {
        let want: &[&str] = if reported { &["MD5@1 set"] } else { &[] };
        assert_eq!(said("a.c", &format!("{one}{define}\n")), want, "{define}");
    }
}

/// Values that are put into a text.
#[test]
fn a_name_in_a_text_is_a_use() {
    let of_cs = |text: &str| {
        said(
            "a.cs",
            &format!("class A {{\n void F() {{\n  uint alg = CALG_MD5;\n  alg = CALG_DES;\n  Log({text});\n }}\n}}\n"),
        )
    };
    for used in [
        "$$\"\"\"with {{alg}}\"\"\"",
        "$$\"\"\"{ \"id\": {{{alg}}} }\"\"\"",
        "$$$\"\"\"{{ {{{alg}}} }}\"\"\"",
        "$\"\"\"\n  with {\n   alg\n  }\n  \"\"\"",
        "$\"with {\n   alg}\"",
        "@$\"with {alg:x}\"",
        "nameof(alg)",
        "@alg",
    ] {
        assert_eq!(of_cs(used), ["MD5@3 set", "DES@4 set"], "{used}");
    }
    for only_named in [
        "$$\"\"\"with {alg}\"\"\"",
        "$$$\"\"\"with {{alg}}\"\"\"",
        "$\"with {{alg}}\"",
        "\"with {alg}\"",
        "\"\"\"with {alg}\"\"\"",
    ] {
        assert_eq!(of_cs(only_named), [""; 0], "{only_named}");
    }
    let of_swift = "func f() {\n var alg = CCAlgorithm(kCCAlgorithmDES)\n alg = CCAlgorithm(kCCAlgorithmRC4)\n print(\"\"\"\n with \\(\n  alg\n )\n \"\"\")\n}\n";
    assert_eq!(said("a.swift", of_swift), ["DES@2 set", "RC4@3 set"]);
    // The lines behind a value over several lines are counted.
    let behind = "class A {\n void F() {\n  Log($\"{\n x}\");\n  OurOwn(CALG_MD5);\n }\n}\n";
    assert_eq!(said("a.cs", behind), ["MD5@5"]);
    // As are those of the values behind it in the same text.
    let same = "class A {\n void F() {\n  Log($\"{\n x} {MD5.Create()}\");\n }\n}\n";
    assert_eq!(said("a.cs", same), ["MD5@4"]);
    let one_line = "class A {\n void F() {\n  Log($\"{x} {MD5.Create()}\");\n }\n}\n";
    assert_eq!(said("a.cs", one_line), ["MD5@3"]);
}

/// Ways to write a declaration that has a sign in front of its `=`.
#[test]
fn a_declaration_with_a_sign_behind_its_name_is_seen() {
    all(&[
        (
            "a.swift",
            "func f() {\n let `alg` = CCAlgorithm(kCCAlgorithmDES)\n our_own(`alg`)\n}\n",
            &["DES@2 set"],
        ),
        (
            "a.cs",
            "class A {\n uint Alg { get; set; } = CALG_MD5;\n uint G() { return Alg; }\n}\n",
            &["MD5@2 set"],
        ),
        (
            "a.c",
            "void f(void) {\n ALG_ID alg __attribute__((unused)) = CALG_MD5;\n our_own(alg);\n}\n",
            &["MD5@2 set"],
        ),
        ("a.c", "int f(void) { return g() == CALG_MD5; }\n", &[]),
    ]);
}

#[test]
fn a_constant_of_pascal_is_reported_where_something_can_use_it() {
    all(&[
        (
            "a.pas",
            "procedure F;\nconst kOld = CALG_MD5;\n  kMore: ALG_ID = CALG_DES;\nbegin\n  OurOwn(KOLD, kmore);\nend;\n",
            &["MD5@2 set", "DES@3 set"],
        ),
        (
            "a.pas",
            "procedure F;\nconst kOld = CALG_MD5;\n  kMore: ALG_ID = CALG_DES;\nbegin\n  Log('kOld'); // kMore\nend;\n",
            &[],
        ),
        // The call is reported, and not the constant.
        (
            "a.pas",
            "const kOld = CALG_MD5;\nprocedure F;\nbegin\n  CryptCreateHash(P, kOld, 0, 0, H);\nend;\n",
            &["MD5@4"],
        ),
        (
            "a.pas",
            "unit U;\ninterface\nconst kOld = CALG_MD5;\nvar Alg: ALG_ID = CALG_DES;\nimplementation\nconst kOwn = CALG_RC4;\nvar Own: ALG_ID = CALG_RC2;\nend.\n",
            &["MD5@3 set", "DES@4 set"],
        ),
        (
            "a.pas",
            "unit U;\ninterface\nimplementation\nvar Alg: ALG_ID = CALG_MD5;\ninitialization\n  OurOwn(alg);\nend.\n",
            &["MD5@4 set"],
        ),
        // Compared.
        (
            "a.pas",
            "procedure F(X: ALG_ID);\nvar B: Boolean;\nbegin\n  B := X = CALG_MD5;\n  if X = CALG_DES then Run;\nend;\n",
            &[],
        ),
    ]);
}
