use super::tests::finds;
use super::Language::{self, Elixir, Erlang, Tcl, R};

const OPEN: &str = "Unknown (chosen at run time)";

/// Each program with what is found in it: `MD5@2`, and `?@2` for a call whose
/// algorithm is chosen at run time. With both ends of lines.
fn all(language: Language, head: &str, samples: &[(&str, &[&str])]) {
    let mut wrong = Vec::new();
    for (text, wanted) in samples {
        let wanted: Vec<String> = wanted.iter().map(|one| one.replace('?', OPEN)).collect();
        let text = format!("{head}{text}");
        for text in [text.clone(), text.replace('\n', "\r\n")] {
            let found = finds(language, &text);
            if found != wanted {
                wrong.push(format!("{text:?}: {found:?}, and not {wanted:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_name_of_r_is_followed_from_every_kind_of_assignment() {
    all(
        R,
        "library(digest); library(openssl)\n",
        &[
            ("alg <- \"md5\"\ndigest(x, algo = alg)", &["MD5@3"]),
            ("alg<-'md5'\ndigest(x, algo=alg)", &["MD5@3"]),
            ("alg = \"sha1\"\ndigest(x, algo = alg)", &["SHA-1@3"]),
            ("alg <<- \"sha1\"\ndigest(x, algo = alg)", &["SHA-1@3"]),
            ("\"md5\" -> alg\ndigest(x, algo = alg)", &["MD5@3"]),
            ("\"md5\"->>alg\ndigest(x, algo = alg)", &["MD5@3"]),
            ("old <<- \"crc32\"\ndigest(x, algo = old)", &[]),
            (
                "alg <-\n  # the old one\n  \"md5\"\ndigest(\n  x,\n  algo = alg\n)",
                &["MD5@5"],
            ),
            (
                "a <- b <- \"md5\"\ndigest(x, algo = a)\ndigest(x, algo = b)",
                &["MD5@3", "MD5@4"],
            ),
            (
                "\"md5\" -> a -> b\ndigest(x, algo = a)\ndigest(x, algo = b)",
                &["MD5@3", "MD5@4"],
            ),
            ("a <- \"md5\"\nb <- a\ndigest(x, algo = b)", &["MD5@4"]),
            ("`alg` <- \"md5\"\ndigest(x, algo = alg)", &["MD5@3"]),
            (
                "my.alg <- \"md5\"; f <- function(x) digest(x, algo = my.alg)",
                &["MD5@2"],
            ),
            (
                "f <- function(x) digest(x, algo = alg)\nalg <- \"md5\"",
                &["MD5@2"],
            ),
            ("bits <- 1024\nrsa_keygen(bits = bits)", &["RSA-1024@3"]),
            ("size <- 1024L\nrsa_keygen(size)", &["RSA-1024@3"]),
            ("m <- \"ECB\"\ndigest::AES(k, mode = m)", &["AES-ECB@3"]),
            (
                "h <- sha1\nsignature_create(d, hash = h, key = k)",
                &["SHA-1@3"],
            ),
            (
                "alg <- \"md5\"\nif (alg == \"sha1\") y <- 2\ndigest(x, algo = alg)",
                &["MD5@4"],
            ),
            (
                "alg <- \"md5\"\nalg <- \"md5\"\ndigest(x, algo = alg)",
                &["MD5@4"],
            ),
        ],
    );
    // The package is not named: the algorithm says what it is.
    all(
        R,
        "",
        &[("alg <- \"md5\"\ndigest(x, algo = alg)", &["MD5@2"])],
    );
}

#[test]
fn a_name_of_r_with_another_value_stays_open() {
    all(
        R,
        "library(digest); library(openssl)\n",
        &[
            (
                "alg <- \"md5\"\nalg <- \"sha256\"\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg = \"md5\"\nalg <- \"sha256\"\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\n\"sha1\" -> alg\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\nf <- function() alg <<- \"sha1\"\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "if (old) alg <- \"md5\" else alg <- \"sha1\"\ndigest(x, algo = alg)",
                &["?@3"],
            ),
            (
                "alg <- if (old) \"md5\" else \"sha1\"\ndigest(x, algo = alg)",
                &["?@3"],
            ),
            (
                "alg <- c(\"md5\", \"sha1\")\ndigest(x, algo = alg)",
                &["?@3"],
            ),
            (
                "alg <- \"MD5\" |> tolower()\ndigest(x, algo = alg)",
                &["?@3"],
            ),
            (
                "alg <- \"md5\"\nalg[1] <- \"sha1\"\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\nsubstr(alg, 1, 3) <- \"sha\"\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\nassign(\"alg\", \"sha1\")\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\nalg %<>% toupper()\ndigest(x, algo = alg)",
                &["?@4"],
            ),
            (
                "alg <- \"md5\"\nfor (alg in kinds) digest(x, algo = alg)",
                &["?@3"],
            ),
            ("digest(x, algo = alg)\nalg <- \"md5\"", &["?@2"]),
            ("# alg <- \"md5\"\ndigest(x, algo = alg)", &["?@3"]),
            (
                "if (FALSE) {\nalg <- \"md5\"\n}\ndigest(x, algo = alg)",
                &["?@5"],
            ),
            ("if (FALSE) alg <- \"md5\"\ndigest(x, algo = alg)", &["?@3"]),
            (
                "alg <- \"sha256\"\nif (FALSE) alg <- \"md5\"\ndigest(x, algo = alg)",
                &["SHA-256@4"],
            ),
            (
                "alg <- \"md5\"\nwith(settings, digest(x, algo = alg))",
                &["?@3"],
            ),
            (
                "alg <- \"md5\"\nmutate(d, alg = kind, h = digest(x, algo = alg))",
                &["?@3"],
            ),
            (
                "alg <- \"md5\"\nmutate(d, h = digest(x, algo = alg))",
                &["MD5@3"],
            ),
            ("bits <- 1024\nbits <- 4096\nrsa_keygen(bits)", &["RSA@4"]),
            ("alg <-", &[]),
            ("alg <- \"md5", &[]),
            (
                "alg <- \"md5\"\nsettings$alg <- \"sha1\"\ndigest(x, algo = alg)",
                &["MD5@4"],
            ),
        ],
    );
}

#[test]
fn arguments_and_comparisons_of_r_give_no_variable_a_value() {
    all(
        R,
        "library(digest); library(openssl)\n",
        &[
            ("f(alg = \"md5\")\ndigest(x, algo = alg)", &["?@3"]),
            ("alg <- \"md5\"\nf(alg = \"sha1\")\ndigest(x, algo = alg)", &["MD5@4"]),
            ("algo <- \"md5\"\ndigest(x, algo = algo)", &["MD5@3"]),
            ("bits < -1024\nrsa_keygen(bits)", &["RSA@3"]),
            ("bits <- 1024\nbits < -1\nrsa_keygen(bits)", &["RSA-1024@4"]),
            ("bits<-1024\nrsa_keygen(bits)", &["RSA-1024@3"]),
            ("alg == \"md5\"\ndigest(x, algo = alg)", &["?@3"]),
            ("alg <- \"md5\"\nf <- function(alg) {\ndigest(x, algo = alg)\n}\ndigest(x, algo = alg)", &["?@4", "MD5@6"]),
            ("f <- function(alg = \"md5\") digest(x, algo = alg)", &["?@2"]),
            ("alg <- \"md5\"\ng <- lapply(kinds, \\(alg) digest(x, algo = alg))", &["?@3"]),
            ("f <- function() {\nalg <- \"md5\"\ndigest(x, algo = alg)\n}\ng <- function() {\nalg <- \"sha1\"\ndigest(x, algo = alg)\n}", &["MD5@4", "SHA-1@8"]),
            ("f <- function() {\nalg <- \"md5\"\n}\ng <- function() digest(x, algo = alg)", &["?@5"]),
            ("h <- function(x, a) {\nk <- \"md5\"\ndigest(x, algo = k)", &["MD5@4"]),
        ],
    );
}

#[test]
fn a_variable_of_tcl_is_followed_to_the_option() {
    all(
        Tcl,
        "",
        &[
            ("set mode ecb\naes::aes -mode $mode -key $k $d", &["AES-ECB@2"]),
            ("set mode ecb\naes::aes -mode ${mode} -key $k $d", &["AES-ECB@2"]),
            ("set mode \"ecb\"; aes::aes -mode $mode $d", &["AES-ECB@1"]),
            ("set mode {ecb}\nset h [aes::aes -mode $mode $d]", &["AES-ECB@2"]),
            ("aes::aes -mode {ecb} $d\naes::aes -mode \"ecb\" $d", &["AES-ECB@1", "AES-ECB@2"]),
            ("set mode ecb\nblowfish::Init $mode $k $iv", &["Blowfish-ECB@2"]),
            ("set a ecb\nset b $a\naes::aes -mode $b $d", &["AES-ECB@3"]),
            ("set mode ecb\nputs [set mode]\naes::aes \\\n -mode $mode $d", &["AES-ECB@3"]),
            ("set mode ecb\nproc f {d} {\nglobal mode\naes::aes -mode $mode $d\n}", &["AES-ECB@4"]),
            ("set mode ecb\nproc f {d} {\naes::aes -mode $::mode $d\n}", &["AES-ECB@3"]),
            ("namespace eval n {\nvariable mode ecb\nproc f {d} {\nvariable mode\naes::aes -mode $mode $d\n}\n}", &["AES-ECB@5"]),
            ("set mode ecb\nset mode ecb\naes::aes -mode $mode $d", &["AES-ECB@3"]),
            ("set mode cbc\nif {0} {\nset mode ecb\n}\naes::aes -mode $mode $d", &["AES-CBC@5"]),
            // Nothing is said of a mode that the file does not settle.
            ("set mode ecb\nset mode cbc\naes::aes -mode $mode $d", &["AES@3"]),
            ("if {0} {\nset mode ecb\n}\naes::aes -mode $mode $d", &["AES@4"]),
            ("# set mode ecb\naes::aes -mode $mode $d", &["AES@2"]),
            ("set mode\naes::aes -mode $mode $d", &["AES@2"]),
            ("aes::aes -mode $mode $d\nset mode ecb", &["AES@1"]),
            ("set mode ecb\nset mode [lindex $argv 0]\naes::aes -mode $mode $d", &["AES@3"]),
            ("set mode ecb\nforeach mode {cbc ecb} { aes::aes -mode $mode $d }", &["AES@2"]),
            ("set mode ecb\nforeach {k mode} $l { aes::aes -mode $mode $d }", &["AES@2"]),
            ("set mode ecb\ngets $file mode\naes::aes -mode $mode $d", &["AES@3"]),
            ("set mode ecb\nproc f {mode d} {\naes::aes -mode $mode $d\n}", &["AES@3"]),
            ("set mode ecb\nproc f {{mode cbc}} {\naes::aes -mode $mode $d\n}", &["AES@3"]),
            ("set mode ecb\nproc f {d} {\naes::aes -mode $mode $d\n}", &["AES@3"]),
            ("proc f {} {\nset mode cbc\n}\nset mode ecb\naes::aes -mode $mode $d", &["AES-ECB@5"]),
            ("proc f {} {\nglobal mode\nset mode cbc\n}\nset mode ecb\naes::aes -mode $mode $d", &["AES@6"]),
            ("set mode ecb\naes::aes -mode $mode(x) $d\naes::aes -mode x$mode $d", &["AES@2", "AES@3"]),
            ("set mode ecb\nset n [dict get $o mode]\naes::aes -mode $mode $d", &["AES-ECB@3"]),
            ("set mode ecb\napply {{mode} {aes::aes -mode $mode $d}} cbc", &["AES@2"]),
            ("set mode", &[]),
            ("set mode ecb\nproc f {d} {\nset mode cbc\naes::aes -mode $mode $d", &["AES-CBC@4"]),
        ],
    );
}

#[test]
fn a_switch_of_tls_in_a_variable_of_tcl_counts() {
    for (text, count) in [
        ("set on 1\ntls::init -ssl3 $on -tls1.2 1", 2),
        ("set on 0\ntls::init -ssl3 $on -tls1.2 1", 1),
        ("tls::init -ssl3 $on -tls1.2 true", 1),
    ] {
        let data = text.as_bytes();
        let mut code = super::Code::new(Tcl, data, super::split(Tcl, data));
        code.look();
        assert_eq!(code.allowed.len(), count, "{text}");
    }
}

#[test]
fn a_variable_of_erlang_counts_in_its_clause() {
    all(
        Erlang,
        "-module(a).\n",
        &[
            ("f(D) -> Alg = md5, crypto:hash(Alg, D).", &["MD5@2"]),
            ("f(D) ->\n    Alg = 'sha',\n    crypto:hash(Alg, D).", &["SHA-1@4"]),
            ("-define(H, md5).\nf(D) -> Alg = ?H, crypto:hash(Alg, D).", &["MD5@3"]),
            ("f(D) -> A = B = md5, crypto:hash(B, D).", &["MD5@2"]),
            ("f() -> Bits = 1024, crypto:generate_key(rsa, {Bits, 65537}).", &["RSA-1024@2"]),
            ("f(D) -> Alg = md5, H = crypto:hash(Alg, D), <<A:8, _/binary>> = H, A.", &["MD5@2"]),
            ("f(D) -> Alg = md5, lists:map(fun(X) -> crypto:hash(Alg, X) end, D).", &["MD5@2"]),
            ("f(D) -> Alg = md5, [crypto:hash(Alg, X) || X <- D].", &["MD5@2"]),
            ("f(D) -> Alg = md5, case g(D) of ok when Alg =:= sha -> 1; _ -> crypto:hash(Alg, D) end.", &["MD5@2"]),
            // Another function, another clause: another variable.
            ("f(D) -> Alg = md5, crypto:hash(Alg, D).\ng(D) -> Alg = sha256, crypto:hash(Alg, D).", &["MD5@2", "SHA-256@3"]),
            ("f(a, D) -> Alg = md5, crypto:hash(Alg, D);\nf(b, D) -> Alg = sha, crypto:hash(Alg, D).", &["MD5@2", "SHA-1@3"]),
            ("f(D) -> Alg = md5, g(Alg, D).\ng(Alg, D) -> crypto:hash(Alg, D).", &["?@3"]),
            ("f(md5 = Alg, D) -> crypto:hash(Alg, D).", &["?@2"]),
            ("f(Alg = md5, D) -> crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> case X of a -> Alg = md5; b -> Alg = sha end, crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> case X of a -> Alg = md5; {b, Alg} -> ok end, crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> Alg = case X of a -> md5; b -> sha end, crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> {ok, Alg} = g(X), crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> #{alg := Alg} = X, crypto:hash(Alg, D).", &["?@2"]),
            ("f(X, D) -> <<_:8, Alg/binary>> = X, crypto:hash(Alg, D).", &["?@2"]),
            ("f(D) -> [crypto:hash(Alg, D) || Alg <- [md5, sha]].", &["?@2"]),
            ("f(D) -> F = fun(Alg) -> crypto:hash(Alg, D) end, F(md5).", &["?@2"]),
            ("f(D) -> Alg = md5:new(D), crypto:hash(Alg, D).", &["?@2"]),
            ("f(D) -> Alg =:= md5, crypto:hash(Alg, D).", &["?@2"]),
            ("f(D) -> % Alg = md5,\n  crypto:hash(Alg, D).", &["?@3"]),
            ("-define(H(Alg), Alg = md5).\nf(D) -> crypto:hash(Alg, D).", &["?@3"]),
            ("f(D) -> Alg = md5, crypto:hash(Alg, D)", &["MD5@2"]),
            ("f(D) -> Alg = md5, crypto:ha", &[]),
            ("f(D) -> Alg = ", &[]),
        ],
    );
}

#[test]
fn a_variable_of_elixir_counts_in_its_function() {
    all(
        Elixir,
        "",
        &[
            ("kind = :sha\n:crypto.hash(kind, data)", &["SHA-1@2"]),
            ("def f(d) do\n  kind = :md5\n  :crypto.hash(kind, d)\nend", &["MD5@3"]),
            ("def f(d) do\n  kind =\n    :md5\n\n  kind |> :crypto.hash(d)\nend", &["MD5@5"]),
            ("@h :md5\ndef f(d) do\n  kind = @h\n  :crypto.hash(kind, d)\nend", &["MD5@4"]),
            ("def f(d) do\n  kind = :md5\n  if kind == :sha, do: 1\n  opts = [kind: kind, a: %{kind => 1}]\n  :crypto.hash(kind, d)\nend", &["MD5@5"]),
            ("def f(d) do\n  kind = :md5\n  Enum.map(d, fn x -> :crypto.hash(kind, x) end)\nend", &["MD5@3"]),
            ("def f(d) do\n  kind = :md5\n  with h <- :crypto.hash(kind, d), {:ok, e} <- g(h), do: e\nend", &["MD5@3"]),
            ("def f(d) do\n  kind = :md5\n  :crypto.hash(kind, d)\nend\ndef g(d) do\n  kind = :sha\n  :crypto.hash(kind, d)\nend", &["MD5@3", "SHA-1@7"]),
            ("def f(d) do\n  kind = :sha\n  kind = :md5\n  :crypto.hash(kind, d)\nend", &["?@4"]),
            ("def f(d, x) do\n  kind = :sha\n  kind = if x, do: :md5, else: kind\n  :crypto.hash(kind, d)\nend", &["?@4"]),
            ("def f(d) do\n  kind = :md5\nend\ndef g(d, kind), do: :crypto.hash(kind, d)", &["?@4"]),
            ("def g(d, kind \\\\ :md5) do\n  :crypto.hash(kind, d)\nend", &["?@2"]),
            ("kind = :md5\ndefmodule A do\n  def f(d), do: :crypto.hash(kind, d)\nend", &["?@3"]),
            ("kind = :sha\ndefmodule A do\n  def f(d) do\n    kind = :md5\n    :crypto.hash(kind, d)\n  end\nend\n:crypto.hash(kind, d)", &["MD5@5", "SHA-1@8"]),
            ("def f(d) do\n  kind = :md5\n  Enum.map([:sha], fn kind -> :crypto.hash(kind, d) end)\nend", &["?@3"]),
            ("def f(d, x) do\n  kind = :md5\n  case x do\n    {:ok, kind} -> :crypto.hash(kind, d)\n  end\nend", &["?@4"]),
            ("def f(d, x) do\n  kind = :md5\n  %{\n    kind: kind,\n    a: 1\n  } = x\n  :crypto.hash(kind, d)\nend", &["?@7"]),
            ("def f(d, x) do\n  kind = :md5\n  <<kind::binary-size(3), _::binary>> = x\n  :crypto.hash(kind, d)\nend", &["?@4"]),
            ("kind = :md5\nfor kind <- [:sha], do: :crypto.hash(kind, d)", &["?@2"]),
            ("kind =~ :md5\n:crypto.hash(kind, d)", &["?@2"]),
            ("kind == :md5\n:crypto.hash(kind, d)", &["?@2"]),
            ("f(kind: :md5)\n:crypto.hash(kind, d)", &["?@2"]),
            ("# kind = :md5\n:crypto.hash(kind, d)", &["?@2"]),
            ("kind = :md5 |> next()\n:crypto.hash(kind, d)", &["?@2"]),
            ("def f(d) do\n  kind = :md5\n  :crypto.hash(kind, d)", &["MD5@3"]),
            ("kind = :", &[]),
        ],
    );
}

#[test]
fn hostile_programs_with_names_end_in_time() {
    let many = 60_000;
    let start = crate::worktime::used();
    for (language, head, one) in [
        (R, "library(digest)\n", "alg <- function(a) "),
        (R, "library(digest)\n", "a <- "),
        (
            R,
            "library(digest)\n",
            "digest(x, algo = alg); alg <- \"md5\"\n",
        ),
        (R, "library(digest)\n", "{(["),
        (Tcl, "", "proc f {mode} {set mode [aes::aes -mode $mode "),
        (Tcl, "", "set mode ecb; aes::aes -mode $mode\n"),
        (Erlang, "", "f(D) -> Alg = {crypto:hash(Alg, "),
        (Erlang, "", "case fun(Alg) -> "),
        (Elixir, "", "def f(kind), do: "),
        (Elixir, "", "def f do kind = [:crypto.hash(kind, "),
        (Elixir, "", "kind, "),
    ] {
        let text = format!("{head}{}", one.repeat(many));
        let _ = finds(language, &text);
        let spent = crate::worktime::used() - start;
        assert!(
            spent < std::time::Duration::from_secs(40),
            "{one}: {spent:?}"
        );
    }
}
