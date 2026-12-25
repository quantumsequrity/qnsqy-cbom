//! OpenSSL 3.5.4 evp.h (digest and cipher accessors, lookup by NID)
//! and PKCS #11 v3.02 pkcs11t.h (CK_MECHANISM).
use super::*;
use crate::model::Class;

impl Code<'_> {
    // GLib 2.84 gchecksum.h and ghmac.h. The digest is a GChecksumType.
    pub(super) fn glib_digest(&mut self, at: usize, name: &str) {
        let args = self.arguments(at);
        let Some(first) = args.first() else {
            return;
        };
        let from = self.behind_casts(first);
        let resolved = self.stands_for(from);
        let hmac = name.contains("hmac");
        let digest = self
            .word(resolved)
            .filter(|_| from + 1 == first.end)
            .and_then(|s| s.strip_prefix("G_CHECKSUM_"))
            .filter(|s| matches!(*s, "MD5" | "SHA1" | "SHA256" | "SHA384" | "SHA512"));
        let spec = digest.and_then(|d| {
            if hmac {
                names::parse(&format!("HMAC-{d}"))
            } else {
                names::parse(d)
            }
        });
        let does = if hmac {
            Function::Tag
        } else {
            Function::Digest
        };
        self.settle(
            at,
            spec.map_or(Outcome::AtRunTime, Outcome::Known),
            Some(does),
            name.to_string(),
        );
    }

    pub(super) fn lookup_nid(&mut self, at: usize, name: &str) -> bool {
        let want = match name {
            "EVP_get_digestbynid" => Class::Hash,
            "EVP_get_cipherbynid" => Class::Symmetric,
            _ => return false,
        };
        let args = self.arguments(at);
        if let [part] = args.as_slice() {
            let from = self.behind_casts(part);
            let resolved = self.stands_for(from);
            let ident = self.word(resolved);
            let spec = ident
                .filter(|word| word.starts_with("NID_") && from + 1 == part.end)
                .and_then(functions::constant)
                .filter(|s| s.class() == want);
            self.settle(
                at,
                spec.map_or(Outcome::AtRunTime, Outcome::Known),
                None,
                name.to_string(),
            );
        }
        true
    }

    fn mechanism_field(&self, at: usize) -> Option<AlgorithmSpec> {
        let open = self.before(at)?;
        let equal = self.before(open)?;
        let var = self.before(equal)?;
        let ty = self.before(var)?;
        if !self.is_sign(open, "{")
            || !self.is_sign(equal, "=")
            || self.word(var).is_none()
            || !self.is_word(ty, "CK_MECHANISM")
            || !self.is_sign(self.next(at + 1), ",")
        {
            return None;
        }
        let name = crate::knowledge::registered::same_as(self.word(at)?)?;
        names::parse(name)
    }

    // Read a selected function pointer, never a prototype, comparison,
    // macro definition or a field of an unrelated object.
    fn initializer(&self, at: usize) -> bool {
        if !matches!(self.text(self.next(at + 1)), "," | ";" | "}") {
            return false;
        }
        let Some(mut prev) = self.before(at) else {
            return false;
        };
        if self.is_sign(prev, "&") {
            let Some(before) = self.before(prev) else {
                return false;
            };
            prev = before;
        }
        if self.is_sign(prev, "=") {
            return self.before(prev).is_some_and(|i| {
                self.word(i).is_some() || self.is_sign(i, ")") || self.is_sign(i, "]")
            });
        }
        if !matches!(self.text(prev), "{" | ",") {
            return false;
        }
        for _ in 0..64 {
            if self.is_sign(prev, "{") {
                return true;
            }
            if matches!(self.text(prev), ";" | "(" | "}") {
                break;
            }
            let Some(before) = self.before(prev) else {
                break;
            };
            prev = before;
        }
        false
    }

    pub(super) fn value_of_c(&mut self, at: usize, called: bool) {
        let word = self.text(at);
        if word.starts_with("CKM_") && !called {
            if let Some(spec) = self.mechanism_field(at) {
                self.add(at, spec, None, word.to_string(), false);
            }
            return;
        }
        let name = if called {
            if !self.is_sign(at + 2, ")") || self.is_joint_before(at) {
                return;
            }
            let Some(part) = self
                .behind_a_macro(at..at + 1)
                .filter(|p| p.len() == 1 && p.start < at)
            else {
                return;
            };
            self.text(part.start)
        } else {
            if !word.starts_with("EVP_") || !self.initializer(at) {
                return;
            }
            word
        };
        if !name
            .strip_prefix("EVP_")
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_lowercase()))
            || self.own.contains(&self.folded(name))
        {
            return;
        }
        let Some(row) = functions::function(name) else {
            return;
        };
        let spec = row.spec();
        if matches!(spec.class(), Class::Hash | Class::Symmetric) {
            self.add(at, spec, row.function, name.to_string(), false);
            if let Some(second) = functions::second(name) {
                self.add(at, second, None, name.to_string(), false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::silence_calls::includes;
    use super::super::tests::found;

    #[test]
    fn glib_digest_types_have_a_different_use_in_hmac() {
        includes("g.c", "void f(void){\ng_checksum_new(G_CHECKSUM_SHA1);\ng_compute_checksum_for_string(G_CHECKSUM_MD5, m,n);\ng_hmac_new(G_CHECKSUM_SHA256,b,n);\ng_compute_hmac_for_bytes(kind,key,m);\n}", &["SHA-1@2","MD5@3","HMAC-SHA-256@4","Unknown (chosen at run time)@5"]);
        assert!(found("g.c","void f(void){g_checksum_type_get_length(G_CHECKSUM_MD5); g_hmac_new_fake(G_CHECKSUM_MD5,b,n);}").is_empty());
    }

    #[test]
    fn c_tables_and_identifier_arguments() {
        includes(
            "t.c",
            r#"struct item v[] = {
{"a", EVP_md5},
{"b", &EVP_aes_128_cbc},
};
CK_MECHANISM m = {CKM_MD5_RSA_PKCS, 0, 0};
void f(void) {
EVP_get_digestbynid(NID_md5);
EVP_get_cipherbynid(NID_aes_128_cbc);
}"#,
            &[
                "MD5@2",
                "AES-128-CBC@3",
                "RSA-PKCS1-1.5-MD5@5",
                "MD5@7",
                "AES-128-CBC@8",
            ],
        );
        includes(
            "m.c",
            "#define H EVP_md5\nvoid f(void){H();}\nstatic const EVP_MD *(*pick)(void) = EVP_sha1;",
            &["MD5@2", "SHA-1@3"],
        );
        assert!(found(
            "t.c",
            "void EVP_sha1(void) {}\nvoid f(void){p=EVP_sha1; if(p==EVP_md5) f();}"
        )
        .is_empty());
        assert!(found(
            "t.c",
            "int EVP_md5; Some m = {CKM_MD5_RSA_PKCS,0,0}; int k=EVP_md5_count;"
        )
        .is_empty());
    }
}
