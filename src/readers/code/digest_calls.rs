//! Ruby digest (lib/digest.rb) and Perl 5.42 Digest::SHA (SHA.pm).
use super::*;

impl Code<'_> {
    pub(super) fn digest_constructor(&mut self, at: usize, parts: &[&str], called: bool) -> bool {
        let perl = self.language == Language::Perl && parts == ["Digest", "SHA", "new"];
        let ruby = self.language == Language::Ruby
            && called
            && parts == ["Digest"]
            && !self.is_joint_before(at);
        if !perl && !ruby {
            return self.language == Language::Perl
                && parts.len() > 3
                && (parts.ends_with(&["Digest", "SHA", "new"])
                    || parts.ends_with(&["Digest", "MD5", "new"]));
        }
        let args = self.arguments(at);
        if called && self.closes(at + 1).is_none() {
            return true;
        }
        let symbol = if perl { "Digest.SHA.new" } else { "Digest" };
        let value = args.first().cloned().map(|p| self.value(p, 0));
        let name = match value {
            None if perl => Some("SHA-1".to_string()),
            Some(Value::Number(bits @ (1 | 224 | 256 | 384 | 512))) if perl => {
                Some(format!("SHA-{bits}"))
            }
            Some(Value::Name(text)) if perl => {
                match text.trim_start_matches("SHA-").trim_start_matches("SHA") {
                    bits @ ("1" | "224" | "256" | "384" | "512") => Some(format!("SHA-{bits}")),
                    _ => None,
                }
            }
            Some(Value::Name(text)) => Some(text),
            _ => None,
        };
        let spec = name
            .as_deref()
            .and_then(names::parse)
            .filter(|s| s.class() == crate::model::Class::Hash);
        self.settle(
            at,
            spec.map_or(Outcome::AtRunTime, Outcome::Known),
            Some(Function::Digest),
            symbol.to_string(),
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::{silence_calls::includes, tests::found};

    #[test]
    fn digest_roots_and_constructors() {
        includes(
            "test.rb",
            r#"require "digest"
x = ::Digest::MD5.hexdigest(data)
x = ::Digest::SHA512.file(path)
x = Digest("MD5").hexdigest(data)
x = Digest(kind).hexdigest(data)"#,
            &[
                "MD5@2",
                "SHA-512@3",
                "MD5@4",
                "Unknown (chosen at run time)@5",
            ],
        );
        includes(
            "test.pl",
            r#"use Digest::SHA;
my $h = Digest::SHA->new($n);
my $s = Digest::SHA->new;
my $a = Digest::SHA->new(256);
my $m = Digest::MD5->new;"#,
            &[
                "Unknown (chosen at run time)@2",
                "SHA-1@3",
                "SHA-256@4",
                "MD5@5",
            ],
        );
        assert!(found(
            "test.rb",
            r#"Other::Digest::MD5.hexdigest(data)
Other.Digest("MD5")
# ::Digest::MD5.hexdigest(data)"#
        )
        .is_empty());
        assert!(found("test.pl", "My::Digest::SHA->new(1);").is_empty());
    }
}
