//! `build.gradle` and `build.gradle.kts`: the libraries that a build file of
//! Gradle asks for.
//!
//! Such a file is a program, in Groovy or in Kotlin. It is read as its words,
//! texts and signs, so that a comment is none of them, wherever it stands and
//! however many lines it has. It is not run: what it computes is not known.
//! Gradle takes the highest version that any part asks for, so what stands
//! there is asked for and no more.
//!
//! The forms, in the user guide of Gradle
//! (<https://docs.gradle.org/current/userguide/>), read on 23 December 2026:
//!
//! - "Declaring dependencies": `'group:name:1.2'`, and the parts by name;
//! - "Declaring Versions and Ranges": a range may have blanks in it, `!!` is
//!   the short form of `strictly`, and `version { ... }` behind a dependency
//!   counts more than what stands in it;
//! - the reference of the Kotlin form: `implementation("group", "name", "1.2")`;
//! - "Resolution rules" and "Module replacement": a module that another one
//!   takes the place of is not asked for.
//!
//! The comments: "Syntax" of Groovy, section "Comments", and "Basic syntax" of
//! Kotlin, where a comment can hold another one.

use super::{asked, range, How, Parts, Version};
use crate::knowledge::packages::Registry::Maven;
use crate::readers::code::pieces::{Piece, Pieces, Script};

/// The most parts that the value of a name goes over.
const MOST_OF_A_VALUE: usize = 40;
/// The most names behind one dependency.
const MOST_NAMES: usize = 12;
/// The most parts of the block behind a dependency.
const MOST_OF_A_BLOCK: usize = 400;

/// `build.gradle`.
pub(super) fn groovy(text: &str, parts: &mut Parts) -> bool {
    build_file(Script::Groovy, text, parts)
}

/// `build.gradle.kts`.
pub(super) fn kotlin(text: &str, parts: &mut Parts) -> bool {
    build_file(Script::Kotlin, text, parts)
}

/// A dependency as it is written down.
struct Stated<'a> {
    group: &'a str,
    artifact: &'a str,
    /// Nothing where the file has none, or puts it together when it runs
    version: Option<&'a str>,
    /// The part of the file behind it
    end: usize,
}

fn build_file(script: Script, text: &str, parts: &mut Parts) -> bool {
    let pieces = Pieces::of(script, text);
    let mut depth = 0usize;
    // How deep the block lies that sets versions and asks for nothing.
    let mut sets: Option<usize> = None;
    let mut at = 0;
    while let Some(piece) = pieces.get(at) {
        let stated = match piece {
            Piece::Text(text) => in_one(&pieces, at, text),
            Piece::Word("constraints" | "resolutionStrategy" | "dependencySubstitution") => {
                let opens = pieces.get(at + 1) == Some(Piece::Sign("{"));
                if opens && sets.is_none() {
                    sets = Some(depth);
                }
                None
            }
            Piece::Word(_) => by_name(&pieces, at),
            Piece::Sign("(") if script == Script::Kotlin => in_a_row(&pieces, at),
            Piece::Sign("{") => {
                depth += 1;
                None
            }
            Piece::Sign("}") => {
                depth = depth.saturating_sub(1);
                sets = sets.filter(|outside| *outside < depth);
                None
            }
            Piece::Sign(_) => None,
        };
        let Some(stated) = stated else {
            at += 1;
            continue;
        };
        if !is_replaced(&pieces, at, stated.end) {
            let version = version_behind(&pieces, stated.end).unwrap_or(stated.version);
            let how = if sets.is_some() {
                How::Set
            } else {
                How::Wanted
            };
            parts.add(
                Maven,
                &format!("{}:{}", stated.group, stated.artifact),
                version.map_or(Version::Open, asked),
                pieces.line(at),
                how,
            );
        }
        at = stated.end;
    }
    pieces.is_whole()
}

/// A name as Maven allows it for a group and an artifact.
fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// `'group:name'`, `'group:name:1.2'`, `'group:name:1.2:classifier@zip'`.
fn in_one<'a>(pieces: &Pieces<'a>, at: usize, text: &'a str) -> Option<Stated<'a>> {
    let text = text.split('@').next().unwrap_or(text);
    let mut words = text.split(':');
    let group = words.next().filter(|word| is_name(word))?;
    let artifact = words.next().filter(|word| is_name(word))?;
    let version = words.next().filter(|version| !version.is_empty());
    // A range can have blanks in it, and nothing else that names a package.
    let is_sentence = |text: &str| text.contains(char::is_whitespace) && range(text).is_none();
    if version.is_some_and(is_sentence) {
        return None;
    }
    // `'group:name:1.' + minor`: the end of it is not known.
    let goes_on = pieces.get(at + 1) == Some(Piece::Sign("+"));
    Some(Stated {
        group,
        artifact,
        version: version.filter(|_| !goes_on),
        end: at + 1,
    })
}

/// `group: 'a', name: 'b', version: '1.2'`, in any order and on any number of
/// lines. Kotlin has `=` for the colon.
fn by_name<'a>(pieces: &Pieces<'a>, from: usize) -> Option<Stated<'a>> {
    if !matches!(
        pieces.get(from),
        Some(Piece::Word("group" | "name" | "version"))
    ) {
        return None;
    }
    let (mut group, mut artifact, mut version) = (None, None, None);
    let mut at = from;
    for _ in 0..MOST_NAMES {
        let (Some(Piece::Word(name)), Some(Piece::Sign(":" | "="))) =
            (pieces.get(at), pieces.get(at + 1))
        else {
            break;
        };
        let (text, end) = value(pieces, at + 2);
        match name {
            "group" => group = text,
            "name" => artifact = text,
            "version" => version = text,
            _ => {}
        }
        at = end;
        if pieces.get(at) != Some(Piece::Sign(",")) {
            break;
        }
        at += 1;
    }
    Some(Stated {
        group: group.filter(|word| is_name(word))?,
        artifact: artifact.filter(|word| is_name(word))?,
        version,
        end: at,
    })
}

/// The text that is the whole value at a place, and where the value ends: at a
/// comma, at the bracket around it, or with the line.
fn value<'a>(pieces: &Pieces<'a>, from: usize) -> (Option<&'a str>, usize) {
    let mut depth = 0usize;
    let mut at = from;
    while let Some(piece) = pieces.get(at).filter(|_| at - from < MOST_OF_A_VALUE) {
        let is_behind = depth == 0 && at > from;
        match piece {
            Piece::Sign("," | ";" | "{") if is_behind => break,
            _ if is_behind && pieces.line(at) > pieces.line(at - 1) => break,
            Piece::Sign("(" | "[" | "{") => depth += 1,
            Piece::Sign(")" | "]" | "}") => match depth.checked_sub(1) {
                Some(less) => depth = less,
                None => break,
            },
            _ => {}
        }
        at += 1;
    }
    let alone = match pieces.get(from) {
        Some(Piece::Text(text)) if at == from + 1 => Some(text),
        _ => None,
    };
    (alone, at)
}

/// `implementation("group", "name", "1.2")`: the parts in their order.
fn in_a_row<'a>(pieces: &Pieces<'a>, open: usize) -> Option<Stated<'a>> {
    // `exclude("group", "name")` leaves the module out.
    let before = open.checked_sub(1).and_then(|before| pieces.get(before));
    if !matches!(before, Some(Piece::Word(_) | Piece::Text(_)))
        || before == Some(Piece::Word("exclude"))
    {
        return None;
    }
    let (group, end) = value(pieces, open + 1);
    let group = group.filter(|word| is_name(word))?;
    let (artifact, end) = (pieces.get(end) == Some(Piece::Sign(",")))
        .then(|| value(pieces, end + 1))
        .filter(|(text, _)| text.is_some_and(is_name))?;
    let has_more = pieces.get(end) == Some(Piece::Sign(","));
    let (version, end) = if has_more && pieces.get(end + 1) != Some(Piece::Sign(")")) {
        value(pieces, end + 1)
    } else {
        (None, end)
    };
    Some(Stated {
        group,
        artifact: artifact?,
        version,
        end,
    })
}

/// Whether the module at a place is one that another one takes the place of,
/// or the other one of such a rule for the whole project.
fn is_replaced(pieces: &Pieces<'_>, at: usize, end: usize) -> bool {
    // `substitute(module("a:b")).using(module("c:d:1.2"))`,
    // `module("a:b") { replacedBy("c:d") }`
    let mut before = at;
    while let Some(place) = before.checked_sub(1).filter(|place| at - place < 8) {
        match pieces.get(place) {
            Some(Piece::Word("substitute" | "replacedBy")) => return true,
            Some(Piece::Sign("(") | Piece::Word("module" | "platform" | "variant")) => {
                before = place;
            }
            _ => break,
        }
    }
    let behind = |ahead: usize| pieces.get(end + ahead);
    behind(0) == Some(Piece::Sign(")"))
        && behind(1) == Some(Piece::Sign("{"))
        && behind(2) == Some(Piece::Word("replacedBy"))
}

/// What `{ version { strictly '1.2' } }` behind a dependency says, where it
/// says something. Of `strictly` and `require` the last one counts, and
/// `prefer` only where neither is there. `rejectAll` takes all of them back.
fn version_behind<'a>(pieces: &Pieces<'a>, end: usize) -> Option<Option<&'a str>> {
    // `('a:b') { ... }`, and `'a:b', { ... }` without brackets.
    let at = match pieces.get(end)? {
        Piece::Sign(")" | ",") => end + 1,
        _ => end,
    };
    if pieces.get(at) != Some(Piece::Sign("{")) {
        return None;
    }
    let (mut firm, mut soft) = (None, None);
    let mut depth = 0usize;
    // How deep the words of `version` lie.
    let mut inside: Option<usize> = None;
    for at in at..at.saturating_add(MOST_OF_A_BLOCK) {
        match pieces.get(at)? {
            Piece::Sign("{") => depth += 1,
            Piece::Sign("}") => {
                depth = depth.checked_sub(1)?;
                inside = inside.filter(|inside| *inside <= depth);
                if depth == 0 {
                    break;
                }
            }
            Piece::Word("version")
                if depth == 1 && pieces.get(at + 1) == Some(Piece::Sign("{")) =>
            {
                inside = Some(2);
            }
            Piece::Word(word @ ("strictly" | "require" | "prefer")) if inside == Some(depth) => {
                let is_open = pieces.get(at + 1) == Some(Piece::Sign("("));
                let (text, _) = value(pieces, at + 1 + usize::from(is_open));
                if word == "prefer" {
                    soft = Some(text);
                } else {
                    firm = Some(text);
                }
            }
            Piece::Word("rejectAll") if inside == Some(depth) => firm = Some(None),
            _ => {}
        }
    }
    firm.or(soft)
}

#[cfg(test)]
mod tests {
    use crate::readers::packages::tests::{assets, found, whole};

    const GROOVY: &str = "app/build.gradle";
    const KOTLIN: &str = "app/build.gradle.kts";

    /// An entry with a version, and one without where the version is empty.
    fn entry(line: u32, library: &str, version: &str, package: &str) -> String {
        if version.is_empty() {
            return format!("{line} {library} (Maven package {package}, version not settled)");
        }
        format!("{line} {library} {version} (Maven package {package}, asked for)")
    }

    fn castle(line: u32, version: &str) -> String {
        let package = "org.bouncycastle:bcprov-jdk18on";
        entry(line, "Bouncy Castle for Java", version, package)
    }

    fn jwt(line: u32, version: &str) -> String {
        entry(line, "Auth0 Java JWT", version, "com.auth0:java-jwt")
    }

    #[test]
    fn what_stands_in_a_comment_is_not_asked_for() {
        // On one line, behind code, and over several lines.
        let groovy = "dependencies {\n\
            \x20   implementation 'org.bouncycastle:bcprov-jdk18on:1.78' /* was:\n\
            \x20   implementation 'org.bouncycastle:bcprov-jdk15on:1.46'\n\
            \x20   implementation 'org.mindrot:jbcrypt:0.3m' */\n\
            \x20   /* implementation 'org.bouncycastle:bcprov-jdk15on:1.50' */\n\
            \x20   api 'com.auth0:java-jwt:4.4.0' // not 'io.jsonwebtoken:jjwt-api:0.9.0'\n\
            \x20   // api 'com.auth0:java-jwt:3.0.0'\n\
            \t//api 'com.auth0:java-jwt:3.0.1'\n\
            \x20   /* a */ runtimeOnly /* b */ 'org.jasypt:jasypt:1.9.3' /* c\n\
            \x20   /* the first end counts */ api 'com.auth0:java-jwt:4.3.0'\n\
            \x20   /**\n     * implementation 'org.bitbucket.b_c:jose4j:0.4.0'\n     */\n}\n";
        assert_eq!(
            whole(GROOVY, groovy),
            [
                castle(2, "1.78"),
                jwt(6, "4.4.0"),
                entry(9, "Jasypt", "1.9.3", "org.jasypt:jasypt"),
                jwt(10, "4.3.0"),
            ]
        );
        // In Kotlin a comment can hold another one.
        let kotlin = "dependencies {\n\
            \x20   /* old */ /* implementation(\"org.bouncycastle:bcprov-jdk18on:1.50\") */\n\
            \x20   implementation(\"com.auth0:java-jwt:4.4.0\") // not \"org.jasypt:jasypt:1.9.2\"\n\
            \x20   /* outer /* inner */\n    implementation(\"org.mindrot:jbcrypt:0.4\")\n    */\n}\n";
        assert_eq!(whole(KOTLIN, kotlin), [jwt(3, "4.4.0")]);
        // Two slashes and a comment sign between quotes are text.
        let text = "repositories { maven { url 'https://repo.example.org/m2' } }\n\
            dependencies { implementation 'org.bouncycastle:bcprov-jdk18on:1.78'; def a = 'https://example.org/*'\n\
            api 'com.auth0:java-jwt:4.4.0' }\ndef b = ~/https:\\/\\/a\\/*/\n\
            dependencies { api 'com.auth0:java-jwt:4.4.1' }\n";
        assert_eq!(
            whole(GROOVY, text),
            [castle(2, "1.78"), jwt(3, "4.4.0"), jwt(5, "4.4.1")]
        );
    }

    #[test]
    fn a_dependency_is_read_in_every_form_that_the_manual_has() {
        for (name, text, expected) in [
            // A range with a blank in it, and the short form of `strictly`.
            (
                GROOVY,
                "api 'org.bouncycastle:bcprov-jdk18on:[1.70, 1.79[!!1.78'\n",
                castle(1, "[1.70, 1.79[!!1.78"),
            ),
            (
                KOTLIN,
                "api(\"org.bouncycastle:bcprov-jdk18on:1.78!!\")\n",
                castle(1, "1.78!!"),
            ),
            (
                GROOVY,
                "api 'org.bouncycastle:bcprov-jdk18on:1.78:sources@zip'\n",
                castle(1, "1.78"),
            ),
            (
                GROOVY,
                "api('org.bouncycastle:bcprov-jdk18on@jar') { transitive = false }\n",
                castle(1, ""),
            ),
            // The parts by name, on several lines and in another order.
            (
                GROOVY,
                "api group: 'org.bouncycastle',\n\n    name: 'bcprov-jdk18on',\n    version: '1.78'\nversion = '9'\n",
                castle(1, "1.78"),
            ),
            (
                GROOVY,
                "api([version: '1.78', ext: 'jar', name: \"bcprov-jdk18on\", group: \"org.bouncycastle\"])\n",
                castle(1, "1.78"),
            ),
            (
                KOTLIN,
                "api(\n    group = \"org.bouncycastle\",\n    name = \"bcprov-jdk18on\",\n    version = \"1.78\",\n)\n",
                castle(2, "1.78"),
            ),
            // By their place.
            (
                KOTLIN,
                "api(\"org.bouncycastle\", \"bcprov-jdk18on\", \"1.78\")\n",
                castle(1, "1.78"),
            ),
            (
                KOTLIN,
                "\"api\"(\n    \"org.bouncycastle\", \"bcprov-jdk18on\",\n)\n",
                castle(1, ""),
            ),
            // What is put together when the file runs is not known.
            (
                GROOVY,
                "api 'org.bouncycastle:bcprov-jdk18on:1.' + minor\n",
                castle(1, ""),
            ),
            (
                GROOVY,
                "api group: 'org.bouncycastle', name: 'bcprov-jdk18on', version: versions.of('1.0', '2.0')\n",
                castle(1, ""),
            ),
            (
                KOTLIN,
                "api(\"org.bouncycastle:bcprov-jdk18on:${versions[\"castle\"]}\")\n",
                castle(1, ""),
            ),
        ] {
            assert_eq!(whole(name, text), [expected], "{text}");
        }
        // A sentence and a rule that leaves a module out name nothing.
        for (name, text) in [
            (GROOVY, "because 'com.auth0:java-jwt:3.0 is too old'\n"),
            (GROOVY, "exclude group: 'com.auth0', module: 'java-jwt'\n"),
            (KOTLIN, "exclude(\"com.auth0\", \"java-jwt\")\n"),
            (
                KOTLIN,
                "exclude(group = \"com.auth0\", module = \"java-jwt\")\n",
            ),
        ] {
            assert_eq!(whole(name, text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn the_version_in_the_block_behind_a_dependency_counts() {
        for (block, version) in [
            ("strictly '4.4.0'", "4.4.0"),
            ("strictly('[4.0, 5.0['); prefer('4.4.0')", "[4.0, 5.0["),
            (
                "prefer '4.4.0'\n        strictly '[4.0, 5.0['",
                "[4.0, 5.0[",
            ),
            ("prefer '4.4.0'", "4.4.0"),
            // Of these two each takes the place of the other.
            ("strictly '4.4.0'\n        require '4.3.0'", "4.3.0"),
            ("require '4.3.0'\n        strictly '4.4.0'", "4.4.0"),
            // What is refused is no version, and neither is a variable.
            ("reject '4.4.0'", "3.0"),
            ("strictly '4.4.0'\n        rejectAll()", ""),
            ("rejectAll()\n        require '4.4.0'", "4.4.0"),
            ("strictly jwtVersion", ""),
            ("// strictly '4.4.0'", "3.0"),
        ] {
            let text = format!(
                "dependencies {{\n    api('com.auth0:java-jwt:3.0') {{\n        because 'x'\n        version {{\n        {block}\n        }}\n    }}\n    api 'org.bouncycastle:bcprov-jdk18on:1.78'\n}}\n"
            );
            assert_eq!(
                whole(GROOVY, &text),
                [
                    jwt(2, version),
                    castle(text.lines().count() as u32 - 1, "1.78")
                ],
                "{block}"
            );
        }
        let kotlin = "dependencies {\n    api(\"com.auth0\", \"java-jwt\") {\n        version { strictly(\"4.4.0\") }\n    }\n}\n";
        assert_eq!(whole(KOTLIN, kotlin), [jwt(2, "4.4.0")]);
        // A block that belongs to something else says nothing here.
        let other = "a('com.auth0:java-jwt:3.0')\nb { version { strictly '4.4.0' } }\n";
        assert_eq!(whole(GROOVY, other), [jwt(1, "3.0")]);
    }

    #[test]
    fn a_module_that_another_one_takes_the_place_of_is_not_asked_for() {
        let rules = "configurations.all {\n  resolutionStrategy.dependencySubstitution {\n\
            \x20   substitute module('org.bouncycastle:bcprov-jdk15on') using module('org.bouncycastle:bcprov-jdk18on:1.78')\n\
            \x20   substitute(module(\"com.auth0:java-jwt\")).using(project(\":jwt\"))\n  }\n}\n\
            dependencies {\n  modules {\n    module('org.mindrot:jbcrypt') { replacedBy('org.jasypt:jasypt', 'x') }\n  }\n}\n";
        assert_eq!(whole(GROOVY, rules), [castle(3, "1.78")]);
        // A rule sets a version and asks for nothing, and so does a
        // constraint. Behind its block a dependency is one again.
        let text = "dependencies {\n  constraints {\n    api('com.auth0:java-jwt:4.4.0') { because 'x' }\n  }\n  api 'org.bouncycastle:bcprov-jdk18on:1.78'\n}\n";
        assert_eq!(whole(GROOVY, text), [jwt(3, "4.4.0"), castle(5, "1.78")]);
        let says = |text: &str, at: usize| {
            let (all, _) = assets(GROOVY, text.as_bytes());
            all[at].occurrences[0].context.clone().unwrap()
        };
        let sets = "package file: set for the parts of the project that ask for it";
        assert!(says(text, 0).starts_with(sets), "{}", says(text, 0));
        assert!(says(rules, 0).starts_with(sets), "{}", says(rules, 0));
        assert!(says(text, 1).starts_with("package file: asked for;"));
    }

    #[test]
    fn a_build_file_that_was_cut_off_is_said_to_be_read_in_part() {
        let text = "dependencies {\n    api 'com.auth0:java-jwt:4.4.0'\n    /* why */\n    api('org.bouncycastle:bcprov-jdk18on:1.78')\n}\n";
        assert_eq!(whole(GROOVY, text).len(), 2);
        for (end, _) in text.char_indices().skip(14) {
            let (list, is_whole) = found(GROOVY, &text[..end]);
            assert_eq!(is_whole, end + 1 == text.len(), "{}", &text[..end]);
            let first = list.first().map(String::as_str);
            assert!(first.is_none_or(|first| first.starts_with("2 Auth0 Java JWT")));
        }
    }

    #[test]
    fn a_build_file_full_of_openings_takes_no_time() {
        let before = crate::worktime::used();
        for part in [
            "group: ",
            "group: 'a', ",
            "'a:b' { version { ",
            "substitute(module(",
            "a('b', ",
            "version: ((",
            "constraints { ",
        ] {
            let text = part.repeat(200_000);
            for name in [GROOVY, KOTLIN] {
                assert!(found(name, &text).0.is_empty(), "{part}");
            }
        }
        let used = crate::worktime::used() - before;
        assert!(used.as_secs() < 30, "{used:?}");
    }
}
