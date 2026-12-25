//! Function declarations supplied for one scan.
use crate::{
    error::{Error, Result},
    fsio,
    model::{AlgorithmSpec, Family},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

const BYTES: usize = 1024 * 1024;
const ROWS: usize = 4096;
const MAX_NAME: usize = 128;

/// An immutable, scan-local extension of the built-in function table.
/// No raw algorithm text from a failed lookup is retained.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Functions(Option<Arc<Table>>);

#[derive(Default, Debug, PartialEq, Eq)]
struct Table {
    names: BTreeMap<String, AlgorithmSpec>,
    last: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    functions: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    algorithm: String,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.name.zeroize();
        self.algorithm.zeroize();
    }
}

fn identifier(word: &str) -> bool {
    word.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl Functions {
    /// Read a regular file without following a final symbolic link.
    ///
    /// # Errors
    /// A missing, oversized, malformed or conflicting list is refused.
    pub fn read(path: &Path) -> Result<Self> {
        let source = path.display().to_string();
        let Some((file, metadata)) = fsio::open_regular(path)? else {
            return Err(Error::invalid(source, "expected a regular function list"));
        };
        if metadata.len() > BYTES as u64 {
            return Err(Error::invalid(source, "function list exceeds 1 MiB"));
        }
        let mut data = Zeroizing::new(Vec::new());
        file.take(BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| Error::io(path, e))?;
        Self::parse(&data, &source)
    }

    pub(crate) fn parse(data: &[u8], source: &str) -> Result<Self> {
        if data.len() > BYTES {
            return Err(Error::invalid(source, "function list exceeds 1 MiB"));
        }
        let doc:Document=serde_json::from_slice(data).map_err(|err|Error::invalid(source,
            format!("invalid function list at line {}, column {}. Expected an object with a functions array of name and algorithm strings, with no extra fields",err.line(),err.column())))?;
        if !(1..=ROWS).contains(&doc.functions.len()) {
            return Err(Error::invalid(
                source,
                "functions must contain 1 to 4096 entries",
            ));
        }
        let mut table = Table::default();
        for (i, row) in doc.functions.iter().enumerate() {
            let bad = |field: &str, reason: &str| {
                Error::invalid(source, format!("functions[{i}].{field} {reason}"))
            };
            let name = row.name.as_str();
            if name.len() > MAX_NAME
                || name.split('.').count() > 9
                || !name.split('.').all(identifier)
            {
                return Err(bad("name","must contain 1 to 9 dot-separated ASCII identifiers, at most 128 bytes in total"));
            }
            if table.names.contains_key(name) {
                return Err(bad("name", "duplicates an earlier entry"));
            }
            if super::functions::function(name).is_some()
                || super::functions::text_at(name).is_some()
                || super::functions::constant_at(name).is_some()
            {
                return Err(bad("name", "conflicts with a built-in function"));
            }
            let label = row.algorithm.as_str();
            if label.trim().is_empty()
                || label.len() > MAX_NAME
                || label.chars().any(char::is_control)
            {
                return Err(bad(
                    "algorithm",
                    "must be a nonempty name up to 128 bytes without control characters",
                ));
            }
            let spec = super::names::parse(label)
                .filter(|s| s.family != Family::Unknown)
                .unwrap_or_else(|| AlgorithmSpec::unknown("not identified"));
            let last = name.rsplit('.').next().unwrap_or(name);
            table.last.insert(last.to_owned());
            table.names.insert(name.to_owned(), spec);
        }
        Ok(Self(Some(Arc::new(table))))
    }

    pub(crate) fn get(&self, name: &str) -> Option<&AlgorithmSpec> {
        if name.len() > MAX_NAME {
            return None;
        }
        self.0.as_ref()?.names.get(name)
    }

    pub(crate) fn candidate(&self, name: &str) -> bool {
        name.len() <= MAX_NAME && self.0.as_ref().is_some_and(|t| t.last.contains(name))
    }

    /// The functions whose algorithm this tool does not know.
    pub(crate) fn not_identified(&self) -> Vec<&str> {
        self.0
            .iter()
            .flat_map(|table| &table.names)
            .filter(|(_, spec)| spec.family == Family::Unknown)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |t| t.names.len())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::Functions;
    use crate::model::Family;
    use crate::readers::{read_file, Ctx};
    use crate::{fsio::FileView, limits::Limits};

    fn source(name: &str, text: &str, functions: Functions) -> crate::model::Found {
        let limits = Limits {
            functions,
            ..Limits::default()
        };
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let (out, error) = read_file(
            &mut view,
            &Ctx {
                limits: &limits,
                now_unix: 1_800_000_000,
            },
        );
        assert!(error.is_none());
        out
    }

    #[test]
    fn custom_functions_do_not_match_comments_local_definitions_or_partial_names() {
        let rows = Functions::parse(
            br#"{"functions":[{"name":"team_digest","algorithm":"MD5"}]}"#,
            "test.json",
        )
        .unwrap();
        for (name,body) in [
            ("test.c","void team_digest(void);\nvoid f(void) { /* team_digest(); */ another_team_digest(); }"),
            ("test.py","def team_digest():\n    pass\nteam_digest()\n# team_digest()\n"),
            ("test.py","other.team_digest()\nprint('team_digest()')\n"),
            ("manual.txt","team_digest()"),
        ]{assert!(source(name,body,rows.clone()).assets.is_empty(),"{name}");}
        for data in [
            r#"{"functions":[{"name":"MD5_Init","algorithm":"AES"}]}"#,
            r#"{"functions":[{"name":"team.*","algorithm":"SHA-1"}]}"#,
            r#"{"functions":[]}"#,
            r#"{"functions":[{"name":"team","name":"FILLER","algorithm":"AES"}]}"#,
        ] {
            assert!(Functions::parse(data.as_bytes(), "test.json").is_err());
        }
    }

    #[test]
    fn a_function_with_an_unknown_algorithm_is_named() {
        let rows = |text: &str| Functions::parse(text.as_bytes(), "test.json").unwrap();
        let list = r#"{"functions":[{"name":"team_digest","algorithm":"SHA-256"},
            {"name":"team_future","algorithm":"FILLER"}]}"#;
        assert_eq!(rows(list).not_identified(), ["team_future"]);
        assert!(rows(&list.replace("FILLER", "AES-256-GCM"))
            .not_identified()
            .is_empty());
        assert!(Functions::default().not_identified().is_empty());
    }

    #[test]
    fn custom_functions_match_calls_only_for_the_configured_scan() {
        let rows=Functions::parse(br#"{"functions":[{"name":"team_digest","algorithm":"SHA-256"},{"name":"team.wrap","algorithm":"AES-256-GCM"},{"name":"team_future","algorithm":"FILLER"}]}"#,"test.json").unwrap();
        let c = "void f(void) {\n team_digest();\n team_future();\n}";
        let found = source("test.c", c, rows.clone());
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "SHA-256" && a.occurrences[0].line == Some(2)));
        assert!(found
            .assets
            .iter()
            .any(|a| a.spec().is_some_and(|s| s.family == Family::Unknown)
                && a.name.contains("not identified")));
        assert!(!format!("{found:?}").contains("FILLER"));
        let py = source("sample.py", "team.wrap(data)\n", rows);
        assert!(py.assets.iter().any(|a| a.name == "AES-256-GCM"));
        assert!(source("test.c", c, Functions::default()).assets.is_empty());
    }

    #[test]
    fn custom_function_errors_name_the_bad_location_without_repeating_input() {
        for (data, place) in [
            (
                r#"{"functions":[{"name":"FILLER name","algorithm":"SHA-1"}]}"#,
                "functions[0].name",
            ),
            (
                r#"{"functions":[{"name":"team","algorithm":"SHA-1"},{"name":"team","algorithm":"AES"}]}"#,
                "functions[1].name",
            ),
            (
                r#"{"functions":[{"name":"team","algorithm":""}]}"#,
                "functions[0].algorithm",
            ),
            (
                r#"{"functions":[{"name":"team","algorithm":"SHA-1","FILLER":1}]}"#,
                "line",
            ),
            (r#"{"functions":["#, "line"),
        ] {
            let err = Functions::parse(data.as_bytes(), "example.json")
                .unwrap_err()
                .to_string();
            assert!(err.contains("example.json") && err.contains(place) && !err.contains("FILLER"));
        }
    }
}
