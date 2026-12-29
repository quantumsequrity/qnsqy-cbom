//! The outputs of a command. Every command that writes a result writes it
//! here.

use crate::assess::policy;
use crate::destination::{Destination, LETTERS_ALIKE};
use crate::error::{terminal, Error, Result};
use crate::output::Format;
use crate::sandbox;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Where the results of a command go: the main one, and those of `--write`.
#[derive(Debug)]
pub(crate) struct Outputs {
    main: Destination,
    more: Vec<(Format, Destination)>,
}

/// The extra outputs asked for with `--write FORMAT=FILE`.
fn extra_outputs(items: &[String]) -> Result<Vec<(Format, PathBuf)>> {
    let mut list = Vec::new();
    for item in items {
        let Some((format, path)) = item.split_once('=') else {
            return Err(Error::Usage(format!(
                "--write {item:?} is not of the form FORMAT=FILE"
            )));
        };
        if path.is_empty() {
            return Err(Error::Usage(format!("--write {item:?} names no file")));
        }
        list.push((Format::parse(format)?, PathBuf::from(path)));
    }
    Ok(list)
}

/// A path to compare with others. Where large and small letters are the same
/// in the names of files, two paths that differ in them only are one.
fn alike(path: PathBuf) -> PathBuf {
    if LETTERS_ALIKE {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    } else {
        path
    }
}

impl Outputs {
    /// Look at every name before any work is done: whether a result can go
    /// there, whether two of them name one place, and whether one would
    /// replace an input. Then open the pipes and the devices among them.
    ///
    /// `inputs` are the files that the command reads, and `policies` the
    /// names given with `--policy`, of which some are files.
    pub(crate) fn of<'a>(
        main: Option<&PathBuf>,
        write: &[String],
        replace: bool,
        inputs: impl Iterator<Item = &'a PathBuf>,
        policies: &'a [String],
    ) -> Result<Self> {
        let mut outputs = Self {
            main: match main {
                Some(name) => Destination::of(name, replace)?,
                None => Destination::standard_output(),
            },
            more: extra_outputs(write)?
                .into_iter()
                .map(|(format, name)| Ok((format, Destination::of(&name, replace)?)))
                .collect::<Result<_>>()?,
        };
        if main.is_none() && write.is_empty() {
            return Ok(outputs);
        }
        let mut places = BTreeSet::new();
        for to in outputs.all() {
            if !places.insert(alike(to.resolved()?)) {
                return Err(Error::Refused(format!(
                    "two outputs name {}{}",
                    to.name().display(),
                    if to.is_standard_output() && main.is_none() {
                        ", where the main result goes; name a file for it with --output"
                    } else {
                        ""
                    }
                )));
            }
        }
        let policies = policies
            .iter()
            .filter(|name| policy::Policy::built_in(name).is_none())
            .map(Path::new);
        for path in inputs.map(PathBuf::as_path).chain(policies) {
            let resolved = alike(path.canonicalize().map_err(|e| Error::io(path, e))?);
            let input = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
            if places.contains(&resolved) || outputs.all().any(|to| to.replaces(&input)) {
                return Err(Error::Refused(format!(
                    "an output would replace an input: {}",
                    path.display()
                )));
            }
        }
        for to in
            std::iter::once(&mut outputs.main).chain(outputs.more.iter_mut().map(|m| &mut m.1))
        {
            to.open()?;
        }
        Ok(outputs)
    }

    fn all(&self) -> impl Iterator<Item = &Destination> {
        std::iter::once(&self.main).chain(self.more.iter().map(|(_, to)| to))
    }

    /// The files that are written, as the system resolves them. A scan leaves
    /// them out.
    pub(crate) fn files(&self) -> Result<Vec<PathBuf>> {
        self.all()
            .filter(|to| to.file().is_some())
            .map(Destination::resolved)
            .collect()
    }

    /// The folders in which files are written. Pipes and devices are open by
    /// now and need none.
    pub(crate) fn folders(&self) -> Vec<PathBuf> {
        self.all()
            .filter_map(Destination::file)
            .map(sandbox::folder_of)
            .collect()
    }

    /// The formats asked for with `--write`, in their order.
    pub(crate) fn formats(&self) -> impl Iterator<Item = Format> + '_ {
        self.more.iter().map(|(format, _)| *format)
    }

    /// Whether the main result goes to standard output, where no other text
    /// may stand between its lines.
    pub(crate) fn to_standard_output(&self) -> bool {
        self.main.is_standard_output()
    }

    /// Write the main result and the others, in the order of
    /// [`Outputs::formats`].
    ///
    /// Every file is first written whole beside its place, then the streams
    /// get theirs, and only then the files are put in place. So a full disk
    /// or a pipe whose reader goes away leaves no file of a command that
    /// failed, and no older file is replaced by it.
    pub(crate) fn deliver(&mut self, main: &[u8], more: &[Vec<u8>], quiet: bool) -> Result<()> {
        let others = self.more.iter_mut().map(|(_, to)| to).zip(more);
        let mut results: Vec<(&mut Destination, &[u8])> = std::iter::once((&mut self.main, main))
            .chain(others.map(|(to, bytes)| (to, bytes.as_slice())))
            .collect();
        for (to, bytes) in &mut results {
            to.prepare(bytes)?;
        }
        for files in [false, true] {
            for (to, bytes) in &mut results {
                if to.file().is_some() != files {
                    continue;
                }
                to.write(bytes)?;
                if !quiet && !to.is_standard_output() {
                    eprintln!("wrote {}", terminal(&to.name().display().to_string()));
                }
            }
        }
        Ok(())
    }
}
