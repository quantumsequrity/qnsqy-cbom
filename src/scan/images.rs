//! Recover layer order from the saved manifests, independently of the order
//! in the outer tar. A layer holds evidence ranges, never its file contents.
//! Whiteouts are applied only to lower layers of the same image.

use crate::fsio::FileView;
use crate::model::{Asset, Occurrence};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

const MAX_METADATA: usize = 1024 * 1024;
const MAX_REFERENCES: usize = 512;
// Bound repeated work when many images refer to the same large layer.
const MAX_VISITS: usize = 4 * 1024 * 1024;
/// The same for all images of one archive together.
const MAX_VISITS_IN_ALL: usize = 4 * MAX_VISITS;
/// The files at the top of an image that say what it is.
const LISTS: [&str; 3] = ["oci-layout", "index.json", "manifest.json"];

pub(super) fn empty_tar(bytes: &[u8]) -> bool {
    bytes.len() >= 1024 && bytes.iter().all(|b| *b == 0)
}

fn relative(name: &str) -> Option<&str> {
    let mut path = name;
    // What unpacks a layer puts `/etc` and `./etc` at the same place.
    while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix('/')) {
        path = rest;
    }
    // An archive label can be shortened or contain replacement characters.
    // Such a label is unsuitable for matching a deletion to another file.
    let in_volume = path.rsplit("!/").next().unwrap_or(path);
    if in_volume.starts_with("...")
        || path.contains(['?', '\u{fffd}'])
        || path.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return None;
    }
    Some(path)
}

#[derive(Default)]
pub(super) struct Layer {
    /// The files with evidence
    files: Vec<(String, Range<usize>)>,
    /// Every file, for what it replaces in the layers below
    names: BTreeSet<String>,
    hidden: BTreeSet<String>,
}

impl Layer {
    pub(super) fn record(&mut self, name: &str, range: Range<usize>, empty: bool) {
        let Some(path) = relative(name) else { return };
        if !self.names.contains(path) {
            self.names.insert(path.to_string());
        }
        if empty {
            let (dir, base) = path.rsplit_once('/').unwrap_or(("", path));
            if base == ".wh..wh..opq" {
                self.hidden.insert(dir.to_string());
            } else if let Some(leaf) = base.strip_prefix(".wh.").and_then(relative) {
                self.hidden.insert(if dir.is_empty() {
                    leaf.to_string()
                } else {
                    format!("{dir}/{leaf}")
                });
            }
        }
        if !range.is_empty() {
            self.files.push((path.to_string(), range));
        }
    }
}

#[derive(Deserialize)]
struct Docker {
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct Layout {
    #[serde(rename = "imageLayoutVersion")]
    version: String,
}

#[derive(Deserialize)]
struct Descriptor {
    digest: String,
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
}

impl Descriptor {
    /// Whether this is a layer of a file system. An image that a build
    /// service made can carry a statement about its making in the same
    /// place, which holds no files.
    fn is_layer(&self) -> bool {
        self.media_type
            .as_deref()
            .is_none_or(|kind| kind.contains(".layer.") || kind.contains(".rootfs."))
    }

    fn path(&self) -> Option<String> {
        let (algorithm, id) = self.digest.split_once(':')?;
        let size = match algorithm {
            "sha256" => 64,
            "sha512" => 128,
            _ => return None,
        };
        (id.len() == size && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("blobs/{algorithm}/{id}"))
    }
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "schemaVersion")]
    version: u32,
    manifests: Option<Vec<Descriptor>>,
    layers: Option<Vec<Descriptor>>,
}

/// What `docker save` writes into `manifest.json`, and whether it is damaged.
/// The name is common: a list that says nothing of layers is another file.
fn saved(bytes: &[u8], whole: bool) -> Option<(Vec<Docker>, bool)> {
    if first_sign(bytes) != Some(b'[') {
        return None;
    }
    if whole && bytes.len() <= MAX_METADATA {
        if let Ok(list) = serde_json::from_slice::<Vec<Docker>>(bytes) {
            return (!list.is_empty()).then_some((list, false));
        }
    }
    let has = |mark: &[u8]| bytes.windows(mark.len()).any(|part| part == mark);
    (has(br#""Layers""#) || has(br#""RepoTags""#)).then(|| (Vec::new(), true))
}

fn first_sign(bytes: &[u8]) -> Option<u8> {
    bytes.iter().copied().find(|b| !b.is_ascii_whitespace())
}

/// A path below the folder of an image.
fn under(top: &str, path: &str) -> String {
    if top.is_empty() {
        path.to_string()
    } else {
        format!("{top}/{path}")
    }
}

/// Whether a path is `blobs/ALGORITHM/NAME`, in whatever folder.
fn is_blob(path: &str) -> bool {
    path.rsplit('/').nth(2) == Some("blobs")
}

/// One folder that says that it is an image.
#[derive(Default)]
struct Top {
    /// Whether `oci-layout` is one that can be read
    layout: Option<bool>,
    /// Whether a damaged `oci-layout` is still seen to be one
    names_layout: bool,
    docker: Option<Vec<Docker>>,
    ambiguous: bool,
}

/// The images in one archive, by the folders they lie in. The files come in
/// any order, so that what belongs together is known at the end only.
#[derive(Default)]
pub(super) struct Directory {
    tops: BTreeMap<String, Top>,
    manifests: BTreeMap<String, Manifest>,
    layers: BTreeMap<String, Layer>,
    /// Paths that the archive has more than once
    twice: BTreeSet<String>,
    /// Lists of images in folders whose names are not known as a whole
    lost: Vec<String>,
    /// How many names of files the layers have
    kept: usize,
}

impl Directory {
    /// Look at one file of the archive. Of most files the first bytes say that
    /// they are no list, and no more is read.
    pub(super) fn look(&mut self, name: &str, view: &mut FileView) {
        let base = name.rsplit('/').next().unwrap_or(name);
        let head = view.head();
        let can_be_list = (LISTS.contains(&base) || is_blob(name))
            && (base == "oci-layout" || matches!(first_sign(head), Some(b'{' | b'[')));
        let wanted = can_be_list || (head.len() >= 1024 && head.iter().all(|b| *b == 0));
        if wanted && view.size() <= MAX_METADATA as u64 {
            if let Ok(Some(bytes)) = view.full(MAX_METADATA as u64) {
                self.observe(name, bytes, true);
                return;
            }
        }
        let whole = view.size() == view.head().len() as u64;
        self.observe(name, view.head(), whole);
    }

    /// Inspect only the small JSON descriptors. Image names, config,
    /// environment, labels and repository tags are not evidence.
    fn observe(&mut self, name: &str, bytes: &[u8], whole: bool) {
        let layout = || {
            whole
                && bytes.len() <= MAX_METADATA
                && serde_json::from_slice::<Layout>(bytes).is_ok_and(|l| l.version == "1.0.0")
        };
        let Some(path) = relative(name) else {
            let is_list = match name.rsplit('/').next() {
                Some("oci-layout") => layout(),
                Some("manifest.json") => saved(bytes, whole).is_some(),
                _ => false,
            };
            if is_list {
                self.lost.push(name.to_string());
            }
            return;
        };
        if crate::archive::not_opened(bytes).is_some() || (whole && empty_tar(bytes)) {
            // A layer that stays closed (it is counted), or an empty one.
            self.layer(path, Layer::default());
            return;
        }
        let (folder, base) = path.rsplit_once('/').unwrap_or(("", path));
        if base == "oci-layout" {
            let mark = b"imageLayoutVersion";
            let top = self.tops.entry(folder.to_string()).or_default();
            top.ambiguous |= top.layout.replace(layout()).is_some();
            top.names_layout |= bytes.windows(mark.len()).any(|part| part == mark);
        } else if base == "manifest.json" {
            if let Some((list, damaged)) = saved(bytes, whole) {
                let top = self.tops.entry(folder.to_string()).or_default();
                top.ambiguous |= top.docker.replace(list).is_some() || damaged;
            }
        } else if (base == "index.json" || is_blob(path))
            && whole
            && bytes.len() <= MAX_METADATA
            && first_sign(bytes) == Some(b'{')
        {
            if let Ok(doc) = serde_json::from_slice::<Manifest>(bytes) {
                if doc.version == 2
                    && (doc.manifests.is_some() || doc.layers.is_some())
                    && self.manifests.insert(path.to_string(), doc).is_some()
                {
                    self.twice.insert(path.to_string());
                }
            }
        }
    }

    /// How many saved container images the archive says that it holds.
    pub(super) fn images(&self) -> u64 {
        let is_image = |top: &&Top| top.layout == Some(true) || top.docker.is_some();
        self.tops.values().filter(is_image).count() as u64
    }

    pub(super) fn layer(&mut self, name: &str, layer: Layer) {
        let Some(path) = relative(name) else { return };
        // An image with more names than this is not worked out in any case.
        // Without the layer it is said to be read in part.
        self.kept = self
            .kept
            .saturating_add(layer.names.len() + layer.files.len() + layer.hidden.len());
        if self.kept > MAX_VISITS {
            return;
        }
        if self.layers.insert(path.to_string(), layer).is_some() {
            self.twice.insert(path.to_string());
        }
    }

    /// A layout may hold more than one platform, or a nested index.
    /// Visit a descriptor at most once even if the index has a cycle.
    fn oci(&self, top: &str) -> Option<Vec<Vec<String>>> {
        let index = under(top, "index.json");
        let blob = |d: &Descriptor| d.path().map(|path| under(top, &path));
        let mut to_visit = vec![index.clone()];
        let mut visited = BTreeSet::new();
        let mut images = Vec::new();
        let mut left = MAX_REFERENCES;
        while let Some(path) = to_visit.pop() {
            if !visited.insert(path.clone()) {
                continue;
            }
            let doc = self.manifests.get(&path)?;
            match (&doc.manifests, &doc.layers) {
                (Some(refs), None) => {
                    left = left.checked_sub(refs.len())?;
                    for d in refs.iter().rev() {
                        to_visit.push(blob(d)?);
                    }
                }
                (None, Some(refs)) if path != index => {
                    left = left.checked_sub(refs.len())?;
                    if !refs.is_empty() && !refs.iter().any(Descriptor::is_layer) {
                        continue;
                    }
                    images.push(refs.iter().map(blob).collect::<Option<Vec<_>>>()?);
                }
                _ => return None,
            }
        }
        Some(images)
    }

    /// Set the marks of every image. Returns a list of each one whose layers
    /// could not all be put in their order.
    pub(super) fn finish(self, assets: &mut [Asset]) -> Vec<String> {
        let mut left = MAX_VISITS_IN_ALL;
        let mut not_whole = Vec::new();
        for (folder, top) in &self.tops {
            if !self.finish_one(folder, top, assets, &mut left) {
                let list = if top.layout.is_some() {
                    "oci-layout"
                } else {
                    "manifest.json"
                };
                not_whole.push(under(folder, list));
            }
        }
        not_whole.extend(self.lost);
        not_whole
    }

    /// Preserve the actual member path and line. Annotate only the
    /// occurrences that came from the removed file, before asset merging.
    fn finish_one(
        &self,
        folder: &str,
        top: &Top,
        assets: &mut [Asset],
        in_all: &mut usize,
    ) -> bool {
        let images = match top.layout {
            Some(true) => self.oci(folder),
            // A file that only has the name of a layout says nothing.
            Some(false)
                if !top.names_layout
                    && top.docker.is_none()
                    && !self.manifests.contains_key(&under(folder, "index.json")) =>
            {
                return true
            }
            Some(false) => None,
            None => match &top.docker {
                None => return true,
                Some(list) => Some(
                    list.iter()
                        .map(|image| {
                            let path = |name: &String| {
                                relative(name).map_or_else(String::new, |name| under(folder, name))
                            };
                            image.layers.iter().map(path).collect()
                        })
                        .collect(),
                ),
            },
        };
        let Some(images) = images else { return false };
        // Of a file that is there twice nothing says which one was meant.
        let below = if folder.is_empty() {
            String::new()
        } else {
            format!("{folder}/")
        };
        let twice = self
            .twice
            .range(below.clone()..)
            .next()
            .is_some_and(|path| path.starts_with(&below));
        if top.ambiguous
            || twice
            || images.is_empty()
            || images.len() > MAX_REFERENCES
            || images.iter().map(Vec::len).sum::<usize>() > MAX_REFERENCES
        {
            return false;
        }
        // One physical file has one evidence range, even when a manifest
        // uses its layer at several positions or in several images.
        #[derive(Default)]
        struct Visibility {
            visible_in: Option<usize>,
            hidden_at: Option<(&'static str, usize, usize)>,
        }
        let mut visibility = BTreeMap::<(usize, usize), Visibility>::new();
        let mut whole = true;
        let start = MAX_VISITS.min(*in_all);
        let mut left = start;
        for (which, image) in images.iter().enumerate() {
            let mut hidden = BTreeMap::new();
            // Going down from the last layer: the layer that has a file, and
            // the last one that has it counts.
            let mut present: BTreeMap<&str, usize> = BTreeMap::new();
            for (order, name) in image.iter().enumerate().rev() {
                let Some(layer) = self.layers.get(name) else {
                    whole = false;
                    continue;
                };
                let Some(rest) =
                    left.checked_sub(layer.files.len() + layer.names.len() + layer.hidden.len())
                else {
                    *in_all = in_all.saturating_sub(start);
                    return false;
                };
                left = rest;
                for (file, range) in &layer.files {
                    let mut ancestor = file.as_str();
                    let removed = loop {
                        if let Some(number) = hidden.get(ancestor) {
                            break Some(number);
                        }
                        if ancestor.is_empty() {
                            break None;
                        }
                        ancestor = ancestor.rsplit_once('/').map_or("", |(dir, _)| dir);
                    };
                    let state = visibility.entry((range.start, range.end)).or_default();
                    match (removed, present.get(file.as_str())) {
                        (Some(number), _) => {
                            state.hidden_at = Some((Occurrence::REMOVED, *number, which + 1))
                        }
                        (None, Some(number)) => {
                            state.hidden_at = Some((Occurrence::REPLACED, *number, which + 1))
                        }
                        (None, None) => state.visible_in = Some(which + 1),
                    }
                }
                for path in &layer.hidden {
                    hidden.insert(path.as_str(), order + 1);
                }
                for path in &layer.names {
                    present.entry(path.as_str()).or_insert(order + 1);
                }
            }
        }
        for ((start, end), state) in visibility {
            let Some((what, number, image)) = state.hidden_at else {
                continue;
            };
            let message = match state.visible_in {
                Some(visible) => format!("visible in image {visible}, hidden at another position by layer {number} of image {image}"),
                None => format!("{what}{number} of image {image}"),
            };
            for asset in assets.get_mut(start..end).unwrap_or_default() {
                let Some(rest) = left.checked_sub(asset.occurrences.len()) else {
                    return false;
                };
                left = rest;
                for occurrence in &mut asset.occurrences {
                    let text = occurrence.context.get_or_insert_with(String::new);
                    if !text.is_empty() {
                        text.push_str(", ");
                    }
                    text.push_str(&message);
                }
            }
        }
        *in_all = in_all.saturating_sub(start - left);
        whole
    }
}

/// Images that are folders: an OCI image layout, or what `docker
/// save` writes once it is unpacked. Each has its lists at the top, and its
/// layers in files of their own, like the tar file of the same image.
#[derive(Default)]
pub(super) struct Folders(BTreeMap<PathBuf, (String, Directory)>);

impl Folders {
    /// Whether no folder with an image was found yet. Else the finds of its
    /// layers have to stay where they are, until the marks are set.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Look at one file, with what was read of it when it is a layer.
    /// `is_file` says whether there is a file at a path.
    pub(super) fn file(
        &mut self,
        path: &Path,
        is_file: &dyn Fn(&Path) -> bool,
        view: &mut FileView,
        layer: Option<Layer>,
    ) {
        let up = |steps: usize| path.ancestors().nth(steps);
        let has = |folder: &Path, name: &str| is_file(&folder.join(name));
        let in_blobs = up(2).is_some_and(|dir| dir.ends_with("blobs"));
        let is_list = LISTS.iter().any(|name| path.ends_with(name));
        // A folder without its lists is no image, whatever lies in it.
        let top = if in_blobs {
            up(3).filter(|top| has(top, "oci-layout") || has(top, "manifest.json"))
        } else if is_list {
            up(1)
        } else if layer.is_some() || crate::archive::not_opened(view.head()).is_some() {
            [up(1), up(2)]
                .into_iter()
                .flatten()
                .find(|top| has(top, "manifest.json"))
        } else {
            None
        };
        let Some((top, name)) = top.and_then(|top| Some((top, path.strip_prefix(top).ok()?)))
        else {
            return;
        };
        let Some(parts) = name
            .iter()
            .map(|part| part.to_str())
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        let name = parts.join("/");
        let (place, directory) = self.0.entry(top.to_path_buf()).or_default();
        if is_list && !in_blobs && place.is_empty() {
            *place = view.rel().to_string();
        }
        if let Some(layer) = layer {
            directory.layer(&name, layer);
        } else {
            directory.look(&name, view);
        }
    }

    /// Set the marks. Returns a list of each image whose layers could not
    /// all be put in their order.
    pub(super) fn finish(self, assets: &mut [Asset]) -> Vec<String> {
        self.0
            .into_values()
            .filter_map(|(place, directory)| {
                (!directory.finish(assets).is_empty()).then_some(place)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::archive::testing::{gzip, tar, zip_deflated, zip_stored, zstandard};
    use crate::archive::volume_of;
    use crate::model::{Inventory, Occurrence};
    use crate::scan::{scan, scan_given, Given, ScanOptions};

    const SOURCE: &[u8] = b"import hashlib\nhashlib.sha256(data)\n";
    /// Packed with a dictionary, which has the number 1.
    const ZSTD: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd, 1, 0, 1];

    fn examine(name: &str, contents: &[u8]) -> Inventory {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        scan(&[path], &ScanOptions::at(1_800_000_000)).unwrap()
    }

    fn places(inventory: &Inventory) -> Vec<(&str, bool)> {
        inventory
            .assets()
            .filter(|a| a.name == "SHA-256")
            .flat_map(|a| &a.occurrences)
            .map(|o| {
                assert_eq!(o.line, Some(2));
                (
                    o.location.as_str(),
                    o.context.as_deref().is_some_and(|s| s.contains("removed")),
                )
            })
            .collect()
    }

    #[test]
    fn docker_image_uses_manifest_order_and_keeps_the_replacement() {
        let low = tar(&[
            ("./etc/a.py", SOURCE),
            ("etc/sub/b.py", SOURCE),
            ("etc/sibling.py", SOURCE),
        ]);
        let top = gzip(
            None,
            &tar(&[
                ("etc/.wh.a.py", b""),
                ("etc/.wh.sub", b""),
                ("etc/a.py", SOURCE),
            ]),
        );
        let manifest = br#"[{"Config":"cfg.json","Layers":["low/layer.tar","top/layer.tar.gz"]}]"#;
        let saved = tar(&[
            ("top/layer.tar.gz", &top),
            ("manifest.json", manifest),
            ("low/layer.tar", &low),
        ]);
        let inv = examine("save.tar", &saved);
        let found = places(&inv);
        assert_eq!(found.len(), 4);
        assert_eq!(found.iter().filter(|(_, removed)| *removed).count(), 2);
        assert!(found
            .iter()
            .filter(|(_, removed)| *removed)
            .all(|(path, _)| path.contains("!/low/layer.tar!/") && !path.contains("sibling")));
        assert!(found
            .iter()
            .any(|(p, removed)| p.contains("!/top/layer.tar.gz!/") && !removed));
    }

    #[test]
    fn repeated_and_shared_layers_keep_settings_visible_in_any_image() {
        let low = tar(&[(
            "etc/nginx.conf",
            b"ssl_protocols TLSv1;\nssl_ciphers RC4-SHA;\n",
        )]);
        for top in [
            tar(&[("etc/.wh.nginx.conf", b"")]),
            tar(&[("etc/nginx.conf", b"worker_processes 1;\n")]),
        ] {
            for (manifest, active) in [
                (r#"[{"Layers":["a","b","a"]}]"#, true),
                (r#"[{"Layers":["a"]},{"Layers":["a","b"]}]"#, true),
                (r#"[{"Layers":["a","b"]},{"Layers":["a"]}]"#, true),
                (r#"[{"Layers":["a","b"]},{"Layers":["a","b"]}]"#, false),
            ] {
                let saved = tar(&[
                    ("a", &low),
                    ("b", &top),
                    ("manifest.json", manifest.as_bytes()),
                ]);
                let inv = examine("save.tar", &saved);
                let mut places = inv
                    .assets()
                    .flat_map(|a| &a.occurrences)
                    .filter(|o| o.location.ends_with("/nginx.conf"))
                    .peekable();
                assert!(places.peek().is_some());
                for o in places {
                    assert_eq!(o.taken_away().is_none(), active);
                    assert_eq!(
                        o.context
                            .as_deref()
                            .unwrap_or_default()
                            .contains("visible in image"),
                        active
                    );
                }
                let plan = crate::plan::build(&inv, "test.json", None, None);
                assert_eq!(
                    plan.steps
                        .iter()
                        .flat_map(|s| &s.places)
                        .any(|p| p.contains("nginx.conf")),
                    active
                );
            }
        }
    }

    #[test]
    fn repeating_an_oci_layer_after_a_whiteout_restores_its_files() {
        use sha2::{Digest, Sha256};
        let digest = |data: &[u8]| format!("{:x}", Sha256::digest(data));
        let base = tar(&[("app/a.py", SOURCE)]);
        let top = tar(&[("app/.wh.a.py", b"")]);
        let (a, b) = (digest(&base), digest(&top));
        let manifest = format!(
            r#"{{"schemaVersion":2,"layers":[{{"digest":"sha256:{a}"}},{{"digest":"sha256:{b}"}},{{"digest":"sha256:{a}"}}]}}"#
        );
        let id = digest(manifest.as_bytes());
        let index = format!(r#"{{"schemaVersion":2,"manifests":[{{"digest":"sha256:{id}"}}]}}"#);
        let image = tar(&[
            ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
            (&format!("blobs/sha256/{a}"), &base),
            (&format!("blobs/sha256/{b}"), &top),
            (&format!("blobs/sha256/{id}"), manifest.as_bytes()),
            ("index.json", index.as_bytes()),
        ]);
        let inv = examine("layout.tar", &image);
        let found = places(&inv);
        assert_eq!(found.len(), 1);
        assert!(!found[0].1);
        assert!(inv
            .assets()
            .flat_map(|a| &a.occurrences)
            .all(|o| o.taken_away().is_none()));
    }

    #[test]
    fn the_operating_system_of_an_image_is_the_one_that_no_later_layer_replaced() {
        let release = |version: &str| format!("NAME=Filler\nVERSION_ID={version}\n");
        let low = tar(&[
            ("etc/os-release", release("1").as_bytes()),
            ("srv/etc/os-release", b"NAME=Other\n"),
        ]);
        let top = tar(&[("etc/os-release", release("2").as_bytes())]);
        let manifest = br#"[{"Config":"c.json","Layers":["low/layer.tar","top/layer.tar"]}]"#;
        let inv = examine(
            "save.tar",
            &tar(&[
                ("manifest.json", manifest),
                ("low/layer.tar", &low),
                ("top/layer.tar", &top),
            ]),
        );
        let named: Vec<_> = inv
            .scan
            .systems
            .iter()
            .map(|s| (s.name.as_str(), s.version.as_deref()))
            .collect();
        assert_eq!(named, [("Filler", Some("2"))]);
        // The mark that went through the layers is no asset.
        assert!(inv.is_empty());
    }

    #[test]
    fn a_file_that_a_later_layer_replaces_is_marked() {
        const OLD: &[u8] = b"ssl_protocols TLSv1;\nssl_ciphers RC4-SHA;\n";
        let low = tar(&[("etc/nginx.conf", OLD), ("etc/other.conf", OLD)]);
        // The new file holds nothing that this tool reports.
        let top = tar(&[("./etc/nginx.conf", b"worker_processes 1;\n")]);
        let saved = tar(&[
            ("low.tar", &low),
            ("top.tar", &top),
            ("manifest.json", br#"[{"Layers":["low.tar","top.tar"]}]"#),
        ]);
        let inv = examine("save.tar", &saved);
        let mut seen = std::collections::BTreeSet::new();
        for occurrence in inv.assets().flat_map(|a| &a.occurrences) {
            let replaced = occurrence.taken_away() == Some("replaced by layer 2 of image 1");
            assert_eq!(replaced, occurrence.location.ends_with("nginx.conf"));
            assert_eq!(
                replaced,
                occurrence.place().contains("(replaced by layer 2")
            );
            seen.insert(occurrence.location.clone());
        }
        assert_eq!(seen.len(), 2);
        // What is not in force any more is no step of a plan.
        let plan = crate::plan::build(&inv, "test.json", None, None);
        let places: Vec<&String> = plan.steps.iter().flat_map(|step| &step.places).collect();
        assert!(
            places.iter().any(|p| p.contains("other.conf")),
            "{places:?}"
        );
    }

    #[test]
    fn a_statement_about_the_build_is_no_layer() {
        let layer = tar(&[("app.py", SOURCE)]);
        let image = br#"{"schemaVersion":2,"layers":[{"digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","mediaType":"application/vnd.oci.image.layer.v1.tar"}]}"#;
        let about = br#"{"schemaVersion":2,"layers":[{"digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","mediaType":"application/vnd.in-toto+json"}]}"#;
        let index = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"},{"digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444"}]}"#;
        let name = |digit: &str| format!("blobs/sha256/{}", digit.repeat(64));
        let inv = examine(
            "layout.tar",
            &tar(&[
                ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
                (&name("1"), &layer),
                (
                    &name("2"),
                    br#"{"_type":"https://in-toto.io/Statement/v0.1"}"#,
                ),
                (&name("3"), image),
                (&name("4"), about),
                ("index.json", index),
            ]),
        );
        assert_eq!(places(&inv).len(), 1);
        assert_eq!(inv.scan.partly_read, 0, "{:?}", inv.scan.partly_read_files);
    }

    #[test]
    fn an_image_that_is_too_large_to_be_held_gives_the_same() {
        // Filler that does not shrink, so that every size stays above the limit.
        let mut filler = vec![0u8; 40_000];
        let mut state = 7u32;
        for byte in &mut filler {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (state >> 16) as u8;
        }
        let low = tar(&[
            ("etc/a.py", SOURCE),
            ("etc/filler", filler.get(..9_000).unwrap()),
            ("usr/large", &filler),
            ("etc/b.py", SOURCE),
        ]);
        let top = tar(&[
            ("etc/.wh.a.py", b""),
            ("etc/b.py", SOURCE),
            ("lib/more.tar.gz", &gzip(None, &tar(&[("c.py", SOURCE)]))),
            ("usr/filler", filler.get(..9_000).unwrap()),
        ]);
        let packed_low = gzip(None, &low);
        for (first, second) in [
            (low.as_slice(), top.as_slice()),
            (packed_low.as_slice(), top.as_slice()),
        ] {
            let saved = tar(&[
                ("low", first),
                ("top", second),
                ("manifest.json", br#"[{"Layers":["low","top"]}]"#),
            ]);
            for (name, bytes) in [
                ("save.tar", saved.clone()),
                ("save.tar.gz", gzip(None, &saved)),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join(name);
                std::fs::write(&path, &bytes).unwrap();
                let held =
                    scan(std::slice::from_ref(&path), &ScanOptions::at(1_800_000_000)).unwrap();
                let mut options = ScanOptions::at(1_800_000_000);
                // Larger than what is held: the image, both layers, a file.
                options.limits.max_file_bytes = 10_000;
                options.limits.archive_max_entry_bytes = 10_000;
                options.limits.archive_max_large_bytes = 10_000;
                let passed = scan(&[path], &options).unwrap();
                let mut one = places(&held);
                let mut other = places(&passed);
                one.sort_unstable();
                other.sort_unstable();
                assert_eq!(one, other, "{name}");
                assert_eq!(one.len(), 4, "{name}: {one:?}");
                assert_eq!(one.iter().filter(|(_, removed)| *removed).count(), 1);
                assert_eq!(held.scan.partly_read, 0);
                // The one file above the limit is said.
                assert_eq!(
                    passed.scan.partly_read, 1,
                    "{:?}",
                    passed.scan.partly_read_files
                );
                assert!(passed
                    .scan
                    .limits_hit
                    .contains(crate::limits::hit::ARCHIVE_BYTES));
            }
        }
    }

    #[test]
    fn oci_image_opacity_is_scoped_to_the_directory_and_zstd_is_counted() {
        use sha2::{Digest, Sha256};
        let digest = |data: &[u8]| format!("{:x}", Sha256::digest(data));
        let base = gzip(None, &tar(&[("app/a.py", SOURCE), ("apple/b.py", SOURCE)]));
        let top = tar(&[("app/.wh..wh..opq", b""), ("app/c.py", SOURCE)]);
        let (first, second, third) = (digest(&base), digest(&top), digest(ZSTD));
        let manifest = format!(
            r#"{{"schemaVersion":2,"layers":[{{"digest":"sha256:{first}","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip"}},{{"digest":"sha256:{second}","mediaType":"application/vnd.oci.image.layer.v1.tar"}},{{"digest":"sha256:{third}","mediaType":"application/vnd.oci.image.layer.v1.tar+zstd"}}]}}"#
        );
        let id = digest(manifest.as_bytes());
        let index = format!(r#"{{"schemaVersion":2,"manifests":[{{"digest":"sha256:{id}"}}]}}"#);
        let image = tar(&[
            ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
            (&format!("blobs/sha256/{first}"), &base),
            (&format!("blobs/sha256/{second}"), &top),
            (&format!("blobs/sha256/{third}"), ZSTD),
            (&format!("blobs/sha256/{id}"), manifest.as_bytes()),
            ("index.json", index.as_bytes()),
        ]);
        let inv = examine("layout.tar", &image);
        let found = places(&inv);
        assert_eq!(found.len(), 3);
        assert!(found
            .iter()
            .any(|(p, removed)| p.contains(&first) && p.ends_with("app/a.py") && *removed));
        assert_eq!(found.iter().filter(|(_, r)| *r).count(), 1);
        let closed = inv.scan.not_opened.get("Zstandard with a dictionary");
        assert_eq!(closed, Some(&1));
    }

    /// The folder of an image gives the same as the tar file of it.
    #[test]
    fn an_image_that_is_a_folder_has_the_marks_of_its_tar_file() {
        use sha2::{Digest, Sha256};
        let digest = |data: &[u8]| format!("{:x}", Sha256::digest(data));
        let base = tar(&[("app/a.py", SOURCE), ("app/b.py", SOURCE), ("c.py", SOURCE)]);
        let top = tar(&[("app/.wh.a.py", b""), ("app/b.py", SOURCE)]);
        let (base, top) = (gzip(None, &base), zstandard(&top));
        let (first, second) = (digest(&base), digest(&top));
        let manifest = format!(
            r#"{{"schemaVersion":2,"layers":[{{"digest":"sha256:{first}","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip"}},{{"digest":"sha256:{second}","mediaType":"application/vnd.oci.image.layer.v1.tar+zstd"}}]}}"#
        );
        let id = digest(manifest.as_bytes());
        let index = format!(r#"{{"schemaVersion":2,"manifests":[{{"digest":"sha256:{id}"}}]}}"#);
        let blob = |id: &str| format!("blobs/sha256/{id}");
        let layout = vec![
            (
                "oci-layout".to_string(),
                br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
            ),
            (blob(&first), base.clone()),
            (blob(&second), top.clone()),
            (blob(&id), manifest.into_bytes()),
            ("index.json".to_string(), index.into_bytes()),
        ];
        let list = br#"[{"Config":"FILLER","Layers":["one/layer.tar","two/layer.tar"]}]"#;
        let saved = vec![
            ("one/layer.tar".to_string(), base),
            ("two/layer.tar".to_string(), top),
            ("manifest.json".to_string(), list.to_vec()),
        ];
        for image in [layout, saved] {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("some/image");
            let mut entries: Vec<(&str, &[u8])> = Vec::new();
            for (name, content) in &image {
                let file = folder.join(name);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, content).unwrap();
                entries.push((name, content));
            }
            let as_tar = examine("image.tar", &tar(&entries));
            let options = ScanOptions::at(1_800_000_000);
            let as_folder = scan(&[dir.path().to_path_buf()], &options).unwrap();
            let marks = |inventory: &Inventory, before: &str| {
                let mut all: Vec<(String, String)> = inventory
                    .assets()
                    .flat_map(|a| &a.occurrences)
                    .map(|o| {
                        let place = o.location.strip_prefix(before).unwrap().to_string();
                        (place, o.context.clone().unwrap_or_default())
                    })
                    .collect();
                all.sort();
                all
            };
            let expected = marks(&as_tar, "image.tar!/");
            assert_eq!(marks(&as_folder, "some/image/"), expected);
            let marked = |what: &str| expected.iter().filter(|(_, c)| c.contains(what)).count();
            assert!(marked(Occurrence::REMOVED) > 0 && marked(Occurrence::REPLACED) > 0);
            assert!(!as_folder.scan.is_cut_short());
            // Without one of its layers the order is not known as a whole.
            let gone = image
                .iter()
                .find(|(name, _)| name.contains(&first) || name == "one/layer.tar");
            std::fs::remove_file(folder.join(&gone.unwrap().0)).unwrap();
            let cut = scan(&[dir.path().to_path_buf()], &options).unwrap();
            assert_eq!(cut.scan.partly_read, 1);
        }
    }

    type Files = Vec<(String, Vec<u8>)>;

    /// The two layers of an image, in both of its forms. The second removes
    /// one file, a folder, and what the first has in another.
    fn both_forms() -> [Files; 2] {
        use sha2::{Digest, Sha256};
        let low = gzip(
            None,
            &tar(&[
                ("etc/a.py", SOURCE),
                ("etc/b.py", SOURCE),
                ("old/sub/c.py", SOURCE),
                ("opt/d.py", SOURCE),
            ]),
        );
        let top = tar(&[
            ("etc/.wh.a.py", b""),
            (".wh.old", b""),
            ("opt/new.py", SOURCE),
            ("opt/.wh..wh..opq", b""),
        ]);
        let mut layout: Files = Vec::new();
        let mut blob = |content: &[u8]| {
            let id = format!("{:x}", Sha256::digest(content));
            layout.push((format!("blobs/sha256/{id}"), content.to_vec()));
            id
        };
        let (first, second) = (blob(&low), blob(&top));
        let manifest = blob(
            format!(r#"{{"schemaVersion":2,"layers":[{{"digest":"sha256:{first}"}},{{"digest":"sha256:{second}"}}]}}"#).as_bytes(),
        );
        for (name, content) in [
            (
                "index.json",
                format!(r#"{{"schemaVersion":2,"manifests":[{{"digest":"sha256:{manifest}"}}]}}"#),
            ),
            (
                "oci-layout",
                r#"{"imageLayoutVersion":"1.0.0"}"#.to_string(),
            ),
        ] {
            layout.push((name.to_string(), content.into_bytes()));
        }
        let list = br#"[{"Config":"FILLER","Layers":["one/layer.tar","two/layer.tar"]}]"#;
        let saved = vec![
            ("one/layer.tar".to_string(), low),
            ("two/layer.tar".to_string(), top),
            ("manifest.json".to_string(), list.to_vec()),
        ];
        [layout, saved]
    }

    fn below(folder: &str, files: &Files) -> Files {
        let name = |name: &String| format!("{folder}{name}");
        files
            .iter()
            .map(|(path, content)| (name(path), content.clone()))
            .collect()
    }

    fn listed(files: &Files) -> Vec<(&str, &[u8])> {
        files
            .iter()
            .map(|(name, content)| (name.as_str(), content.as_slice()))
            .collect()
    }

    /// Each place with what was said of it, without the name of the layer.
    fn said(inventory: &Inventory) -> Vec<(String, String)> {
        let mut all: Vec<_> = inventory
            .assets()
            .flat_map(|a| &a.occurrences)
            .map(|o| {
                let file = o.location.rsplit("!/").next().unwrap().to_string();
                (file, o.taken_away().unwrap_or_default().to_string())
            })
            .collect();
        all.sort();
        all
    }

    fn marked() -> Vec<(String, String)> {
        let gone = "removed by layer 2 of image 1";
        [
            ("etc/a.py", gone),
            ("etc/b.py", ""),
            ("old/sub/c.py", gone),
            ("opt/d.py", gone),
            ("opt/new.py", ""),
        ]
        .map(|(file, mark)| (file.to_string(), mark.to_string()))
        .to_vec()
    }

    /// The path of the archive that holds the files: a packed one is in another.
    fn archive(name: &str) -> String {
        match name.strip_suffix(".tgz") {
            Some(stem) => format!("{name}!/{stem}.tar"),
            None => name.to_string(),
        }
    }

    /// A page in a browser is given the files of a folder, not the folder.
    #[test]
    fn an_image_whose_files_are_given_has_its_marks() {
        let given = |files: &Files| {
            let files = files
                .iter()
                .map(|(name, data)| Given::held(name, data.clone()));
            let options = ScanOptions::at(1_800_000_000);
            scan_given("image", files.collect(), &options, &mut |_, _, _| {})
        };
        for files in both_forms() {
            for folder in ["", "some/image/"] {
                let mut files = below(folder, &files);
                let inv = given(&files);
                assert_eq!(said(&inv), marked(), "{folder}");
                assert!(!inv.scan.is_incomplete(), "{folder}");
                // Without its first layer the order is not known as a whole.
                files.remove(0);
                assert_eq!(given(&files).scan.partly_read, 1, "{folder}");
            }
        }
    }

    type Pack = fn(&[(&str, &[u8])]) -> Vec<u8>;
    const PACKS: [(&str, Pack); 5] = [
        ("image.tar", tar),
        ("image.tgz", |files| gzip(None, &tar(files))),
        ("image.zip", zip_stored),
        ("packed.zip", zip_deflated),
        ("disk.img", volume_of),
    ];

    #[test]
    fn an_image_has_its_marks_in_every_folder_of_every_archive() {
        for image in both_forms() {
            for (name, pack) in PACKS {
                for folder in ["", "img/", "a/b/c/"] {
                    let files = below(folder, &image);
                    let mut backwards = files.clone();
                    backwards.reverse();
                    for files in [files, backwards] {
                        let inv = examine(name, &pack(&listed(&files)));
                        assert_eq!(said(&inv), marked(), "{name} {folder}");
                        assert_eq!(inv.scan.images, 1, "{name} {folder}");
                        assert!(!inv.scan.is_cut_short(), "{name} {folder}");
                    }
                }
            }
            // Other ways to write the same folder.
            for folder in ["./", "./img/", "/img/"] {
                let inv = examine("image.tar", &tar(&listed(&below(folder, &image))));
                assert_eq!(said(&inv), marked(), "{folder}");
                assert!(!inv.scan.is_cut_short(), "{folder}");
            }
        }
    }

    #[test]
    fn two_images_in_one_archive_do_not_touch_each_other() {
        let [layout, saved] = both_forms();
        let twice = |list: Vec<(String, String)>| {
            let mut list = [list.clone(), list].concat();
            list.sort();
            list
        };
        for (name, pack) in PACKS {
            for (one, other) in [("x/", "y/"), ("", "x/"), ("x/", "x/y/")] {
                let files = [below(one, &layout), below(other, &saved)].concat();
                let inv = examine(name, &pack(&listed(&files)));
                assert_eq!(said(&inv), twice(marked()), "{name} {one} {other}");
                assert_eq!(inv.scan.images, 2);
                assert!(!inv.scan.is_cut_short());
            }
            // One that lost a layer is said, and the other keeps its marks.
            let mut files = below("x/", &layout);
            files.extend(below("y/", &saved).into_iter().skip(1));
            let inv = examine(name, &pack(&listed(&files)));
            let mut expected = marked();
            expected.push(("opt/new.py".to_string(), String::new()));
            expected.sort();
            assert_eq!(said(&inv), expected, "{name}");
            assert_eq!(
                inv.scan.partly_read_files,
                [format!("{}!/y/manifest.json", archive(name))]
            );
        }
    }

    /// Two forms at one place are one image, as newer versions of Docker
    /// write it.
    #[test]
    fn a_layout_with_a_manifest_of_docker_beside_it_is_one_image() {
        let [layout, _] = both_forms();
        let list = format!(
            r#"[{{"Config":"FILLER","Layers":["{}","{}"]}}]"#,
            layout[0].0, layout[1].0
        );
        let mut files = below("img/", &layout);
        files.push(("img/manifest.json".to_string(), list.into_bytes()));
        for (name, pack) in PACKS {
            let inv = examine(name, &pack(&listed(&files)));
            assert_eq!(said(&inv), marked(), "{name}");
            assert_eq!((inv.scan.images, inv.scan.partly_read), (1, 0), "{name}");
        }
    }

    #[test]
    fn an_image_in_a_folder_that_is_damaged_is_said_with_its_list() {
        let unmarked = || -> Vec<_> {
            marked()
                .into_iter()
                .map(|(file, _)| (file, String::new()))
                .collect()
        };
        let [layout, saved] = both_forms();
        let without = |files: &Files, gone: &str| -> Files {
            let all = files.iter().filter(|(name, _)| name != gone);
            all.cloned().collect()
        };
        let with = |files: &Files, changed: &str, content: &[u8]| -> Files {
            let mut files = without(files, changed);
            files.push((changed.to_string(), content.to_vec()));
            files
        };
        for (what, files, list) in [
            ("no index", without(&layout, "index.json"), "oci-layout"),
            (
                "a cut index",
                with(&layout, "index.json", br#"{"schemaVersion":2,"manif"#),
                "oci-layout",
            ),
            (
                "a cut layout",
                with(&layout, "oci-layout", br#"{"imageLayoutVersion":"1.0"#),
                "oci-layout",
            ),
            (
                "an empty layout",
                with(&layout, "oci-layout", b""),
                "oci-layout",
            ),
            (
                "another version",
                with(&layout, "oci-layout", br#"{"imageLayoutVersion":"2.0.0"}"#),
                "oci-layout",
            ),
            ("no manifest", without(&layout, &layout[2].0), "oci-layout"),
            (
                "a cut list",
                with(
                    &saved,
                    "manifest.json",
                    br#"[{"Config":"FILLER","Layers":["one/la"#,
                ),
                "manifest.json",
            ),
        ] {
            for (name, pack) in PACKS {
                let inv = examine(name, &pack(&listed(&below("img/", &files))));
                assert_eq!(said(&inv), unmarked(), "{what} {name}");
                assert_eq!(
                    inv.scan.partly_read_files,
                    [format!("{}!/img/{list}", archive(name))],
                    "{what}"
                );
                // At the top it is the archive itself that is named.
                let inv = examine(name, &pack(&listed(&files)));
                assert_eq!(said(&inv), unmarked(), "{what} {name}");
                assert_eq!(inv.scan.partly_read_files, [archive(name)], "{what}");
            }
        }
        // The archive ends in the second layer: nothing says what is an image,
        // and the archive is said.
        for image in [&layout, &saved] {
            let whole = tar(&listed(&below("img/", image)));
            let end = 512 + image[0].1.len().next_multiple_of(512) + 600;
            let inv = examine("image.tar", &whole[..end]);
            assert!(said(&inv).iter().all(|(_, mark)| mark.is_empty()));
            assert_eq!(inv.scan.partly_read_files, ["image.tar"]);
        }
        // A file that is there twice: nothing says which one counts.
        let mut files = below("img/", &layout);
        files.push(files[0].clone());
        files.extend(below("other/", &saved));
        let inv = examine("image.tar", &tar(&listed(&files)));
        assert_eq!(inv.scan.partly_read_files, ["image.tar!/img/oci-layout"]);
        assert_eq!(
            said(&inv)
                .iter()
                .filter(|(_, mark)| !mark.is_empty())
                .count(),
            3
        );
    }

    #[test]
    fn a_folder_whose_name_is_not_known_is_no_silent_image() {
        let long = format!("{}/", "x".repeat(400));
        for image in both_forms() {
            for folder in ["../img/", "a//b/"] {
                let inv = examine("image.tar", &tar(&listed(&below(folder, &image))));
                assert!(said(&inv).iter().all(|(_, mark)| mark.is_empty()));
                assert_eq!(inv.scan.partly_read, 1, "{folder}");
            }
            let inv = examine("image.zip", &zip_stored(&listed(&below(&long, &image))));
            assert!(said(&inv).iter().all(|(_, mark)| mark.is_empty()));
            assert_eq!(inv.scan.partly_read, 1);
        }
    }

    /// The files of an image have common names.
    #[test]
    fn folders_that_only_look_like_an_image_are_left_alone_in_archives() {
        let first = tar(&[("a.py", SOURCE)]);
        let second = tar(&[(".wh.a.py", b"")]);
        let digit = |digit: &str| format!("blobs/sha256/{}", digit.repeat(64));
        for list in [
            (
                "site/manifest.json",
                br#"{"Layers":["one","two"]}"#.as_slice(),
            ),
            ("site/manifest.json", b"[]"),
            ("site/manifest.json", br#"[{"name":"one"},{"name":"two"}]"#),
            ("site/manifest.json", br#"[1, 2"#),
            ("site/index.json", br#"{"schemaVersion":2,"manifests":[]}"#),
            ("site/oci-layout", b"#!/bin/sh\necho layout\n"),
            ("site/oci-layout/manifest.json", b"{}"),
            ("site/my-oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
        ] {
            for (name, pack) in PACKS {
                let files = [
                    ("site/one", first.as_slice()),
                    ("site/two", &second),
                    (&digit("1"), &first),
                    (&digit("2"), &second),
                    list,
                ];
                let inv = examine(name, &pack(&files));
                let found = places(&inv);
                assert_eq!(found.len(), 2, "{name} {}", list.0);
                assert!(found.iter().all(|(_, removed)| !removed));
                assert_eq!(inv.scan.images, 0);
                assert!(!inv.scan.is_cut_short(), "{name} {}", list.0);
            }
        }
    }

    /// An image in a folder of a tar file that is too large to be held.
    #[test]
    fn an_image_in_a_folder_that_passes_by_has_its_marks() {
        for image in both_forms() {
            for (name, pack) in PACKS {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join(name);
                std::fs::write(&path, pack(&listed(&below("img/", &image)))).unwrap();
                let mut options = ScanOptions::at(1_800_000_000);
                options.limits.max_file_bytes = 1_000;
                options.limits.archive_max_entry_bytes = 1_000;
                options.limits.archive_max_large_bytes = 1_000;
                let inv = scan(&[path], &options).unwrap();
                if name.ends_with(".zip") {
                    // A large file in a ZIP file is left out, and that is said.
                    let limit = crate::limits::hit::ARCHIVE_BYTES;
                    assert!(inv.scan.limits_hit.contains(limit));
                    let list = inv.scan.partly_read_files.last().unwrap();
                    assert!(list.starts_with(&format!("{name}!/img/")), "{list}");
                    continue;
                }
                assert_eq!(said(&inv), marked(), "{name}");
                assert!(!inv.scan.is_cut_short(), "{name}");
            }
        }
    }

    /// The names of the lists are common, and mean nothing by themselves.
    #[test]
    fn folders_that_are_no_image_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let first = tar(&[("a.py", SOURCE)]);
        let second = tar(&[(".wh.a.py", b"")]);
        for (name, content) in [
            (
                "site/manifest.json",
                br#"{"name":"FILLER","icons":[]}"#.as_slice(),
            ),
            ("site/index.json", b"[1, 2]"),
            ("site/one.tar", &first),
            ("site/two.tar", &second),
            ("blobs/sha256/one", &first),
            ("blobs/sha256/two", &second),
            ("index.json", br#"{"schemaVersion":2,"manifests":[]}"#),
        ] {
            let file = dir.path().join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, content).unwrap();
        }
        let options = ScanOptions::at(1_800_000_000);
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        let found = places(&inv);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|(_, removed)| !removed));
        assert!(!inv.scan.is_cut_short());
    }

    /// A layer packed with Zstandard is opened like one packed with gzip.
    #[test]
    fn the_marks_of_a_layer_do_not_depend_on_how_it_is_packed() {
        let layers = |pack: &dyn Fn(&[u8]) -> Vec<u8>| {
            let first = pack(&tar(&[("app/a.py", SOURCE), ("apple/b.py", SOURCE)]));
            let second = pack(&tar(&[("app/.wh..wh..opq", b""), ("app/c.py", SOURCE)]));
            let manifest = br#"[{"Layers":["one","two"]}]"#;
            let image = tar(&[
                ("one", &first),
                ("two", &second),
                ("manifest.json", manifest),
            ]);
            let inv = examine("image.tar", &image);
            assert!(inv.scan.not_opened.is_empty() && inv.scan.partly_read_files.is_empty());
            let mut found: Vec<(String, bool)> = places(&inv)
                .into_iter()
                .map(|(place, removed)| {
                    let file = place.rsplit("!/").next().unwrap_or(place);
                    (file.to_string(), removed)
                })
                .collect();
            found.sort();
            found
        };
        let plain = layers(&|layer| layer.to_vec());
        assert_eq!(plain.len(), 3);
        assert_eq!(plain.iter().filter(|(_, removed)| *removed).count(), 1);
        assert_eq!(layers(&|layer| gzip(None, layer)), plain);
        assert_eq!(layers(&zstandard), plain);
    }

    #[test]
    fn ordinary_tars_and_nonempty_markers_do_not_remove_files() {
        let first = tar(&[("app.py", SOURCE)]);
        let second = tar(&[(".wh.app.py", b"FILLER"), ("../.wh.app.py", b"")]);
        let third = tar(&[(".wh.app.py", b"")]);
        for manifest in [
            br#"{"name":"FILLER","Layers":["one","three"]}"#.as_slice(),
            br#"[{"Layers":["one","two"]},{"Layers":["three"]}]"#,
        ] {
            let inv = examine(
                "ordinary.tar",
                &tar(&[
                    ("one", &first),
                    ("two", &second),
                    ("three", &third),
                    ("manifest.json", manifest),
                ]),
            );
            let found = places(&inv);
            assert_eq!(found.len(), 1);
            assert!(!found[0].1);
        }
    }

    #[test]
    fn a_missing_layer_or_bad_index_is_said_and_never_followed() {
        for contents in [
            tar(&[("manifest.json", br#"[{"Layers":["../absent.tar"]}]"#)]),
            tar(&[("manifest.json", br#"[{"Layers":42}]"#)]),
            tar(&[
                ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
                (
                    "index.json",
                    br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:../x"}]}"#,
                ),
            ]),
        ] {
            let inv = examine("missing.tar", &contents);
            assert!(inv.scan.partly_read > 0);
            assert!(places(&inv).is_empty());
        }
    }

    #[test]
    fn debian_neighbours_cannot_turn_a_fake_payload_into_a_tar() {
        let payload = tar(&[("app.py", SOURCE)]);
        let fake = package("data.tar.gz", &payload);
        let mut cut = package("data.tar.gz", &gzip(None, &payload));
        cut.truncate(cut.len() - 5);
        for input in [fake, cut] {
            let inv = examine("bad.deb", &input);
            assert!(inv.scan.partly_read > 0);
            assert!(places(&inv).is_empty());
        }
        // Without the member that makes a package it is an archive of files,
        // and what is packed in one of them is opened for what it is.
        let mut other = package("data.tar.gz", &gzip(None, &payload));
        other[8..21].copy_from_slice(b"other-filler/");
        assert_eq!(
            places(&examine("fake.deb", &other)),
            [("fake.deb!/data.tar.gz!/data.tar!/app.py", false)]
        );
        let mut other = package("data.tar.gz", &payload);
        other[8..21].copy_from_slice(b"other-filler/");
        assert_eq!(
            places(&examine("fake.deb", &other)),
            [("fake.deb!/data.tar.gz!/app.py", false)]
        );
    }

    #[test]
    fn the_archive_limits_apply_to_images_and_debian_packages() {
        let dir = tempfile::tempdir().unwrap();
        let layer = tar(&[("app.py", SOURCE)]);
        let data = package("data.tar.gz", &gzip(None, &layer));
        std::fs::write(dir.path().join("example.deb"), data).unwrap();
        std::fs::write(
            dir.path().join("save.tar"),
            tar(&[
                ("layer.tar", &layer),
                ("manifest.json", br#"[{"Layers":["layer.tar"]}]"#),
            ]),
        )
        .unwrap();
        let mut options = ScanOptions::at(1_800_000_000);
        options.limits.archive_max_depth = 1;
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        assert!(places(&inv).is_empty());
        assert!(inv
            .scan
            .limits_hit
            .contains(crate::limits::hit::ARCHIVE_DEPTH));
        options.archives = false;
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        assert!(places(&inv).is_empty());
        assert!(inv.scan.limits_hit.is_empty());
    }

    fn package(name: &str, body: &[u8]) -> Vec<u8> {
        let mut data = b"!<arch>\n".to_vec();
        let control = gzip(None, &tar(&[("control", b"Package: filler\n")]));
        for (member, contents) in [
            ("debian-binary", b"2.0\n".as_slice()),
            ("control.tar.gz", control.as_slice()),
            (name, body),
        ] {
            data.extend(
                format!(
                    "{member:<16}{:<12}{:<6}{:<6}{:<8}{:<10}",
                    0,
                    0,
                    0,
                    100644,
                    contents.len()
                )
                .as_bytes(),
            );
            data.extend([96, b'\n']);
            data.extend(contents);
            if !data.len().is_multiple_of(2) {
                data.push(b'\n');
            }
        }
        data
    }

    #[test]
    fn a_member_behind_the_data_of_a_debian_package_is_read() {
        let content = gzip(None, &tar(&[("usr/bin/app.py", SOURCE)]));
        let mut data = package("data.tar.gz", &content);
        // A signature stands there under a name like this one.
        let other = package("_more.py", SOURCE);
        let at = other.windows(8).position(|w| w == b"_more.py").unwrap();
        data.extend(&other[at..]);
        let inv = examine("signed.deb", &data);
        assert!(places(&inv)
            .iter()
            .any(|(p, _)| p.ends_with("signed.deb!/_more.py")));
        assert!(places(&inv)
            .iter()
            .any(|(p, _)| p.ends_with("usr/bin/app.py")));
        assert_eq!(inv.scan.partly_read, 0);
    }

    #[test]
    fn debian_image_data_is_opened_and_other_compression_is_said() {
        let content = gzip(None, &tar(&[("usr/bin/app.py", SOURCE)]));
        let inv = examine("example.deb", &package("data.tar.gz", &content));
        assert!(places(&inv)
            .iter()
            .any(|(p, _)| p.contains("!/data.tar.gz!/data.tar!/usr/bin/app.py")));
        assert!(inv.scan.not_opened.is_empty());
        let content = zstandard(&tar(&[("usr/bin/app.py", SOURCE)]));
        let inv = examine("new.deb", &package("data.tar.zst", &content));
        assert!(places(&inv)
            .iter()
            .any(|(p, _)| p.contains("!/data.tar.zst!/data.tar!/usr/bin/app.py")));
        assert!(inv.scan.not_opened.is_empty() && inv.scan.partly_read_files.is_empty());
        for (name, data, kind) in [
            ("data.tar.xz", b"\xfd7zXZ\0".as_slice(), "xz"),
            ("data.tar.bz2", b"BZh91AY&SY".as_slice(), "bzip2"),
        ] {
            let inv = examine("other.deb", &package(name, data));
            assert_eq!(inv.scan.not_opened.get(kind), Some(&1));
            assert!(places(&inv).is_empty());
        }
    }
}
