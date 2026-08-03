use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;
use zip::read::ZipArchive;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::batch::{BatchProgress, KeySource};
use crate::{DEFAULT_HEADER, Decrypter, DecrypterError, key_hex_from_encrypted_png};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Mv,
    Mz,
}

impl EngineKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mv => "MV",
            Self::Mz => "MZ",
        }
    }

    fn marker_name(self) -> &'static str {
        match self {
            Self::Mv => "Game.rpgproject",
            Self::Mz => "game.rmmzproject",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSummary {
    pub engine: EngineInfo,
    pub copied: usize,
    pub decrypted: usize,
    pub failed: usize,
    pub duplicates_skipped: usize,
    pub key_source: Option<KeySource>,
}

#[derive(Debug)]
pub enum ProjectError {
    Decrypter(DecrypterError),
    EngineNotFound,
    Io(io::Error),
    UnsupportedEngine(String),
    UnsupportedInput(PathBuf),
    Zip(ZipError),
}

impl fmt::Display for ProjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypter(error) => error.fmt(f),
            Self::EngineNotFound => write!(
                f,
                "could not find Utils.RPGMAKER_NAME and Utils.RPGMAKER_VERSION in a JavaScript file"
            ),
            Self::Io(error) => error.fmt(f),
            Self::UnsupportedEngine(name) => write!(f, "unsupported RPG Maker engine: {name}"),
            Self::UnsupportedInput(path) => write!(
                f,
                "project input must be a directory or APK file: {}",
                path.display()
            ),
            Self::Zip(error) => error.fmt(f),
        }
    }
}

impl Error for ProjectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decrypter(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Zip(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecrypterError> for ProjectError {
    fn from(error: DecrypterError) -> Self {
        Self::Decrypter(error)
    }
}

impl From<io::Error> for ProjectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ZipError> for ProjectError {
    fn from(error: ZipError) -> Self {
        Self::Zip(error)
    }
}

pub fn convert_to_project_zip(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
) -> Result<ProjectSummary, ProjectError> {
    convert_to_project_zip_with_progress(input, output, key_hex, |_| {})
}

pub fn convert_to_project_zip_with_progress<F>(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
    mut on_progress: F,
) -> Result<ProjectSummary, ProjectError>
where
    F: FnMut(BatchProgress),
{
    if !input.is_dir() && !has_extension(input, "apk") {
        return Err(ProjectError::UnsupportedInput(input.to_path_buf()));
    }
    if output.exists() && fs::canonicalize(output)? == fs::canonicalize(input)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the output project cannot overwrite the input",
        )
        .into());
    }

    if input.is_dir() {
        convert_directory(input, output, key_hex, &mut on_progress)
    } else {
        convert_apk(input, output, key_hex, &mut on_progress)
    }
}

fn convert_directory<F: FnMut(BatchProgress)>(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
    on_progress: &mut F,
) -> Result<ProjectSummary, ProjectError> {
    let mut files = Vec::new();
    collect_files(input, output, &mut files)?;
    let mut discovery = Discovery::default();
    for path in &files {
        inspect_directory_file(path, &mut discovery)?;
    }
    let engine = discovery
        .engine
        .as_ref()
        .ok_or(ProjectError::EngineNotFound)?;
    let files: Vec<_> = files
        .into_iter()
        .filter(|path| path.starts_with(&engine.web_root))
        .collect();
    let total_bytes = files.iter().try_fold(0_u64, |total, path| {
        Ok::<_, io::Error>(total.saturating_add(path.metadata()?.len()))
    })?;
    let keys = build_keys(key_hex, &discovery)?;
    let mut summary = ProjectSummary {
        engine: engine.info.clone(),
        copied: 0,
        decrypted: 0,
        failed: 0,
        duplicates_skipped: 0,
        key_source: keys.first().map(|key| key.source),
    };
    let output_file = File::create(output)?;
    let mut writer = ZipWriter::new(output_file);
    let mut written = HashSet::new();
    write_project_marker(&mut writer, &engine.info, &mut written)?;
    let mut progress = ProjectProgress::new(files.len(), total_bytes, on_progress);

    for path in files {
        let relative = path.strip_prefix(&engine.web_root).unwrap_or(&path);
        let bytes = fs::read(&path)?;
        write_project_file(
            relative,
            bytes,
            &keys,
            &mut writer,
            &mut written,
            &mut summary,
        )?;
        progress.advance(path.metadata()?.len());
    }
    writer.finish()?;
    Ok(summary)
}

fn convert_apk<F: FnMut(BatchProgress)>(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
    on_progress: &mut F,
) -> Result<ProjectSummary, ProjectError> {
    let mut archive = ZipArchive::new(File::open(input)?)?;
    let mut discovery = Discovery::default();
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        let Some(path) = entry.enclosed_name() else {
            continue;
        };
        let size = entry.size();
        if should_inspect(&path, &discovery) {
            let mut bytes = Vec::with_capacity(size.try_into().unwrap_or(0));
            entry.read_to_end(&mut bytes)?;
            inspect_candidate(&path, &bytes, &mut discovery)?;
        }
        entries.push((path, size));
    }
    drop(archive);

    let engine = discovery
        .engine
        .as_ref()
        .ok_or(ProjectError::EngineNotFound)?;
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|(path, _)| path.starts_with(&engine.web_root))
        .collect();
    let total_bytes = entries
        .iter()
        .fold(0_u64, |total, (_, size)| total.saturating_add(*size));
    let keys = build_keys(key_hex, &discovery)?;
    let mut summary = ProjectSummary {
        engine: engine.info.clone(),
        copied: 0,
        decrypted: 0,
        failed: 0,
        duplicates_skipped: 0,
        key_source: keys.first().map(|key| key.source),
    };
    let output_file = File::create(output)?;
    let mut writer = ZipWriter::new(output_file);
    let mut written = HashSet::new();
    write_project_marker(&mut writer, &engine.info, &mut written)?;
    let mut progress = ProjectProgress::new(entries.len(), total_bytes, on_progress);
    let mut archive = ZipArchive::new(File::open(input)?)?;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        let Some(path) = entry.enclosed_name() else {
            continue;
        };
        if !path.starts_with(&engine.web_root) {
            continue;
        }
        let size = entry.size();
        let mut bytes = Vec::with_capacity(size.try_into().unwrap_or(0));
        entry.read_to_end(&mut bytes)?;
        let relative = path.strip_prefix(&engine.web_root).unwrap_or(&path);
        write_project_file(
            relative,
            bytes,
            &keys,
            &mut writer,
            &mut written,
            &mut summary,
        )?;
        progress.advance(size);
    }
    writer.finish()?;
    Ok(summary)
}

fn collect_files(
    directory: &Path,
    output: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), ProjectError> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files(&path, output, files)?;
        } else if file_type.is_file() && !same_file(&path, output) {
            files.push(path);
        }
    }
    Ok(())
}

fn inspect_directory_file(path: &Path, discovery: &mut Discovery) -> Result<(), ProjectError> {
    if !should_inspect(path, discovery) {
        return Ok(());
    }
    let bytes = fs::read(path)?;
    inspect_candidate(path, &bytes, discovery)
}

fn inspect_candidate(
    path: &Path,
    bytes: &[u8],
    discovery: &mut Discovery,
) -> Result<(), ProjectError> {
    if discovery.engine.is_none()
        && has_extension(path, "js")
        && let Some(info) = detect_engine(bytes)?
    {
        let web_root = web_root_from_script(path).ok_or(ProjectError::EngineNotFound)?;
        discovery.engine = Some(DetectedEngine { info, web_root });
    }
    if discovery.image_key.is_none()
        && ResourceType::from_path(path) == Some(ResourceType::Png)
        && bytes.starts_with(&DEFAULT_HEADER)
    {
        discovery.image_key = key_hex_from_encrypted_png(bytes, DEFAULT_HEADER.len()).ok();
    }
    if discovery.system_key.is_none() && is_system_json(path) {
        discovery.system_key = key_from_system_json(bytes);
    }
    Ok(())
}

fn should_inspect(path: &Path, discovery: &Discovery) -> bool {
    (discovery.engine.is_none() && has_extension(path, "js"))
        || (discovery.image_key.is_none()
            && ResourceType::from_path(path) == Some(ResourceType::Png))
        || (discovery.system_key.is_none() && is_system_json(path))
}

fn detect_engine(bytes: &[u8]) -> Result<Option<EngineInfo>, ProjectError> {
    let Ok(script) = std::str::from_utf8(bytes) else {
        return Ok(None);
    };
    let Some(name) = assignment_value(script, "Utils.RPGMAKER_NAME") else {
        return Ok(None);
    };
    let Some(version) = assignment_value(script, "Utils.RPGMAKER_VERSION") else {
        return Ok(None);
    };
    let kind = match name.as_str() {
        "MV" => EngineKind::Mv,
        "MZ" => EngineKind::Mz,
        _ => return Err(ProjectError::UnsupportedEngine(name)),
    };
    Ok(Some(EngineInfo { kind, version }))
}

fn assignment_value(script: &str, field: &str) -> Option<String> {
    for (position, _) in script.match_indices(field) {
        let tail = script[position + field.len()..].trim_start();
        let Some(tail) = tail.strip_prefix('=') else {
            continue;
        };
        let tail = tail.trim_start();
        let Some(quote) = tail.chars().next() else {
            continue;
        };
        if quote != '\'' && quote != '"' {
            continue;
        }
        let value = &tail[quote.len_utf8()..];
        let Some(end) = value.find(quote) else {
            continue;
        };
        return Some(value[..end].to_owned());
    }
    None
}

fn web_root_from_script(script: &Path) -> Option<PathBuf> {
    let mut directory = script.parent();
    while let Some(path) = directory {
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("js"))
        {
            return path.parent().map(Path::to_owned);
        }
        directory = path.parent();
    }
    None
}

fn build_keys(
    provided: Option<&str>,
    discovery: &Discovery,
) -> Result<Vec<KeyCandidate>, ProjectError> {
    if let Some(key) = provided {
        return Ok(vec![KeyCandidate {
            decrypter: Decrypter::new(key)?,
            source: KeySource::Provided,
        }]);
    }

    let mut keys = Vec::new();
    if let Some(key) = discovery.image_key.as_deref() {
        keys.push(KeyCandidate {
            decrypter: Decrypter::new(key)?,
            source: KeySource::EncryptedPng,
        });
    }
    if let Some(key) = discovery.system_key.as_deref()
        && discovery.image_key.as_deref() != Some(key)
    {
        keys.push(KeyCandidate {
            decrypter: Decrypter::new(key)?,
            source: KeySource::SystemJson,
        });
    }
    Ok(keys)
}

fn write_project_file<W: Write + Seek>(
    path: &Path,
    mut bytes: Vec<u8>,
    keys: &[KeyCandidate],
    writer: &mut ZipWriter<W>,
    written: &mut HashSet<String>,
    summary: &mut ProjectSummary,
) -> Result<(), ProjectError> {
    if is_project_marker(path) {
        return Ok(());
    }

    let mut output_path = path.to_path_buf();
    let mut was_decrypted = false;
    if bytes.starts_with(&DEFAULT_HEADER) {
        let Some((decrypted, resource_type)) = decrypt_resource(path, &bytes, keys)? else {
            summary.failed += 1;
            return Ok(());
        };
        bytes = decrypted;
        output_path.set_extension(resource_type.extension());
        was_decrypted = true;
    } else if is_system_json(path) {
        bytes = editable_system_json(&bytes)?;
    }

    let output_name = zip_name(&output_path);
    if !written.insert(output_name.to_ascii_lowercase()) {
        summary.duplicates_skipped += 1;
        return Ok(());
    }

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file(output_name, options)?;
    writer.write_all(&bytes)?;
    summary.copied += 1;
    if was_decrypted {
        summary.decrypted += 1;
    }
    Ok(())
}

fn decrypt_resource(
    path: &Path,
    encrypted: &[u8],
    keys: &[KeyCandidate],
) -> Result<Option<(Vec<u8>, ResourceType)>, ProjectError> {
    let expected = ResourceType::from_path(path);
    for key in keys {
        let Ok(decrypted) = key.decrypter.decrypt(encrypted, true) else {
            continue;
        };
        if let Some(resource_type) = expected.or_else(|| ResourceType::from_content(&decrypted))
            && resource_type.matches(&decrypted)
        {
            return Ok(Some((decrypted, resource_type)));
        }
    }

    if expected == Some(ResourceType::Png) {
        let key = key_hex_from_encrypted_png(encrypted, DEFAULT_HEADER.len())?;
        let decrypter = Decrypter::new(&key)?;
        let decrypted = decrypter.decrypt(encrypted, true)?;
        if ResourceType::Png.matches(&decrypted) {
            return Ok(Some((decrypted, ResourceType::Png)));
        }
    }
    Ok(None)
}

fn editable_system_json(bytes: &[u8]) -> Result<Vec<u8>, ProjectError> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut value: Value = serde_json::from_slice(bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid data/System.json: {error}"),
        )
    })?;
    let object = value.as_object_mut().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "data/System.json is not an object",
        )
    })?;
    object.insert("hasEncryptedImages".to_owned(), Value::Bool(false));
    object.insert("hasEncryptedAudio".to_owned(), Value::Bool(false));
    serde_json::to_vec(&value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()).into())
}

fn write_project_marker<W: Write + Seek>(
    writer: &mut ZipWriter<W>,
    engine: &EngineInfo,
    written: &mut HashSet<String>,
) -> Result<(), ProjectError> {
    written.insert(engine.kind.marker_name().to_ascii_lowercase());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file(engine.kind.marker_name(), options)?;
    write!(writer, "RPG{} {}", engine.kind.name(), engine.version)?;
    Ok(())
}

#[derive(Default)]
struct Discovery {
    engine: Option<DetectedEngine>,
    image_key: Option<String>,
    system_key: Option<String>,
}

struct DetectedEngine {
    info: EngineInfo,
    web_root: PathBuf,
}

struct KeyCandidate {
    decrypter: Decrypter,
    source: KeySource,
}

struct ProjectProgress<'a, F> {
    processed: usize,
    processed_bytes: u64,
    total: usize,
    total_bytes: u64,
    callback: &'a mut F,
}

impl<'a, F: FnMut(BatchProgress)> ProjectProgress<'a, F> {
    fn new(total: usize, total_bytes: u64, callback: &'a mut F) -> Self {
        callback(BatchProgress {
            processed: 0,
            total,
            processed_bytes: 0,
            total_bytes,
        });
        Self {
            processed: 0,
            processed_bytes: 0,
            total,
            total_bytes,
            callback,
        }
    }

    fn advance(&mut self, bytes: u64) {
        self.processed += 1;
        self.processed_bytes = self.processed_bytes.saturating_add(bytes);
        (self.callback)(BatchProgress {
            processed: self.processed,
            total: self.total,
            processed_bytes: self.processed_bytes,
            total_bytes: self.total_bytes,
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceType {
    M4a,
    Ogg,
    Png,
}

impl ResourceType {
    fn from_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "rpgmvp" | "png_" => Some(Self::Png),
            "rpgmvo" | "ogg_" => Some(Self::Ogg),
            "rpgmvm" | "m4a_" => Some(Self::M4a),
            _ => None,
        }
    }

    fn from_content(content: &[u8]) -> Option<Self> {
        if content.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Self::Png)
        } else if content.starts_with(b"OggS") {
            Some(Self::Ogg)
        } else if content.get(4..8) == Some(b"ftyp") {
            Some(Self::M4a)
        } else {
            None
        }
    }

    fn matches(self, content: &[u8]) -> bool {
        Self::from_content(content) == Some(self)
    }

    fn extension(self) -> &'static str {
        match self {
            Self::M4a => "m4a",
            Self::Ogg => "ogg",
            Self::Png => "png",
        }
    }
}

fn key_from_system_json(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let key = value.get("encryptionKey")?.as_str()?;
    Decrypter::new(key).ok()?;
    Some(key.to_owned())
}

fn is_system_json(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("System.json"))
        && path.parent().is_some_and(|parent| {
            parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("data"))
        })
}

fn is_project_marker(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("Game.rpgproject")
                || name.eq_ignore_ascii_case("game.rmmzproject")
        })
}

fn has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

fn same_file(path: &Path, other: &Path) -> bool {
    path.file_name() == other.file_name()
        && fs::canonicalize(path)
            .ok()
            .zip(fs::canonicalize(other).ok())
            .is_some_and(|(path, other)| path == other)
}

fn zip_name(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::{Read, Write};

    use tempfile::tempdir;
    use zip::read::ZipArchive;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::PNG_HEADER;

    const KEY: &str = "00112233445566778899aabbccddeeff";

    fn encrypted_png() -> Vec<u8> {
        let mut png = PNG_HEADER.to_vec();
        png.extend(16_u8..64);
        Decrypter::new(KEY).unwrap().encrypt(&png).unwrap()
    }

    fn encrypted_ogg() -> Vec<u8> {
        let mut ogg = b"OggS".to_vec();
        ogg.extend([0; 60]);
        Decrypter::new(KEY).unwrap().encrypt(&ogg).unwrap()
    }

    fn system_json() -> String {
        format!(r#"{{"encryptionKey":"{KEY}","hasEncryptedImages":true,"hasEncryptedAudio":true}}"#)
    }

    #[test]
    fn detects_engine_assignments_with_mixed_quotes() {
        let script = br#"
            // Utils.RPGMAKER_NAME is assigned below.
            Utils.RPGMAKER_NAME = 'MV';
            Utils.RPGMAKER_VERSION = "1.6.1";
        "#;

        assert_eq!(
            detect_engine(script).unwrap(),
            Some(EngineInfo {
                kind: EngineKind::Mv,
                version: "1.6.1".to_owned(),
            })
        );
    }

    #[test]
    fn converts_pc_mv_directory_to_editable_project() {
        let temp = tempdir().unwrap();
        let game = temp.path().join("game");
        let web = game.join("www");
        fs::create_dir_all(web.join("js")).unwrap();
        fs::create_dir_all(web.join("data")).unwrap();
        fs::create_dir_all(web.join("img/characters")).unwrap();
        fs::create_dir_all(web.join("audio/bgm")).unwrap();
        fs::write(
            web.join("js/custom-core.js"),
            "Utils.RPGMAKER_NAME = 'MV';\nUtils.RPGMAKER_VERSION = \"1.6.1\";",
        )
        .unwrap();
        fs::write(web.join("data/System.json"), system_json()).unwrap();
        fs::write(web.join("img/characters/hero.rpgmvp"), encrypted_png()).unwrap();
        fs::write(web.join("audio/bgm/theme.rpgmvo"), encrypted_ogg()).unwrap();
        fs::write(web.join("index.html"), "<!doctype html>").unwrap();
        fs::write(game.join("Game.exe"), "not part of the project").unwrap();
        let output = temp.path().join("game-project.zip");

        let summary = convert_to_project_zip(&game, &output, None).unwrap();

        assert_eq!(summary.engine.kind, EngineKind::Mv);
        assert_eq!(summary.engine.version, "1.6.1");
        assert_eq!(summary.decrypted, 2);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.key_source, Some(KeySource::EncryptedPng));

        let mut archive = ZipArchive::new(File::open(output).unwrap()).unwrap();
        let names: HashSet<_> = archive.file_names().map(str::to_owned).collect();
        assert!(names.contains("Game.rpgproject"));
        assert!(names.contains("js/custom-core.js"));
        assert!(names.contains("data/System.json"));
        assert!(names.contains("img/characters/hero.png"));
        assert!(names.contains("audio/bgm/theme.ogg"));
        assert!(!names.iter().any(|name| name.starts_with("www/")));
        assert!(!names.contains("Game.exe"));

        let mut system = String::new();
        archive
            .by_name("data/System.json")
            .unwrap()
            .read_to_string(&mut system)
            .unwrap();
        let system: Value = serde_json::from_str(&system).unwrap();
        assert_eq!(system["hasEncryptedImages"], false);
        assert_eq!(system["hasEncryptedAudio"], false);

        let mut marker = String::new();
        archive
            .by_name("Game.rpgproject")
            .unwrap()
            .read_to_string(&mut marker)
            .unwrap();
        assert_eq!(marker, "RPGMV 1.6.1");
    }

    #[test]
    fn converts_apk_mz_web_root_to_editable_project() {
        let temp = tempdir().unwrap();
        let apk_path = temp.path().join("game.apk");
        let mut apk = ZipWriter::new(File::create(&apk_path).unwrap());
        let options = SimpleFileOptions::default();
        apk.start_file("assets/www/js/engine.js", options).unwrap();
        apk.write_all(b"Utils.RPGMAKER_NAME = 'MZ';\nUtils.RPGMAKER_VERSION = \"1.8.0\";")
            .unwrap();
        apk.start_file("assets/www/data/System.json", options)
            .unwrap();
        apk.write_all(system_json().as_bytes()).unwrap();
        apk.start_file("assets/www/img/pictures/title.png_", options)
            .unwrap();
        apk.write_all(&encrypted_png()).unwrap();
        apk.start_file("assets/www/img/pictures/title.rpgmvp", options)
            .unwrap();
        apk.write_all(&encrypted_png()).unwrap();
        apk.start_file("classes.dex", options).unwrap();
        apk.write_all(b"not part of the project").unwrap();
        apk.finish().unwrap();
        let output = temp.path().join("game-project.zip");

        let summary = convert_to_project_zip(&apk_path, &output, None).unwrap();

        assert_eq!(summary.engine.kind, EngineKind::Mz);
        assert_eq!(summary.engine.version, "1.8.0");
        assert_eq!(summary.decrypted, 1);
        assert_eq!(summary.duplicates_skipped, 1);
        let mut project = ZipArchive::new(File::open(output).unwrap()).unwrap();
        assert!(project.by_name("game.rmmzproject").is_ok());
        assert!(project.by_name("img/pictures/title.png").is_ok());
        assert!(project.by_name("classes.dex").is_err());
        assert!(project.by_name("assets/www/js/engine.js").is_err());
    }
}
