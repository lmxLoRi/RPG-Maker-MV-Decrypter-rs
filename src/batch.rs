use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use zip::read::ZipArchive;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::{DEFAULT_HEADER, Decrypter, DecrypterError, key_hex_from_encrypted_png};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchSummary {
    pub scanned: usize,
    pub matched: usize,
    pub decrypted: usize,
    pub skipped: usize,
    pub failed: usize,
    pub key_source: Option<KeySource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Provided,
    EncryptedPng,
    SystemJson,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchProgress {
    pub processed: usize,
    pub total: usize,
    pub processed_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug)]
pub enum BatchError {
    Decrypter(DecrypterError),
    Io(io::Error),
    UnsupportedInput(PathBuf),
    Zip(ZipError),
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypter(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
            Self::UnsupportedInput(path) => write!(
                f,
                "batch input must be a directory or APK file: {}",
                path.display()
            ),
            Self::Zip(error) => error.fmt(f),
        }
    }
}

impl Error for BatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decrypter(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::UnsupportedInput(_) => None,
            Self::Zip(error) => Some(error),
        }
    }
}

impl From<DecrypterError> for BatchError {
    fn from(error: DecrypterError) -> Self {
        Self::Decrypter(error)
    }
}

impl From<io::Error> for BatchError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ZipError> for BatchError {
    fn from(error: ZipError) -> Self {
        Self::Zip(error)
    }
}

pub fn decrypt_to_zip(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
) -> Result<BatchSummary, BatchError> {
    decrypt_to_zip_with_progress(input, output, key_hex, |_| {})
}

pub fn decrypt_to_zip_with_progress<F>(
    input: &Path,
    output: &Path,
    key_hex: Option<&str>,
    mut on_progress: F,
) -> Result<BatchSummary, BatchError>
where
    F: FnMut(BatchProgress),
{
    let provided_key = key_hex.map(Decrypter::new).transpose()?;
    if !input.is_dir() && !has_extension(input, "apk") {
        return Err(BatchError::UnsupportedInput(input.to_path_buf()));
    }

    let canonical_input = fs::canonicalize(input)?;
    if output.exists() && fs::canonicalize(output)? == canonical_input {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the output archive cannot overwrite the input",
        )
        .into());
    }

    let output_file = File::create(output)?;
    let canonical_output = fs::canonicalize(output)?;
    let mut writer = ZipWriter::new(output_file);
    let discovery = if input.is_dir() {
        discover_directory(input, &canonical_output)?
    } else {
        discover_apk(input)?
    };
    let mut keys = Vec::new();
    if let Some(decrypter) = provided_key {
        keys.push(KeyCandidate {
            decrypter,
            source: KeySource::Provided,
        });
    } else {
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
    }

    let mut summary = BatchSummary {
        key_source: keys.first().map(|key| key.source),
        ..BatchSummary::default()
    };
    let total = discovery.total;
    on_progress(BatchProgress {
        processed: 0,
        total,
        processed_bytes: 0,
        total_bytes: discovery.total_bytes,
    });
    let mut progress = ProgressReporter {
        total,
        total_bytes: discovery.total_bytes,
        processed_bytes: 0,
        callback: &mut on_progress,
    };

    if input.is_dir() {
        process_directory(
            input,
            input,
            &canonical_output,
            &keys,
            &mut writer,
            &mut summary,
            &mut progress,
        )?;
    } else if has_extension(input, "apk") {
        process_apk(input, &keys, &mut writer, &mut summary, &mut progress)?;
    }

    writer.finish()?;
    Ok(summary)
}

fn process_directory<W: Write + Seek, F: FnMut(BatchProgress)>(
    root: &Path,
    directory: &Path,
    output: &Path,
    keys: &[KeyCandidate],
    writer: &mut ZipWriter<W>,
    summary: &mut BatchSummary,
    progress: &mut ProgressReporter<'_, F>,
) -> Result<(), BatchError> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;

        if file_type.is_dir() {
            process_directory(root, &path, output, keys, writer, summary, progress)?;
        } else if file_type.is_file() && !is_output_file(&path, output) {
            summary.scanned += 1;
            let file_size = entry.metadata()?.len();
            let capacity = file_size.try_into().unwrap_or(0);
            let mut file = File::open(&path)?;
            if let Some(bytes) = read_encrypted_content(&mut file, capacity)? {
                let relative = path.strip_prefix(root).unwrap_or(&path);
                process_entry(relative, &bytes, keys, writer, summary)?;
            }
            progress.report(summary.scanned, file_size);
        }
    }
    Ok(())
}

fn process_apk<W: Write + Seek, F: FnMut(BatchProgress)>(
    input: &Path,
    keys: &[KeyCandidate],
    writer: &mut ZipWriter<W>,
    summary: &mut BatchSummary,
    progress: &mut ProgressReporter<'_, F>,
) -> Result<(), BatchError> {
    let mut archive = ZipArchive::new(File::open(input)?)?;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }

        summary.scanned += 1;
        let file_size = entry.size();
        let Some(path) = entry.enclosed_name() else {
            progress.report(summary.scanned, file_size);
            continue;
        };
        let capacity = file_size.try_into().unwrap_or(0);
        if let Some(bytes) = read_encrypted_content(&mut entry, capacity)? {
            process_entry(&path, &bytes, keys, writer, summary)?;
        }
        progress.report(summary.scanned, file_size);
    }
    Ok(())
}

fn process_entry<W: Write + Seek>(
    path: &Path,
    encrypted: &[u8],
    keys: &[KeyCandidate],
    writer: &mut ZipWriter<W>,
    summary: &mut BatchSummary,
) -> Result<(), BatchError> {
    if !encrypted.starts_with(&DEFAULT_HEADER) {
        return Ok(());
    }
    summary.matched += 1;

    let resource_type = ResourceType::from_path(path);
    let mut decrypted = keys.iter().find_map(|key| {
        let decrypted = key.decrypter.decrypt(encrypted, true).ok()?;
        resource_type
            .map(|kind| kind.matches(&decrypted))
            .unwrap_or_else(|| ResourceType::from_content(&decrypted).is_some())
            .then_some(decrypted)
    });

    if decrypted.is_none() && resource_type == Some(ResourceType::Png) {
        let key = key_hex_from_encrypted_png(encrypted, DEFAULT_HEADER.len())?;
        decrypted = Decrypter::new(&key).ok().and_then(|decrypter| {
            let decrypted = decrypter.decrypt(encrypted, true).ok()?;
            ResourceType::Png.matches(&decrypted).then_some(decrypted)
        });
    }

    let Some(decrypted) = decrypted else {
        if keys.is_empty() {
            summary.skipped += 1;
        } else {
            summary.failed += 1;
        }
        return Ok(());
    };

    let resource_type = resource_type
        .or_else(|| ResourceType::from_content(&decrypted))
        .unwrap_or(ResourceType::Binary);
    let output_name = output_entry_name(path, resource_type);
    // RPG Maker resources are already compressed media; Deflate only wastes CPU here.
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file(output_name, options)?;
    writer.write_all(&decrypted)?;
    summary.decrypted += 1;
    Ok(())
}

fn read_encrypted_content<R: Read>(reader: &mut R, capacity: usize) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; DEFAULT_HEADER.len()];
    if let Err(error) = reader.read_exact(&mut header) {
        return if error.kind() == io::ErrorKind::UnexpectedEof {
            Ok(None)
        } else {
            Err(error)
        };
    }
    if header != DEFAULT_HEADER {
        return Ok(None);
    }

    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(&header);
    reader.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceType {
    Binary,
    M4a,
    Ogg,
    Png,
}

impl ResourceType {
    fn from_path(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?.to_ascii_lowercase();
        match extension.as_str() {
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
        match self {
            Self::Binary => false,
            _ => Self::from_content(content) == Some(self),
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Binary => "bin",
            Self::M4a => "m4a",
            Self::Ogg => "ogg",
            Self::Png => "png",
        }
    }
}

fn output_entry_name(path: &Path, resource_type: ResourceType) -> String {
    let mut output = path.to_path_buf();
    output.set_extension(resource_type.extension());
    output.to_string_lossy().replace('\\', "/")
}

fn has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

fn is_output_file(path: &Path, canonical_output: &Path) -> bool {
    path.file_name() == canonical_output.file_name()
        && fs::canonicalize(path).is_ok_and(|path| path == canonical_output)
}

struct ProgressReporter<'a, F> {
    total: usize,
    total_bytes: u64,
    processed_bytes: u64,
    callback: &'a mut F,
}

struct KeyCandidate {
    decrypter: Decrypter,
    source: KeySource,
}

#[derive(Default)]
struct Discovery {
    total: usize,
    total_bytes: u64,
    image_key: Option<String>,
    system_key: Option<String>,
}

impl<F: FnMut(BatchProgress)> ProgressReporter<'_, F> {
    fn report(&mut self, processed: usize, bytes: u64) {
        self.processed_bytes = self.processed_bytes.saturating_add(bytes);
        (self.callback)(BatchProgress {
            processed,
            total: self.total,
            processed_bytes: self.processed_bytes,
            total_bytes: self.total_bytes,
        });
    }
}

fn discover_directory(directory: &Path, output: &Path) -> Result<Discovery, BatchError> {
    let mut discovery = Discovery::default();
    discover_directory_into(directory, output, &mut discovery)?;
    Ok(discovery)
}

fn discover_directory_into(
    directory: &Path,
    output: &Path,
    discovery: &mut Discovery,
) -> Result<(), BatchError> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            discover_directory_into(&path, output, discovery)?;
        } else if file_type.is_file() && !is_output_file(&path, output) {
            discovery.total += 1;
            discovery.total_bytes = discovery
                .total_bytes
                .saturating_add(entry.metadata()?.len());
            if should_inspect(&path, discovery) {
                inspect_key_candidate(&path, &fs::read(&path)?, discovery);
            }
        }
    }
    Ok(())
}

fn discover_apk(input: &Path) -> Result<Discovery, BatchError> {
    let mut archive = ZipArchive::new(File::open(input)?)?;
    let mut discovery = Discovery::default();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        discovery.total += 1;
        discovery.total_bytes = discovery.total_bytes.saturating_add(entry.size());
        let Some(path) = entry.enclosed_name() else {
            continue;
        };
        if should_inspect(&path, &discovery) {
            let mut bytes = Vec::with_capacity(entry.size().try_into().unwrap_or(0));
            entry.read_to_end(&mut bytes)?;
            inspect_key_candidate(&path, &bytes, &mut discovery);
        }
    }
    Ok(discovery)
}

fn should_inspect(path: &Path, discovery: &Discovery) -> bool {
    (discovery.image_key.is_none() && ResourceType::from_path(path) == Some(ResourceType::Png))
        || (discovery.system_key.is_none() && is_system_json(path))
}

fn inspect_key_candidate(path: &Path, bytes: &[u8], discovery: &mut Discovery) {
    if discovery.image_key.is_none()
        && ResourceType::from_path(path) == Some(ResourceType::Png)
        && bytes.starts_with(&DEFAULT_HEADER)
    {
        discovery.image_key = key_hex_from_encrypted_png(bytes, DEFAULT_HEADER.len()).ok();
    }
    if discovery.system_key.is_none() && is_system_json(path) {
        discovery.system_key = key_from_system_json(bytes);
    }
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

fn key_from_system_json(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let key = value.get("encryptionKey")?.as_str()?;
    Decrypter::new(key).ok()?;
    Some(key.to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use tempfile::tempdir;
    use zip::ZipWriter;
    use zip::read::ZipArchive;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::PNG_HEADER;

    const KEY: &str = "00112233445566778899aabbccddeeff";

    fn encrypted_png() -> Vec<u8> {
        let mut original = PNG_HEADER.to_vec();
        original.extend(16_u8..64);
        Decrypter::new(KEY).unwrap().encrypt(&original).unwrap()
    }

    fn encrypted_ogg() -> Vec<u8> {
        let mut original = b"OggS".to_vec();
        original.extend([0; 60]);
        Decrypter::new(KEY).unwrap().encrypt(&original).unwrap()
    }

    #[test]
    fn directory_uses_image_key_for_all_resources() {
        let temp = tempdir().unwrap();
        let input = temp.path().join("game");
        fs::create_dir_all(input.join("audio")).unwrap();
        fs::write(input.join("picture.rpgmvp"), encrypted_png()).unwrap();
        fs::write(input.join("audio/theme.rpgmvo"), encrypted_ogg()).unwrap();
        fs::write(input.join("ignored.txt"), b"not encrypted").unwrap();
        let output = input.join("result.zip");

        let mut progress = Vec::new();
        let summary =
            decrypt_to_zip_with_progress(&input, &output, None, |state| progress.push(state))
                .unwrap();

        assert_eq!(
            summary,
            BatchSummary {
                scanned: 3,
                matched: 2,
                decrypted: 2,
                skipped: 0,
                failed: 0,
                key_source: Some(KeySource::EncryptedPng),
            }
        );
        let mut archive = ZipArchive::new(File::open(output).unwrap()).unwrap();
        assert_eq!(archive.len(), 2);
        assert!(archive.by_name("picture.png").is_ok());
        assert!(archive.by_name("audio/theme.ogg").is_ok());
        assert_eq!(
            progress.first(),
            Some(&BatchProgress {
                processed: 0,
                total: 3,
                processed_bytes: 0,
                total_bytes: 173,
            })
        );
        assert_eq!(
            progress.last(),
            Some(&BatchProgress {
                processed: 3,
                total: 3,
                processed_bytes: 173,
                total_bytes: 173,
            })
        );
    }

    #[test]
    fn apk_uses_image_key_for_images_and_audio() {
        let temp = tempdir().unwrap();
        let input = temp.path().join("game.apk");
        let file = File::create(&input).unwrap();
        let mut apk = ZipWriter::new(file);
        let options = SimpleFileOptions::default();
        apk.start_file("assets/www/img/picture.rpgmvp", options)
            .unwrap();
        apk.write_all(&encrypted_png()).unwrap();
        apk.start_file("assets/www/audio/theme.rpgmvo", options)
            .unwrap();
        apk.write_all(&encrypted_ogg()).unwrap();
        apk.start_file("assets/readme.txt", options).unwrap();
        apk.write_all(b"not encrypted").unwrap();
        apk.finish().unwrap();
        let output = temp.path().join("result.zip");

        let summary = decrypt_to_zip(&input, &output, None).unwrap();

        assert_eq!(
            summary,
            BatchSummary {
                scanned: 3,
                matched: 2,
                decrypted: 2,
                skipped: 0,
                failed: 0,
                key_source: Some(KeySource::EncryptedPng),
            }
        );
        let mut archive = ZipArchive::new(File::open(output).unwrap()).unwrap();
        let mut names = Vec::new();
        let mut contents = Vec::new();
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            assert_eq!(entry.compression(), CompressionMethod::Stored);
            names.push(entry.name().to_owned());
            let mut content = Vec::new();
            entry.read_to_end(&mut content).unwrap();
            contents.push(content);
        }
        assert_eq!(
            names,
            ["assets/www/img/picture.png", "assets/www/audio/theme.ogg"]
        );
        assert!(contents[0].starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(contents[1].starts_with(b"OggS"));
    }

    #[test]
    fn system_json_key_retries_resources_rejected_by_image_key() {
        const OTHER_KEY: &str = "ffeeddccbbaa99887766554433221100";

        let temp = tempdir().unwrap();
        let input = temp.path().join("game");
        fs::create_dir_all(input.join("data")).unwrap();
        fs::create_dir_all(input.join("audio")).unwrap();

        let mut image = PNG_HEADER.to_vec();
        image.extend(16_u8..64);
        let image = Decrypter::new(OTHER_KEY).unwrap().encrypt(&image).unwrap();
        fs::write(input.join("picture.rpgmvp"), image).unwrap();
        fs::write(input.join("audio/theme.rpgmvo"), encrypted_ogg()).unwrap();
        fs::write(
            input.join("data/System.json"),
            format!(r#"{{"encryptionKey":"{KEY}"}}"#),
        )
        .unwrap();
        let output = temp.path().join("result.zip");

        let summary = decrypt_to_zip(&input, &output, None).unwrap();

        assert_eq!(summary.decrypted, 2);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.key_source, Some(KeySource::EncryptedPng));
        let mut archive = ZipArchive::new(File::open(output).unwrap()).unwrap();
        let mut audio = archive.by_name("audio/theme.ogg").unwrap();
        let mut content = Vec::new();
        audio.read_to_end(&mut content).unwrap();
        assert!(content.starts_with(b"OggS"));
    }

    #[test]
    fn reads_key_from_system_json() {
        assert_eq!(
            key_from_system_json(format!(r#"{{"encryptionKey":"{KEY}"}}"#).as_bytes()),
            Some(KEY.to_owned())
        );
    }

    #[test]
    fn non_encrypted_files_only_read_the_magic_prefix() {
        let mut file = Cursor::new(vec![0xaa; 1024 * 1024]);

        assert_eq!(
            read_encrypted_content(&mut file, 1024 * 1024).unwrap(),
            None
        );
        assert_eq!(file.position(), DEFAULT_HEADER.len() as u64);
    }
}
