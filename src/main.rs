use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{ArgAction, Parser};
use indicatif::{ProgressBar, ProgressStyle};
use rpg_maker_mv_decrypter_rs::batch::{KeySource, decrypt_to_zip_with_progress};
use rpg_maker_mv_decrypter_rs::{Decrypter, key_hex_from_encrypted_png};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Decrypt RPG Maker MV/MZ resource files",
    disable_version_flag = true
)]
struct Cli {
    /// Print version information
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    version: Option<bool>,

    /// Encryption key override (otherwise detected from PNG or data/System.json)
    #[arg(short, long, value_name = "HEX")]
    key: Option<String>,

    /// Encrypted resource file, project directory, or APK
    input: PathBuf,

    /// Destination file or ZIP (defaults to the input directory)
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    if cli.input.is_dir() || has_extension(&cli.input, "apk") {
        let output = match cli.output {
            Some(output) => output,
            None => default_batch_output_path(&cli.input)?,
        };
        if cli.key.is_none() {
            eprintln!(
                "Note: no key provided; trying encrypted PNG files first, then data/System.json."
            );
        }

        let progress = ProgressBar::new_spinner();
        progress.enable_steady_tick(Duration::from_millis(100));
        progress.set_message("Inspecting input...");
        let bar_style = ProgressStyle::with_template(
            "{spinner:.cyan} [{bar:36.cyan/blue}] {bytes}/{total_bytes} {percent}% {bytes_per_sec} {msg}",
        )?
        .progress_chars("=> ");
        let result =
            decrypt_to_zip_with_progress(&cli.input, &output, cli.key.as_deref(), |state| {
                if state.processed == 0 {
                    progress.set_style(bar_style.clone());
                    progress.set_length(state.total_bytes);
                }
                progress.set_message(format!(
                    "Scanning and decrypting resources ({}/{})",
                    state.processed, state.total
                ));
                progress.set_position(state.processed_bytes);
            });
        let summary = match result {
            Ok(summary) => {
                progress.finish_with_message("Batch decryption complete");
                summary
            }
            Err(error) => {
                progress.abandon_with_message("Batch decryption failed");
                return Err(error.into());
            }
        };

        println!("scanned files: {}", summary.scanned);
        println!("matched encrypted resources: {}", summary.matched);
        println!("decrypted resources: {}", summary.decrypted);
        if let Some(source) = summary.key_source {
            let source = match source {
                KeySource::Provided => "command line",
                KeySource::EncryptedPng => "encrypted PNG",
                KeySource::SystemJson => "data/System.json",
            };
            println!("project key source: {source}");
        }
        if summary.skipped > 0 {
            println!(
                "skipped resources (no project key found): {}",
                summary.skipped
            );
        }
        if summary.failed > 0 {
            println!("resources that failed key validation: {}", summary.failed);
        }
        println!("output archive: {}", output.display());
        return Ok(());
    }

    let output = match cli.output {
        Some(output) => output,
        None => default_output_path(&cli.input)?,
    };
    let encrypted = fs::read(&cli.input)?;
    let key = match cli.key {
        Some(key) => key,
        None if is_encrypted_png(&cli.input) => key_hex_from_encrypted_png(&encrypted, 16)?,
        None => {
            return Err(
                "an encryption key is required for encrypted audio; use --key <HEX>".into(),
            );
        }
    };
    let decrypted = Decrypter::new(&key)?.decrypt(&encrypted, true)?;
    fs::write(&output, decrypted)?;

    println!("detected encryption key: {key}");
    println!("decrypted file: {}", output.display());
    Ok(())
}

fn default_output_path(input: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let extension = input
        .extension()
        .and_then(|extension| extension.to_str())
        .and_then(decrypted_extension)
        .ok_or_else(|| {
            format!(
                "unsupported encrypted resource extension: {}",
                input.display()
            )
        })?;

    let mut output = input.to_path_buf();
    output.set_extension(extension);
    Ok(output)
}

fn default_batch_output_path(input: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let name = if input.is_dir() {
        input.file_name()
    } else {
        input.file_stem()
    }
    .and_then(|name| name.to_str())
    .ok_or_else(|| format!("cannot determine an output name for {}", input.display()))?;

    let file_name = format!("{name}-decrypted.zip");
    Ok(input
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(file_name))
}

fn decrypted_extension(extension: &str) -> Option<&'static str> {
    match extension.to_ascii_lowercase().as_str() {
        "rpgmvp" | "png_" => Some("png"),
        "rpgmvo" | "ogg_" => Some("ogg"),
        "rpgmvm" | "m4a_" => Some("m4a"),
        _ => None,
    }
}

fn is_encrypted_png(input: &Path) -> bool {
    input
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(extension.to_ascii_lowercase().as_str(), "rpgmvp" | "png_")
        })
}

fn has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use clap::{CommandFactory, Parser};

    use super::{Cli, default_batch_output_path, default_output_path, is_encrypted_png};

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn output_is_optional() {
        let cli = Cli::try_parse_from(["decrypter", "image.rpgmvp"]).unwrap();

        assert_eq!(cli.input, PathBuf::from("image.rpgmvp"));
        assert_eq!(cli.output, None);
        assert_eq!(cli.key, None);
    }

    #[test]
    fn default_output_uses_resource_type_and_input_directory() {
        assert_eq!(
            default_output_path(Path::new("game/img/character.png_")).unwrap(),
            PathBuf::from("game/img/character.png")
        );
        assert_eq!(
            default_output_path(Path::new("game/audio/bgm/theme.rpgmvo")).unwrap(),
            PathBuf::from("game/audio/bgm/theme.ogg")
        );
        assert_eq!(
            default_output_path(Path::new("game/audio/bgm/theme.m4a_")).unwrap(),
            PathBuf::from("game/audio/bgm/theme.m4a")
        );
    }

    #[test]
    fn only_png_resources_support_automatic_key_detection() {
        assert!(is_encrypted_png(Path::new("image.rpgmvp")));
        assert!(is_encrypted_png(Path::new("image.PNG_")));
        assert!(!is_encrypted_png(Path::new("audio.rpgmvo")));
    }

    #[test]
    fn batch_output_is_created_next_to_input() {
        assert_eq!(
            default_batch_output_path(Path::new("games/example.apk")).unwrap(),
            PathBuf::from("games/example-decrypted.zip")
        );
    }
}
