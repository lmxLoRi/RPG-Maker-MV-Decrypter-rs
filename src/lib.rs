use std::error::Error;
use std::fmt;

pub mod batch;
pub mod project;

pub const DEFAULT_HEADER: [u8; 16] = [
    0x52, 0x50, 0x47, 0x4d, 0x56, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub const PNG_HEADER: [u8; 16] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecrypterError {
    EmptyHeader,
    EmptyInput,
    InputTooShort { minimum: usize, actual: usize },
    InvalidHeader,
    InvalidHexKey,
    InvalidKeyLength { expected: usize, actual: usize },
    PngHeaderTooLong { maximum: usize, actual: usize },
}

impl fmt::Display for DecrypterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHeader => write!(f, "the RPG Maker header must not be empty"),
            Self::EmptyInput => write!(f, "the input file is empty"),
            Self::InputTooShort { minimum, actual } => {
                write!(
                    f,
                    "the input is too short: expected at least {minimum} bytes, got {actual}"
                )
            }
            Self::InvalidHeader => {
                write!(f, "the input does not have the expected RPG Maker header")
            }
            Self::InvalidHexKey => {
                write!(f, "the encryption key must contain only hexadecimal bytes")
            }
            Self::InvalidKeyLength { expected, actual } => write!(
                f,
                "invalid encryption key length: expected {expected} bytes, got {actual}"
            ),
            Self::PngHeaderTooLong { maximum, actual } => write!(
                f,
                "cannot restore {actual} PNG header bytes; at most {maximum} bytes are known"
            ),
        }
    }
}

impl Error for DecrypterError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypter {
    key: Vec<u8>,
    header: Vec<u8>,
}

impl Decrypter {
    pub fn new(key_hex: &str) -> Result<Self, DecrypterError> {
        Self::with_header(key_hex, DEFAULT_HEADER)
    }

    pub fn with_header(key_hex: &str, header: impl AsRef<[u8]>) -> Result<Self, DecrypterError> {
        let header = header.as_ref();
        if header.is_empty() {
            return Err(DecrypterError::EmptyHeader);
        }

        let key = decode_hex(key_hex)?;
        if key.len() != header.len() {
            return Err(DecrypterError::InvalidKeyLength {
                expected: header.len(),
                actual: key.len(),
            });
        }

        Ok(Self {
            key,
            header: header.to_vec(),
        })
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn decrypt(
        &self,
        encrypted: &[u8],
        verify_header: bool,
    ) -> Result<Vec<u8>, DecrypterError> {
        if encrypted.is_empty() {
            return Err(DecrypterError::EmptyInput);
        }

        let minimum = self.header.len() + self.key.len();
        if encrypted.len() < minimum {
            return Err(DecrypterError::InputTooShort {
                minimum,
                actual: encrypted.len(),
            });
        }
        if verify_header && !encrypted.starts_with(&self.header) {
            return Err(DecrypterError::InvalidHeader);
        }

        let mut decrypted = encrypted[self.header.len()..].to_vec();
        xor_prefix(&mut decrypted, &self.key);
        Ok(decrypted)
    }

    pub fn encrypt(&self, original: &[u8]) -> Result<Vec<u8>, DecrypterError> {
        if original.is_empty() {
            return Err(DecrypterError::EmptyInput);
        }
        if original.len() < self.key.len() {
            return Err(DecrypterError::InputTooShort {
                minimum: self.key.len(),
                actual: original.len(),
            });
        }

        let mut encrypted = Vec::with_capacity(self.header.len() + original.len());
        encrypted.extend_from_slice(&self.header);
        encrypted.extend_from_slice(original);
        xor_prefix(&mut encrypted[self.header.len()..], &self.key);
        Ok(encrypted)
    }
}

pub fn key_from_encrypted_png(
    encrypted: &[u8],
    header_len: usize,
) -> Result<Vec<u8>, DecrypterError> {
    validate_png_input(encrypted, header_len)?;

    Ok(PNG_HEADER[..header_len]
        .iter()
        .zip(&encrypted[header_len..header_len * 2])
        .map(|(plain, encrypted)| plain ^ encrypted)
        .collect())
}

pub fn key_hex_from_encrypted_png(
    encrypted: &[u8],
    header_len: usize,
) -> Result<String, DecrypterError> {
    let key = key_from_encrypted_png(encrypted, header_len)?;
    let mut output = String::with_capacity(key.len() * 2);
    for byte in key {
        use fmt::Write;
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(output)
}

pub fn restore_encrypted_png(
    encrypted: &[u8],
    header_len: usize,
) -> Result<Vec<u8>, DecrypterError> {
    validate_png_input(encrypted, header_len)?;

    let mut restored = Vec::with_capacity(encrypted.len() - header_len);
    restored.extend_from_slice(&PNG_HEADER[..header_len]);
    restored.extend_from_slice(&encrypted[header_len * 2..]);
    Ok(restored)
}

fn validate_png_input(encrypted: &[u8], header_len: usize) -> Result<(), DecrypterError> {
    if encrypted.is_empty() {
        return Err(DecrypterError::EmptyInput);
    }
    if header_len == 0 {
        return Err(DecrypterError::EmptyHeader);
    }
    if header_len > PNG_HEADER.len() {
        return Err(DecrypterError::PngHeaderTooLong {
            maximum: PNG_HEADER.len(),
            actual: header_len,
        });
    }

    let minimum = header_len * 2;
    if encrypted.len() < minimum {
        return Err(DecrypterError::InputTooShort {
            minimum,
            actual: encrypted.len(),
        });
    }
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, DecrypterError> {
    if !value.len().is_multiple_of(2) {
        return Err(DecrypterError::InvalidHexKey);
    }

    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_digit(pair[0]).ok_or(DecrypterError::InvalidHexKey)?;
            let low = hex_digit(pair[1]).ok_or(DecrypterError::InvalidHexKey)?;
            Ok(high << 4 | low)
        })
        .collect()
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn xor_prefix(bytes: &mut [u8], key: &[u8]) {
    for (byte, key_byte) in bytes.iter_mut().zip(key) {
        *byte ^= key_byte;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "00112233445566778899aabbccddeeff";

    fn png() -> Vec<u8> {
        let mut png = PNG_HEADER.to_vec();
        png.extend(16_u8..64);
        png
    }

    #[test]
    fn encrypts_using_rpg_maker_layout() {
        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        let original = png();
        let encrypted = decrypter.encrypt(&original).unwrap();

        assert_eq!(&encrypted[..16], &DEFAULT_HEADER);
        for index in 0..16 {
            assert_eq!(
                encrypted[16 + index],
                original[index] ^ decrypter.key()[index]
            );
        }
        assert_eq!(&encrypted[32..], &original[16..]);
    }

    #[test]
    fn encryption_round_trip_restores_original_file() {
        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        let original = png();
        let encrypted = decrypter.encrypt(&original).unwrap();

        assert_eq!(decrypter.decrypt(&encrypted, true).unwrap(), original);
    }

    #[test]
    fn decryption_can_optionally_ignore_a_nonstandard_header() {
        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        let original = png();
        let mut encrypted = decrypter.encrypt(&original).unwrap();
        encrypted[0] ^= 0xff;

        assert_eq!(
            decrypter.decrypt(&encrypted, true),
            Err(DecrypterError::InvalidHeader)
        );
        assert_eq!(decrypter.decrypt(&encrypted, false).unwrap(), original);
    }

    #[test]
    fn derives_key_from_encrypted_png() {
        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        let encrypted = decrypter.encrypt(&png()).unwrap();

        assert_eq!(
            key_from_encrypted_png(&encrypted, 16).unwrap(),
            decrypter.key()
        );
        assert_eq!(key_hex_from_encrypted_png(&encrypted, 16).unwrap(), KEY_HEX);
    }

    #[test]
    fn restores_png_without_a_key() {
        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        let original = png();
        let encrypted = decrypter.encrypt(&original).unwrap();

        assert_eq!(restore_encrypted_png(&encrypted, 16).unwrap(), original);
    }

    #[test]
    fn supports_custom_headers() {
        let decrypter = Decrypter::with_header("1234", [0xaa, 0xbb]).unwrap();
        let original = [1, 2, 3, 4];
        let encrypted = decrypter.encrypt(&original).unwrap();

        assert_eq!(encrypted, [0xaa, 0xbb, 0x13, 0x36, 3, 4]);
        assert_eq!(decrypter.decrypt(&encrypted, true).unwrap(), original);
    }

    #[test]
    fn rejects_invalid_keys_and_short_files() {
        assert_eq!(
            Decrypter::new("not hex").unwrap_err(),
            DecrypterError::InvalidHexKey
        );
        assert_eq!(
            Decrypter::new("00").unwrap_err(),
            DecrypterError::InvalidKeyLength {
                expected: 16,
                actual: 1,
            }
        );

        let decrypter = Decrypter::new(KEY_HEX).unwrap();
        assert_eq!(
            decrypter.encrypt(&[0; 15]),
            Err(DecrypterError::InputTooShort {
                minimum: 16,
                actual: 15,
            })
        );
    }
}
