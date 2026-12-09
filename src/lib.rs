use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const GENESIS_HASH: &str = "GENESIS";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    AssetCreated,
    AssetUpdated,
    Published,
    PublicationRetracted,
}

impl AuditAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::AssetCreated => "asset_created",
            Self::AssetUpdated => "asset_updated",
            Self::Published => "published",
            Self::PublicationRetracted => "publication_retracted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub occurred_at: String,
    pub actor: String,
    pub action: AuditAction,
    pub asset_id: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub occurred_at: String,
    pub actor: String,
    pub action: AuditAction,
    pub asset_id: String,
    pub description: String,
    pub content_sha256: String,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
    InvalidSequence { index: usize },
    PreviousHashMismatch { index: usize },
    HashMismatch { index: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyField,
    SequenceOverflow,
    Io(String),
    InvalidRecord { line: usize },
    Integrity(IntegrityError),
}

#[derive(Debug, Default)]
pub struct AuditRegistry {
    entries: Vec<AuditEntry>,
    file_path: Option<PathBuf>,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a newline-delimited JSON audit log, verifying its complete chain.
    /// A missing file is treated as an empty registry and created on first append.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        let mut registry = Self {
            entries: Vec::new(),
            file_path: Some(path.clone()),
        };
        match File::open(&path) {
            Ok(file) => {
                for (line_index, line) in BufReader::new(file).lines().enumerate() {
                    let line = line.map_err(io_error)?;
                    let entry =
                        serde_json::from_str(&line).map_err(|_| AuditError::InvalidRecord {
                            line: line_index + 1,
                        })?;
                    registry.entries.push(entry);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(error)),
        }
        verify_chain(&registry.entries).map_err(AuditError::Integrity)?;
        Ok(registry)
    }

    /// Appends a content fingerprint and event metadata to the registry.
    /// File-backed registries flush the new record before exposing it in memory.
    pub fn append(&mut self, event: AuditEvent, content: &[u8]) -> Result<&AuditEntry, AuditError> {
        if event.occurred_at.trim().is_empty()
            || event.actor.trim().is_empty()
            || event.asset_id.trim().is_empty()
            || event.description.trim().is_empty()
        {
            return Err(AuditError::EmptyField);
        }

        let sequence = self
            .entries
            .last()
            .map_or(Some(1), |entry| entry.sequence.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self
            .entries
            .last()
            .map_or(GENESIS_HASH, |entry| entry.hash.as_str())
            .to_owned();
        let content_sha256 = sha256_hex(content);
        let mut entry = AuditEntry {
            sequence,
            occurred_at: event.occurred_at,
            actor: event.actor,
            action: event.action,
            asset_id: event.asset_id,
            description: event.description,
            content_sha256,
            previous_hash,
            hash: String::new(),
        };
        entry.hash = entry_hash(&entry);

        if let Some(path) = &self.file_path {
            let serialized =
                serde_json::to_vec(&entry).map_err(|error| AuditError::Io(error.to_string()))?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(io_error)?;
            file.write_all(&serialized).map_err(io_error)?;
            file.write_all(b"\n").map_err(io_error)?;
            file.sync_data().map_err(io_error)?;
        }

        self.entries.push(entry);
        Ok(self.entries.last().expect("entry was appended"))
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn verify(&self) -> Result<(), IntegrityError> {
        verify_chain(&self.entries)
    }

    /// Returns whether a supplied artifact matches the digest recorded at a sequence.
    pub fn payload_matches(&self, sequence: u64, content: &[u8]) -> Option<bool> {
        self.entries
            .get(usize::try_from(sequence.checked_sub(1)?).ok()?)
            .map(|entry| entry.content_sha256 == sha256_hex(content))
    }
}

pub fn verify_chain(entries: &[AuditEntry]) -> Result<(), IntegrityError> {
    let mut previous_hash = GENESIS_HASH;
    for (index, entry) in entries.iter().enumerate() {
        if entry.sequence != index as u64 + 1 {
            return Err(IntegrityError::InvalidSequence { index });
        }
        if entry.previous_hash != previous_hash {
            return Err(IntegrityError::PreviousHashMismatch { index });
        }
        if entry.hash != entry_hash(entry) {
            return Err(IntegrityError::HashMismatch { index });
        }
        previous_hash = &entry.hash;
    }
    Ok(())
}

fn entry_hash(entry: &AuditEntry) -> String {
    let mut digest = Sha256::new();
    let sequence = entry.sequence.to_be_bytes();
    let action = entry.action.as_str();
    for field in [
        sequence.as_slice(),
        entry.occurred_at.as_bytes(),
        entry.actor.as_bytes(),
        action.as_bytes(),
        entry.asset_id.as_bytes(),
        entry.description.as_bytes(),
        entry.content_sha256.as_bytes(),
        entry.previous_hash.as_bytes(),
    ] {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field);
    }
    encode_hex(&digest.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

fn io_error(error: std::io::Error) -> AuditError {
    AuditError::Io(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        AuditAction, AuditEntry, AuditError, AuditEvent, AuditRegistry, IntegrityError,
        verify_chain,
    };
    use std::fs;

    fn event(action: AuditAction, asset_id: &str, description: &str) -> AuditEvent {
        AuditEvent {
            occurred_at: "2026-12-09T01:00:00Z".into(),
            actor: "editor-17".into(),
            action,
            asset_id: asset_id.into(),
            description: description.into(),
        }
    }

    #[test]
    fn records_asset_and_publication_events_in_a_verifiable_chain() {
        let mut registry = AuditRegistry::new();
        registry
            .append(
                event(AuditAction::AssetUpdated, "poster-7", "Updated artwork"),
                b"image version 2",
            )
            .expect("asset event");
        registry
            .append(
                event(AuditAction::Published, "poster-7", "Published campaign"),
                b"image version 2",
            )
            .expect("publication event");

        assert_eq!(registry.entries()[0].sequence, 1);
        assert_eq!(
            registry.entries()[1].previous_hash,
            registry.entries()[0].hash
        );
        assert!(registry.verify().is_ok());
        assert_eq!(registry.payload_matches(1, b"image version 2"), Some(true));
        assert_eq!(registry.payload_matches(2, b"changed asset"), Some(false));
        assert_eq!(registry.payload_matches(3, b"image version 2"), None);
    }

    #[test]
    fn rejects_empty_metadata_without_appending() {
        let mut registry = AuditRegistry::new();
        let mut invalid = event(AuditAction::Published, "poster-7", "Publish");
        invalid.actor = " ".into();
        assert_eq!(
            registry.append(invalid, b"asset"),
            Err(AuditError::EmptyField)
        );
        assert!(registry.entries().is_empty());
    }

    #[test]
    fn detects_modified_records_and_broken_links() {
        let mut registry = AuditRegistry::new();
        registry
            .append(
                event(AuditAction::AssetCreated, "clip-3", "Ingested clip"),
                b"clip bytes",
            )
            .expect("event");
        registry
            .append(
                event(AuditAction::Published, "clip-3", "Released clip"),
                b"clip bytes",
            )
            .expect("event");

        let mut changed = registry.entries().to_vec();
        changed[0].description = "rewritten history".into();
        assert_eq!(
            verify_chain(&changed),
            Err(IntegrityError::HashMismatch { index: 0 })
        );

        let mut relinked = registry.entries().to_vec();
        relinked[1].previous_hash = "forged-link".into();
        assert_eq!(
            verify_chain(&relinked),
            Err(IntegrityError::PreviousHashMismatch { index: 1 })
        );

        let mut renumbered = registry.entries().to_vec();
        renumbered[1].sequence = 4;
        assert_eq!(
            verify_chain(&renumbered),
            Err(IntegrityError::InvalidSequence { index: 1 })
        );
    }

    #[test]
    fn persists_appends_and_verifies_the_log_when_reopened() {
        let path = std::env::current_dir()
            .expect("project directory")
            .join("target")
            .join(format!(
                "media-audit-registry-test-{}.jsonl",
                std::process::id()
            ));
        let _ = fs::remove_file(&path);

        {
            let mut registry = AuditRegistry::open(&path).expect("new log");
            registry
                .append(
                    event(AuditAction::AssetCreated, "asset-1", "Imported source"),
                    b"source bytes",
                )
                .expect("durable append");
        }
        let reopened = AuditRegistry::open(&path).expect("verified log");
        assert_eq!(reopened.entries().len(), 1);
        assert_eq!(reopened.entries()[0].action, AuditAction::AssetCreated);
        assert_eq!(reopened.payload_matches(1, b"source bytes"), Some(true));
        fs::remove_file(path).expect("remove test log");
    }

    #[test]
    fn rejects_a_tampered_persisted_log() {
        let path = std::env::current_dir()
            .expect("project directory")
            .join("target")
            .join(format!(
                "media-audit-registry-tamper-test-{}.jsonl",
                std::process::id()
            ));
        let mut entry = AuditEntry {
            sequence: 1,
            occurred_at: "2026-12-09T01:00:00Z".into(),
            actor: "editor-17".into(),
            action: AuditAction::Published,
            asset_id: "asset-1".into(),
            description: "Published".into(),
            content_sha256: "invalid".into(),
            previous_hash: "GENESIS".into(),
            hash: "forged".into(),
        };
        entry.description = "edited".into();
        assert_eq!(
            verify_chain(std::slice::from_ref(&entry)),
            Err(IntegrityError::HashMismatch { index: 0 })
        );
        fs::write(
            &path,
            format!(
                "{}\n",
                serde_json::to_string(&entry).expect("serialize entry")
            ),
        )
        .expect("write corrupted test log");
        assert_eq!(
            AuditRegistry::open(&path).err(),
            Some(AuditError::Integrity(IntegrityError::HashMismatch {
                index: 0
            }))
        );
        fs::remove_file(path).expect("remove test log");
    }
}
