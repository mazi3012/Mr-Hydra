//! Signed `head_path` checkpoint (PRD §4.8).
//!
//! After every commit the writer atomically replaces the checkpoint
//! file with `{"seq", "hash", "signature"}`, where the signature is
//! `base64(Ed25519_sign(SHA-256(JCS({"seq","hash"}))))` — the same
//! digest-signing discipline as event signatures. [`read_checkpoint`]
//! verifies the signature before trusting the contents, so a forged or
//! stale checkpoint cannot mask tail truncation.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use hydra_core::{canonicalize, sha256, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::StoreError;

/// The signed `{seq, hash}` tail checkpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct HeadCheckpoint {
    /// Tail sequence number.
    pub seq: i64,
    /// Tail event hash (64 lowercase hex).
    pub hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HeadFile {
    seq: i64,
    hash: String,
    signature: String,
}

fn signed_digest(seq: i64, hash: &str) -> Result<[u8; 32], StoreError> {
    let value = json!({ "seq": seq, "hash": hash });
    let bytes = canonicalize(&value)?;
    Ok(sha256(&bytes))
}

/// Atomically write the signed checkpoint for (`seq`, `hash`) at
/// `head_path`: write a sibling temp file, fsync, rename over the
/// target, fsync the directory. A crash at any point leaves either the
/// old or the new checkpoint — never a torn file.
///
/// # Errors
/// Returns [`StoreError`] on serialization or IO failure.
pub fn write_checkpoint(
    head_path: &Path,
    seq: i64,
    hash: &str,
    signing: &SigningKey,
) -> Result<(), StoreError> {
    let digest = signed_digest(seq, hash)?;
    let file = HeadFile {
        seq,
        hash: hash.to_owned(),
        signature: signing.sign_base64(&digest),
    };
    let text = serde_json::to_string_pretty(&file)
        .map_err(|e| StoreError::Message(format!("failed to serialize head checkpoint: {e}")))?;

    let parent = head_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp_name = head_path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    tmp_name.push_str(&format!(".tmp{}", std::process::id()));
    let tmp_path: PathBuf = parent.join(tmp_name);

    {
        let mut tmp = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        tmp.write_all(text.as_bytes())?;
        tmp.write_all(b"\n")?;
        tmp.sync_all()?;
    }
    std::fs::rename(&tmp_path, head_path)?;
    // Best-effort directory fsync (unsupported on some filesystems).
    if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Read and signature-verify the checkpoint at `head_path`.
///
/// # Errors
/// Returns [`StoreError::HeadMissing`] when the file does not exist,
/// and [`StoreError`] on malformed contents or a bad signature.
pub fn read_checkpoint(
    head_path: &Path,
    verifying: &VerifyingKey,
) -> Result<HeadCheckpoint, StoreError> {
    let raw = match std::fs::read_to_string(head_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::HeadMissing {
                path: head_path.to_path_buf(),
            });
        }
        Err(e) => return Err(StoreError::Io(e)),
    };
    let file: HeadFile = serde_json::from_str(&raw).map_err(|e| {
        StoreError::Message(format!(
            "head checkpoint at {} is malformed: {e}",
            head_path.display()
        ))
    })?;
    if file.hash.len() != 64
        || !file
            .hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::Message(format!(
            "head checkpoint at {} has invalid hash {:?} (expected 64 lowercase hex)",
            head_path.display(),
            file.hash
        )));
    }
    let digest = signed_digest(file.seq, &file.hash)?;
    verifying
        .verify_base64(&digest, &file.signature)
        .map_err(|e| {
            StoreError::Message(format!("head checkpoint signature does not verify: {e}"))
        })?;
    Ok(HeadCheckpoint {
        seq: file.seq,
        hash: file.hash,
    })
}
