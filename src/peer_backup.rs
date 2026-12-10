use hbb_common::{
    anyhow::{anyhow, bail, Context},
    chrono::Utc,
    config::{common_load, LocalConfig, PeerConfig},
    log, serde_json,
    sodiumoxide::{
        self, base64,
        crypto::{pwhash::argon2id13, secretbox},
    },
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    time::UNIX_EPOCH,
};

pub const BACKUP_FORMAT: &str = "rustdesk-peer-backup";
pub const BACKUP_VERSION: u32 = 1;
const KDF_ARGON2ID_INTERACTIVE: &str = "argon2id13-interactive";
const CIPHER_XSALSA20_POLY1305: &str = "xsalsa20poly1305";

const SENSITIVE_PEER_OPTION_KEYS: &[&str] = &["rdp_password", "os-username", "os-password"];
const EXCLUDED_LOCAL_OPTION_KEYS: &[&str] = &[
    "access_token",
    "user_info",
    "strategy_timestamp",
    "video-save-directory",
    "stop-service",
];

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
struct RawLocalConfig {
    #[serde(default)]
    remote_id: String,
    #[serde(default)]
    kb_layout_type: String,
    #[serde(default)]
    fav: Vec<String>,
    #[serde(default)]
    options: HashMap<String, String>,
    #[serde(default)]
    ui_flutter: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportOptions {
    #[serde(default = "default_true")]
    pub include_peers: bool,
    #[serde(default = "default_true")]
    pub include_local_prefs: bool,
    #[serde(default)]
    pub include_passwords: bool,
    #[serde(default)]
    pub passphrase: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            include_peers: true,
            include_local_prefs: true,
            include_passwords: false,
            passphrase: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportOptions {
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "default_merge_mode")]
    pub mode: String, // "merge" | "replace"
    #[serde(default = "default_true")]
    pub import_peers: bool,
    #[serde(default = "default_true")]
    pub import_local_prefs: bool,
    #[serde(default = "default_true")]
    pub import_passwords: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            passphrase: String::new(),
            mode: default_merge_mode(),
            import_peers: true,
            import_local_prefs: true,
            import_passwords: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_merge_mode() -> String {
    "merge".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedPeer {
    pub id: String,
    #[serde(default)]
    pub modified_ms: u64,
    pub config: PeerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ExportedLocalPrefs {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kb_layout_type: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub options: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub ui_flutter: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeerBackupPayload {
    #[serde(default)]
    pub peers: Vec<ExportedPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorites: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_prefs: Option<ExportedLocalPrefs>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerBackupFile {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub source_os: String,
    pub app_version: String,
    pub encrypted: bool,
    pub has_passwords: bool,
    pub peer_count: usize,
    pub fav_count: usize,
    pub has_local_prefs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<PeerBackupPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResult {
    pub ok: bool,
    pub peer_count: usize,
    pub fav_count: usize,
    pub passwords_exported: usize,
    pub encrypted: bool,
    pub has_passwords: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectResult {
    pub ok: bool,
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub source_os: String,
    pub app_version: String,
    pub encrypted: bool,
    pub has_passwords: bool,
    pub peer_count: usize,
    pub fav_count: usize,
    pub has_local_prefs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub ok: bool,
    pub peers_imported: usize,
    pub peers_updated: usize,
    pub peers_skipped: usize,
    pub passwords_imported: usize,
    pub favs_imported: usize,
    pub local_prefs_applied: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ErrorResult {
    ok: bool,
    error: String,
}

fn init_crypto() -> ResultType<()> {
    sodiumoxide::init().map_err(|_| anyhow!("Failed to initialize cryptographic library"))
}

fn is_excluded_local_option(key: &str) -> bool {
    EXCLUDED_LOCAL_OPTION_KEYS.contains(&key)
}

fn is_excluded_ui_flutter_key(key: &str) -> bool {
    key.starts_with("wm_")
}

fn is_valid_peer_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty() && trimmed != "." && trimmed != ".."
}

fn peer_has_credentials(cfg: &PeerConfig) -> bool {
    if !cfg.password.is_empty() {
        return true;
    }
    SENSITIVE_PEER_OPTION_KEYS
        .iter()
        .any(|k| cfg.options.get(*k).map(|v| !v.is_empty()).unwrap_or(false))
}

fn strip_peer_credentials(cfg: &mut PeerConfig) {
    cfg.password.clear();
    cfg.trusted_device_v2.clear();
    for key in SENSITIVE_PEER_OPTION_KEYS {
        cfg.options.remove(*key);
    }
}

fn sanitize_peer_for_export(cfg: &mut PeerConfig, include_passwords: bool) {
    // Never export device trust tokens, transient file transfer paths, or monitor-specific window geometry.
    cfg.trusted_device_v2.clear();
    cfg.transfer.write_jobs.clear();
    cfg.transfer.read_jobs.clear();
    cfg.size = (0, 0, 0, 0);
    cfg.size_ft = (0, 0, 0, 0);
    cfg.size_pf = (0, 0, 0, 0);
    if !include_passwords {
        strip_peer_credentials(cfg);
    }
}

fn derive_secretbox_key(passphrase: &str, salt: &argon2id13::Salt) -> ResultType<secretbox::Key> {
    let mut key_bytes = [0u8; secretbox::KEYBYTES];
    argon2id13::derive_key(
        &mut key_bytes,
        passphrase.as_bytes(),
        salt,
        argon2id13::OPSLIMIT_INTERACTIVE,
        argon2id13::MEMLIMIT_INTERACTIVE,
    )
    .map_err(|_| anyhow!("Failed to derive encryption key from passphrase"))?;
    secretbox::Key::from_slice(&key_bytes).ok_or_else(|| anyhow!("Derived key length mismatch"))
}

pub fn encode_backup_file(
    payload: PeerBackupPayload,
    has_passwords: bool,
    passphrase: &str,
) -> ResultType<PeerBackupFile> {
    if has_passwords && passphrase.is_empty() {
        bail!("A passphrase is required when exporting saved passwords");
    }

    let peer_count = payload.peers.len();
    let fav_count = payload.favorites.as_ref().map(|f| f.len()).unwrap_or(0);
    let has_local_prefs = payload.local_prefs.is_some();
    let exported_at = Utc::now().to_rfc3339();
    let source_os = std::env::consts::OS.to_owned();
    let app_version = crate::VERSION.to_owned();

    if passphrase.is_empty() {
        Ok(PeerBackupFile {
            format: BACKUP_FORMAT.to_owned(),
            version: BACKUP_VERSION,
            exported_at,
            source_os,
            app_version,
            encrypted: false,
            has_passwords: false,
            peer_count,
            fav_count,
            has_local_prefs,
            kdf: None,
            cipher: None,
            salt: None,
            nonce: None,
            ciphertext: None,
            payload: Some(payload),
        })
    } else {
        init_crypto()?;
        let plaintext =
            serde_json::to_vec(&payload).context("Failed to serialize backup payload")?;
        let salt = argon2id13::gen_salt();
        let key = derive_secretbox_key(passphrase, &salt)?;
        let nonce = secretbox::gen_nonce();
        let sealed = secretbox::seal(&plaintext, &nonce, &key);

        Ok(PeerBackupFile {
            format: BACKUP_FORMAT.to_owned(),
            version: BACKUP_VERSION,
            exported_at,
            source_os,
            app_version,
            encrypted: true,
            has_passwords,
            peer_count,
            fav_count,
            has_local_prefs,
            kdf: Some(KDF_ARGON2ID_INTERACTIVE.to_owned()),
            cipher: Some(CIPHER_XSALSA20_POLY1305.to_owned()),
            salt: Some(base64::encode(salt.0, base64::Variant::Original)),
            nonce: Some(base64::encode(nonce.0, base64::Variant::Original)),
            ciphertext: Some(base64::encode(sealed, base64::Variant::Original)),
            payload: None,
        })
    }
}

pub fn decode_backup_payload(
    backup: &PeerBackupFile,
    passphrase: &str,
) -> ResultType<PeerBackupPayload> {
    validate_backup_header(backup)?;
    if !backup.encrypted {
        return backup
            .payload
            .clone()
            .ok_or_else(|| anyhow!("Backup file is missing payload data"));
    }

    if passphrase.is_empty() {
        bail!("Passphrase is required to decrypt this backup file");
    }

    init_crypto()?;

    let kdf = backup.kdf.as_deref().unwrap_or("");
    let cipher = backup.cipher.as_deref().unwrap_or("");
    if kdf != KDF_ARGON2ID_INTERACTIVE || cipher != CIPHER_XSALSA20_POLY1305 {
        bail!("Unsupported encryption format ({}/{})", kdf, cipher);
    }

    let salt_b64 = backup
        .salt
        .as_deref()
        .ok_or_else(|| anyhow!("Backup file is missing salt"))?;
    let nonce_b64 = backup
        .nonce
        .as_deref()
        .ok_or_else(|| anyhow!("Backup file is missing nonce"))?;
    let ct_b64 = backup
        .ciphertext
        .as_deref()
        .ok_or_else(|| anyhow!("Backup file is missing ciphertext"))?;

    let salt_bytes = base64::decode(salt_b64, base64::Variant::Original)
        .map_err(|_| anyhow!("Invalid base64 salt in backup file"))?;
    let salt = argon2id13::Salt::from_slice(&salt_bytes)
        .ok_or_else(|| anyhow!("Invalid salt length in backup file"))?;

    let nonce_bytes = base64::decode(nonce_b64, base64::Variant::Original)
        .map_err(|_| anyhow!("Invalid base64 nonce in backup file"))?;
    let nonce = secretbox::Nonce::from_slice(&nonce_bytes)
        .ok_or_else(|| anyhow!("Invalid nonce length in backup file"))?;

    let ciphertext = base64::decode(ct_b64, base64::Variant::Original)
        .map_err(|_| anyhow!("Invalid base64 ciphertext in backup file"))?;

    let key = derive_secretbox_key(passphrase, &salt)?;
    let plaintext = secretbox::open(&ciphertext, &nonce, &key)
        .map_err(|_| anyhow!("Incorrect passphrase or corrupted backup file"))?;

    let payload: PeerBackupPayload =
        serde_json::from_slice(&plaintext).context("Failed to parse decrypted backup payload")?;
    Ok(payload)
}

fn validate_backup_header(backup: &PeerBackupFile) -> ResultType<()> {
    if backup.format != BACKUP_FORMAT {
        bail!("Unrecognized backup format: '{}'", backup.format);
    }
    if backup.version == 0 || backup.version > BACKUP_VERSION {
        bail!(
            "Unsupported backup version {} (max supported: {})",
            backup.version,
            BACKUP_VERSION
        );
    }
    Ok(())
}

fn read_backup_file(path: &str) -> ResultType<PeerBackupFile> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        bail!("Backup file path is empty");
    }
    let content = fs::read_to_string(Path::new(trimmed))
        .with_context(|| format!("Failed to read backup file '{}'", trimmed))?;
    let backup: PeerBackupFile =
        serde_json::from_str(&content).context("Invalid backup file: failed to parse JSON")?;
    validate_backup_header(&backup)?;
    Ok(backup)
}

fn write_backup_file(path: &str, backup: &PeerBackupFile) -> ResultType<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        bail!("Output file path is empty");
    }
    let target = Path::new(trimmed);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory '{}'", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(backup).context("Failed to serialize backup file")?;
    fs::write(target, json.as_bytes())
        .with_context(|| format!("Failed to write backup file '{}'", trimmed))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

fn collect_local_prefs() -> (Vec<String>, ExportedLocalPrefs) {
    let raw: RawLocalConfig = common_load("_local");
    let favs = LocalConfig::get_fav();
    let options = raw
        .options
        .into_iter()
        .filter(|(k, v)| !v.is_empty() && !is_excluded_local_option(k))
        .collect();
    let ui_flutter = raw
        .ui_flutter
        .into_iter()
        .filter(|(k, v)| !v.is_empty() && !is_excluded_ui_flutter_key(k))
        .collect();
    let prefs = ExportedLocalPrefs {
        remote_id: LocalConfig::get_remote_id(),
        kb_layout_type: LocalConfig::get_kb_layout_type(),
        options,
        ui_flutter,
    };
    (favs, prefs)
}

fn export_peer_backup_inner(path: &str, opts: ExportOptions) -> ResultType<ExportResult> {
    if !opts.include_peers && !opts.include_local_prefs {
        bail!("Select at least one item to export");
    }
    if opts.include_passwords && opts.passphrase.trim().is_empty() {
        bail!("Passphrase is required when exporting saved passwords");
    }

    let mut exported_peers = Vec::new();
    let mut passwords_exported = 0usize;

    if opts.include_peers {
        let entries = PeerConfig::get_vec_id_modified_time_path(&None);
        for (id, modified, _peer_path) in entries {
            if !is_valid_peer_id(&id) {
                continue;
            }
            let mut cfg = PeerConfig::load(&id);
            if cfg.info.platform.is_empty() {
                continue;
            }
            sanitize_peer_for_export(&mut cfg, opts.include_passwords);
            if opts.include_passwords && peer_has_credentials(&cfg) {
                passwords_exported += 1;
            }
            let modified_ms = modified
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            exported_peers.push(ExportedPeer {
                id,
                modified_ms,
                config: cfg,
            });
        }
    }

    let (favorites, local_prefs) = if opts.include_local_prefs {
        let (favs, prefs) = collect_local_prefs();
        (Some(favs), Some(prefs))
    } else {
        (None, None)
    };

    let has_passwords = opts.include_passwords && passwords_exported > 0;
    let payload = PeerBackupPayload {
        peers: exported_peers,
        favorites,
        local_prefs,
    };

    let backup = encode_backup_file(payload, has_passwords, &opts.passphrase)?;
    write_backup_file(path, &backup)?;

    log::info!(
        "Exported peer backup to '{}': {} peers, {} favorites, encrypted={}",
        path,
        backup.peer_count,
        backup.fav_count,
        backup.encrypted
    );

    Ok(ExportResult {
        ok: true,
        peer_count: backup.peer_count,
        fav_count: backup.fav_count,
        passwords_exported,
        encrypted: backup.encrypted,
        has_passwords: backup.has_passwords,
        path: path.to_owned(),
    })
}

fn inspect_peer_backup_inner(path: &str) -> ResultType<InspectResult> {
    let backup = read_backup_file(path)?;
    Ok(InspectResult {
        ok: true,
        format: backup.format,
        version: backup.version,
        exported_at: backup.exported_at,
        source_os: backup.source_os,
        app_version: backup.app_version,
        encrypted: backup.encrypted,
        has_passwords: backup.has_passwords,
        peer_count: backup.peer_count,
        fav_count: backup.fav_count,
        has_local_prefs: backup.has_local_prefs,
    })
}

fn import_peer_backup_inner(path: &str, opts: ImportOptions) -> ResultType<ImportResult> {
    if !opts.import_peers && !opts.import_local_prefs {
        bail!("Select at least one item to import");
    }

    let replace_mode = match opts.mode.as_str() {
        "replace" => true,
        "merge" | "" => false,
        other => bail!(
            "Invalid import mode '{}': expected 'merge' or 'replace'",
            other
        ),
    };

    let backup = read_backup_file(path)?;
    let payload = decode_backup_payload(&backup, &opts.passphrase)?;

    let mut peers_imported = 0usize;
    let mut peers_updated = 0usize;
    let mut peers_skipped = 0usize;
    let mut passwords_imported = 0usize;

    if opts.import_peers {
        if replace_mode {
            for (existing_id, _, _) in PeerConfig::get_vec_id_modified_time_path(&None) {
                PeerConfig::remove(&existing_id);
            }
        }

        // Write oldest peers first so newest peers end up with the latest mtime and appear first in Recent Sessions.
        let mut peers_sorted = payload.peers;
        peers_sorted.sort_by_key(|p| p.modified_ms);

        for mut entry in peers_sorted {
            if !is_valid_peer_id(&entry.id) || entry.config.info.platform.is_empty() {
                peers_skipped += 1;
                continue;
            }

            let existed = !replace_mode && PeerConfig::exists(&entry.id);
            entry.config.trusted_device_v2.clear();

            if !opts.import_passwords {
                strip_peer_credentials(&mut entry.config);
            }

            let imported_has_creds = opts.import_passwords && peer_has_credentials(&entry.config);

            // In merge mode, never wipe existing local saved passwords when the imported entry has none.
            if existed {
                let existing = PeerConfig::load(&entry.id);
                if entry.config.password.is_empty() && !existing.password.is_empty() {
                    entry.config.password = existing.password;
                }
                for key in SENSITIVE_PEER_OPTION_KEYS {
                    let imported_empty = entry
                        .config
                        .options
                        .get(*key)
                        .map(|v| v.is_empty())
                        .unwrap_or(true);
                    if imported_empty {
                        if let Some(prev_val) = existing.options.get(*key) {
                            if !prev_val.is_empty() {
                                entry
                                    .config
                                    .options
                                    .insert((*key).to_owned(), prev_val.clone());
                            }
                        }
                    }
                }
            }

            if imported_has_creds {
                passwords_imported += 1;
            }

            entry.config.store(&entry.id);
            if existed {
                peers_updated += 1;
            } else {
                peers_imported += 1;
            }
        }
    }

    let mut favs_imported = 0usize;
    let mut local_prefs_applied = false;

    if opts.import_local_prefs {
        if let Some(imported_favs) = payload.favorites {
            let valid_favs: Vec<String> = imported_favs
                .into_iter()
                .filter(|id| is_valid_peer_id(id))
                .collect();
            if replace_mode {
                let mut deduped = Vec::new();
                let mut seen = HashSet::new();
                for id in valid_favs {
                    if seen.insert(id.clone()) {
                        deduped.push(id);
                    }
                }
                favs_imported = deduped.len();
                LocalConfig::set_fav(deduped);
            } else {
                let mut merged = LocalConfig::get_fav();
                let mut seen: HashSet<String> = merged.iter().cloned().collect();
                for id in valid_favs {
                    if seen.insert(id.clone()) {
                        merged.push(id);
                        favs_imported += 1;
                    }
                }
                LocalConfig::set_fav(merged);
            }
            local_prefs_applied = true;
        }

        if let Some(prefs) = payload.local_prefs {
            if replace_mode {
                let existing_raw: RawLocalConfig = common_load("_local");
                for k in existing_raw.options.keys() {
                    if !is_excluded_local_option(k) && !prefs.options.contains_key(k) {
                        LocalConfig::set_option(k.clone(), String::new());
                    }
                }
                for k in existing_raw.ui_flutter.keys() {
                    if !is_excluded_ui_flutter_key(k) && !prefs.ui_flutter.contains_key(k) {
                        LocalConfig::set_flutter_option(k.clone(), String::new());
                    }
                }
            }

            if !prefs.kb_layout_type.is_empty() {
                LocalConfig::set_kb_layout_type(prefs.kb_layout_type);
            }
            if !prefs.remote_id.is_empty()
                && (replace_mode || LocalConfig::get_remote_id().is_empty())
            {
                LocalConfig::set_remote_id(&prefs.remote_id);
            }
            for (k, v) in prefs.options {
                if !is_excluded_local_option(&k) {
                    LocalConfig::set_option(k, v);
                }
            }
            for (k, v) in prefs.ui_flutter {
                if !is_excluded_ui_flutter_key(&k) {
                    LocalConfig::set_flutter_option(k, v);
                }
            }
            local_prefs_applied = true;
        }
    }

    log::info!(
        "Imported peer backup from '{}': new={}, updated={}, skipped={}, passwords={}, favs={}",
        path,
        peers_imported,
        peers_updated,
        peers_skipped,
        passwords_imported,
        favs_imported
    );

    Ok(ImportResult {
        ok: true,
        peers_imported,
        peers_updated,
        peers_skipped,
        passwords_imported,
        favs_imported,
        local_prefs_applied,
    })
}

fn error_json(err: impl std::fmt::Display) -> String {
    serde_json::to_string(&ErrorResult {
        ok: false,
        error: err.to_string(),
    })
    .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"Serialization error\"}".to_owned())
}

pub fn export_peer_backup_json(path: String, options_json: String) -> String {
    let opts: ExportOptions = if options_json.trim().is_empty() {
        ExportOptions::default()
    } else {
        match serde_json::from_str(&options_json) {
            Ok(v) => v,
            Err(e) => return error_json(format!("Invalid export options: {}", e)),
        }
    };

    match export_peer_backup_inner(&path, opts) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| error_json(e)),
        Err(e) => error_json(e),
    }
}

pub fn inspect_peer_backup_json(path: String) -> String {
    match inspect_peer_backup_inner(&path) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| error_json(e)),
        Err(e) => error_json(e),
    }
}

pub fn import_peer_backup_json(path: String, options_json: String) -> String {
    let opts: ImportOptions = if options_json.trim().is_empty() {
        ImportOptions::default()
    } else {
        match serde_json::from_str(&options_json) {
            Ok(v) => v,
            Err(e) => return error_json(format!("Invalid import options: {}", e)),
        }
    };

    match import_peer_backup_inner(&path, opts) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| error_json(e)),
        Err(e) => error_json(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::config::PeerInfoSerde;

    fn sample_peer(id: &str, password: &[u8]) -> ExportedPeer {
        let mut cfg = PeerConfig::default();
        cfg.password = password.to_vec();
        cfg.info = PeerInfoSerde {
            username: "alice".to_owned(),
            hostname: "workstation".to_owned(),
            platform: "Windows".to_owned(),
        };
        cfg.options
            .insert("alias".to_owned(), "Office PC".to_owned());
        cfg.options
            .insert("rdp_password".to_owned(), "rdp-secret".to_owned());
        cfg.view_style = "shrink".to_owned();
        cfg.port_forwards = vec![(8080, "127.0.0.1".to_owned(), 80)];
        ExportedPeer {
            id: id.to_owned(),
            modified_ms: 1_700_000_000_000,
            config: cfg,
        }
    }

    fn sample_payload() -> PeerBackupPayload {
        let mut options = HashMap::new();
        options.insert("lang".to_owned(), "id".to_owned());
        let mut ui_flutter = HashMap::new();
        ui_flutter.insert("peer-sorting".to_owned(), "Remote ID".to_owned());
        PeerBackupPayload {
            peers: vec![sample_peer("123456789", b"my-secret-pass")],
            favorites: Some(vec!["123456789".to_owned()]),
            local_prefs: Some(ExportedLocalPrefs {
                remote_id: "123456789".to_owned(),
                kb_layout_type: "ANSI".to_owned(),
                options,
                ui_flutter,
            }),
        }
    }

    #[test]
    fn roundtrip_unencrypted_backup() {
        let mut payload = sample_payload();
        sanitize_peer_for_export(&mut payload.peers[0].config, false);
        assert!(payload.peers[0].config.password.is_empty());
        assert!(!payload.peers[0].config.options.contains_key("rdp_password"));
        assert_eq!(
            payload.peers[0]
                .config
                .options
                .get("alias")
                .map(String::as_str),
            Some("Office PC")
        );

        let file = encode_backup_file(payload, false, "").expect("encode unencrypted");
        assert!(!file.encrypted);
        assert!(!file.has_passwords);
        assert_eq!(file.peer_count, 1);
        assert_eq!(file.fav_count, 1);

        let json = serde_json::to_string(&file).expect("serialize file");
        let parsed: PeerBackupFile = serde_json::from_str(&json).expect("deserialize file");
        let decoded = decode_backup_payload(&parsed, "").expect("decode unencrypted");
        assert_eq!(decoded.peers.len(), 1);
        assert_eq!(decoded.peers[0].id, "123456789");
        assert_eq!(decoded.peers[0].config.info.hostname, "workstation");
        assert_eq!(decoded.favorites, Some(vec!["123456789".to_owned()]));
    }

    #[test]
    fn passwords_require_passphrase() {
        let payload = sample_payload();
        let err = encode_backup_file(payload, true, "").unwrap_err();
        assert!(err.to_string().contains("passphrase"));
    }

    #[test]
    fn roundtrip_encrypted_backup_with_passphrase() {
        let mut payload = sample_payload();
        sanitize_peer_for_export(&mut payload.peers[0].config, true);

        let file =
            encode_backup_file(payload, true, "strong-passphrase-123").expect("encode encrypted");
        assert!(file.encrypted);
        assert!(file.has_passwords);
        assert!(file.payload.is_none());
        assert!(file.ciphertext.is_some());

        let json = serde_json::to_string(&file).expect("serialize encrypted");
        assert!(!json.contains("my-secret-pass"));
        assert!(!json.contains("rdp-secret"));

        let parsed: PeerBackupFile = serde_json::from_str(&json).expect("parse encrypted");
        assert!(decode_backup_payload(&parsed, "").is_err());
        assert!(decode_backup_payload(&parsed, "wrong-passphrase").is_err());

        let decoded =
            decode_backup_payload(&parsed, "strong-passphrase-123").expect("decrypt backup");
        assert_eq!(decoded.peers[0].config.password, b"my-secret-pass");
        assert_eq!(
            decoded.peers[0]
                .config
                .options
                .get("rdp_password")
                .map(String::as_str),
            Some("rdp-secret")
        );
        assert_eq!(
            decoded
                .local_prefs
                .as_ref()
                .unwrap()
                .options
                .get("lang")
                .map(String::as_str),
            Some("id")
        );
    }

    #[test]
    fn sanitize_strips_sensitive_and_geometry_fields() {
        let mut peer = sample_peer("999888777", b"secret");
        peer.config.trusted_device_v2 = "token".to_owned();
        peer.config.size = (10, 20, 1280, 720);
        peer.config.transfer.write_jobs = vec!["/tmp/a".to_owned()];

        sanitize_peer_for_export(&mut peer.config, false);
        assert!(peer.config.password.is_empty());
        assert!(peer.config.trusted_device_v2.is_empty());
        assert_eq!(peer.config.size, (0, 0, 0, 0));
        assert!(peer.config.transfer.write_jobs.is_empty());

        assert!(is_excluded_local_option("access_token"));
        assert!(is_excluded_local_option("video-save-directory"));
        assert!(!is_excluded_local_option("lang"));
        assert!(is_excluded_ui_flutter_key("wm_Main"));
        assert!(!is_excluded_ui_flutter_key("peer-sorting"));
    }
}
