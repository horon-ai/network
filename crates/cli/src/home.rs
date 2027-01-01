use anyhow::{Context, Result, bail, ensure};
use horon_network_core::valid_id;
use horon_network_crypto::{decode_base64, derive, encode_base64, open, random_key, seal};
use horon_network_sdk::{
    Action, BootstrappedE2eeKey, Client, Endpoint, Identity, Request, ServeOptions, Store, now,
    random_id,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_LOCAL_JSON_BYTES: usize = 1024 * 1024;
const MAX_SECRET_BYTES: usize = 64 * 1024;
const MAX_STATE_BYTES: usize = 64 * 1024;
const LOCAL_E2EE_CACHE_LABEL: &[u8] = b"horon/local/e2ee-cache/v1";

#[derive(Default, Serialize, Deserialize)]
struct LocalE2eeCacheFile {
    version: u32,
    #[serde(default)]
    entries: BTreeMap<String, LocalE2eeCacheEntry>,
}

#[derive(Serialize, Deserialize)]
struct LocalE2eeCacheEntry {
    epoch: i64,
    owner_fingerprint: String,
    sealed: String,
}

fn local_e2ee_aad(actor: &str, room: &str, epoch: i64, owner_fp: &str) -> Vec<u8> {
    format!("horon-local-e2ee-v1/{actor}/{room}/{epoch}/{owner_fp}").into_bytes()
}

pub(crate) fn normalize_absolute_path(path: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let abs = std::path::absolute(path)?;
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    bail!("path escapes root directory: {}", path.display());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let text = normalized.to_string_lossy();
    ensure!(
        !text.is_empty() && !text.chars().any(char::is_control),
        "path contains control characters"
    );
    ensure!(
        !normalized
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "path must not contain `..` segments"
    );
    Ok(normalized)
}

pub(crate) fn validate_relay_endpoint_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.contains('\\') && !trimmed.chars().any(char::is_control),
        "relay URL must be a single line without backslashes or control characters"
    );
    if let Some(socket) = trimmed.strip_prefix("unix:") {
        use std::path::Component;
        ensure!(
            socket.starts_with('/')
                && !socket.chars().any(char::is_control)
                && !Path::new(socket)
                    .components()
                    .any(|c| matches!(c, Component::ParentDir)),
            "use a clean absolute Unix socket path without `..`"
        );
        return Ok(trimmed.to_owned());
    }
    let Some((_, rest)) = trimmed.split_once("://") else {
        bail!("relay URL must include scheme://host");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    ensure!(
        !authority.contains('@'),
        "relay URL must not embed credentials or userinfo"
    );
    let parsed = reqwest::Url::parse(trimmed).context("invalid relay endpoint URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
            && parsed.host_str().is_some_and(|h| !h.is_empty())
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "relay URL must use http/https/ws/wss with a host and without credentials, query, or fragment"
    );
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

pub(crate) fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        opts.custom_flags(flags);
    }
    opts.open(path)
}

#[cfg(unix)]
enum ReadAttempt<T> {
    Done(T),
    Retry,
}

#[cfg(unix)]
fn read_once_unix<T: DeserializeOwned>(path: &Path, allow_retry: bool) -> Result<ReadAttempt<T>> {
    use std::os::unix::fs::MetadataExt;
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "local file must be a regular non-symlink file: {}",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_LOCAL_JSON_BYTES as u64,
        "local file exceeds {MAX_LOCAL_JSON_BYTES} bytes: {}",
        path.display()
    );
    let file =
        open_regular_nofollow(path).with_context(|| format!("cannot open {}", path.display()))?;
    let fmeta = file.metadata()?;
    ensure!(
        fmeta.is_file(),
        "local file must be a regular non-symlink file: {}",
        path.display()
    );
    if fmeta.ino() != meta.ino() || fmeta.dev() != meta.dev() {
        if allow_retry
            && let Ok(fresh) = fs::symlink_metadata(path)
            && !fresh.file_type().is_symlink()
            && fresh.is_file()
        {
            return Ok(ReadAttempt::Retry);
        }
        bail!(
            "local file changed concurrently or resolved through symlink: {}",
            path.display()
        );
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_LOCAL_JSON_BYTES));
    file.take(MAX_LOCAL_JSON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot open {}", path.display()))?;
    ensure!(
        bytes.len() <= MAX_LOCAL_JSON_BYTES,
        "local file exceeds {MAX_LOCAL_JSON_BYTES} bytes: {}",
        path.display()
    );
    Ok(ReadAttempt::Done(
        serde_json::from_slice(&bytes).context("invalid local file")?,
    ))
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    #[cfg(unix)]
    {
        for attempt in 0..3u8 {
            match read_once_unix(path, attempt < 2)? {
                ReadAttempt::Done(value) => return Ok(value),
                ReadAttempt::Retry => continue,
            }
        }
        bail!(
            "local file changed concurrently or resolved through symlink: {}",
            path.display()
        )
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "local file must be a regular non-symlink file: {}",
            path.display()
        );
        ensure!(
            meta.len() <= MAX_LOCAL_JSON_BYTES as u64,
            "local file exceeds {MAX_LOCAL_JSON_BYTES} bytes: {}",
            path.display()
        );
        let file = open_regular_nofollow(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_LOCAL_JSON_BYTES));
        file.take(MAX_LOCAL_JSON_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("cannot open {}", path.display()))?;
        ensure!(
            bytes.len() <= MAX_LOCAL_JSON_BYTES,
            "local file exceeds {MAX_LOCAL_JSON_BYTES} bytes: {}",
            path.display()
        );
        serde_json::from_slice(&bytes).context("invalid local file")
    }
}
fn read_secret_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "secret file must be a regular file, not a symlink: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "secret file must be private (chmod 600): {}",
            path.display()
        );
    }
    ensure!(
        meta.len() <= MAX_SECRET_BYTES as u64,
        "secret file exceeds {MAX_SECRET_BYTES} bytes: {}",
        path.display()
    );
    let file =
        open_regular_nofollow(path).with_context(|| format!("cannot open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fmeta = file.metadata()?;
        ensure!(
            fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
            "secret file changed concurrently or resolved through symlink: {}",
            path.display()
        );
        ensure!(
            fmeta.permissions().mode() & 0o077 == 0,
            "secret file must be private (chmod 600): {}",
            path.display()
        );
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        (meta.len() as usize).min(MAX_SECRET_BYTES),
    ));
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot open {}", path.display()))?;
    ensure!(
        bytes.len() <= MAX_SECRET_BYTES,
        "secret file exceeds {MAX_SECRET_BYTES} bytes: {}",
        path.display()
    );
    Ok(bytes)
}
fn read_secret<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_secret_bytes(path)?;
    serde_json::from_slice(&bytes).context("invalid local secret file")
}
pub fn save(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    if replace {
        match fs::symlink_metadata(path) {
            Ok(meta) => ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "destination must be a regular non-symlink file: {}",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    if replace {
        let mut pending = f;
        for attempt in 0..4u8 {
            match pending.persist(path) {
                Ok(_) => break,
                Err(err)
                    if attempt < 3 && err.error.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    pending = err.file;
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(err) => return Err(err.into()),
            }
        }
    } else {
        f.persist_noclobber(path)?;
    }
    #[cfg(unix)]
    if let Ok(parent_dir) = File::open(dir)
        && let Err(err) = parent_dir.sync_all()
        && err.kind() != std::io::ErrorKind::InvalidInput
    {
        return Err(err.into());
    }
    Ok(())
}
fn write<T: Serialize>(path: &Path, value: &T, replace: bool) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    save(path, &bytes, replace)
}
fn private(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(path)?;
    }
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_dir(), "choose a private directory, not a symlink");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "home must be private (chmod 700) or choose a new path"
        );
    }
    Ok(())
}
fn secret(path: &Path) -> Result<Identity> {
    if fs::symlink_metadata(path).is_err() {
        write(path, &Identity::generate(), false)?;
    }
    read_secret(path)
}
fn key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if fs::symlink_metadata(path).is_err() {
        let raw = Zeroizing::new(random_key());
        save(path, raw.as_slice(), false)?;
    }
    let bytes = read_secret_bytes(path)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid storage key"))?;
    Ok(Zeroizing::new(arr))
}

pub struct LocalServeConfig<'a> {
    pub bind: Option<SocketAddr>,
    pub socket: Option<&'a Path>,
    pub handover: bool,
    pub control_bind: Option<SocketAddr>,
    pub ready_file: Option<PathBuf>,
    pub drain_secs: Option<u64>,
}

#[derive(Clone)]
pub struct Home(pub PathBuf);
impl Home {
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    pub fn prepare(&self) -> Result<()> {
        private(&self.0)
    }
    pub fn identity_path(&self, id: &str) -> Result<PathBuf> {
        valid_id(id)?;
        Ok(self.path(&format!("actor-{id}.key")))
    }
    pub fn identity(&self, id: &str) -> Result<Identity> {
        read_secret(&self.identity_path(id)?).context("run keygen or setup first")
    }
    pub fn generate(&self, id: &str) -> Result<Value> {
        self.prepare()?;
        let identity = secret(&self.identity_path(id)?)?;
        Ok(json!({"id":id,"fingerprint":identity.public().fingerprint()}))
    }
    pub fn endpoint(&self) -> Result<Endpoint> {
        read(&self.path("endpoint.json")).context("run setup or connect first")
    }
    pub fn resolved_endpoint(&self, url_override: Option<&str>) -> Result<Endpoint> {
        let mut ep = self.endpoint()?;
        if let Some(url) = url_override.filter(|u| !u.trim().is_empty()) {
            ep.url = validate_relay_endpoint_url(url)?;
        } else if let Ok(url) = std::env::var("HORON_NETWORK_URL")
            && !url.trim().is_empty()
        {
            ep.url = validate_relay_endpoint_url(&url)?;
        } else {
            ep.url = validate_relay_endpoint_url(&ep.url)?;
        }
        Ok(ep)
    }
    pub fn client(&self, id: &str) -> Result<Client> {
        let ep = self.resolved_endpoint(None)?;
        Client::new(ep, id.to_owned(), self.identity(id)?)
    }
    pub fn client_with_env(
        &self,
        id: &str,
        ca_env: horon_network_sdk::net::CaEnv,
        proxy_env: horon_network_sdk::net::ProxyEnv,
        url_override: Option<&str>,
    ) -> Result<Client> {
        let ep = self.resolved_endpoint(url_override)?;
        Client::new_with_env(ep, id.to_owned(), self.identity(id)?, ca_env, proxy_env)
    }
    pub fn local_client(&self, id: &str) -> Result<Client> {
        Client::new_direct(self.endpoint()?, id.to_owned(), self.identity(id)?)
    }
    pub fn write_endpoint(&self, ep: &Endpoint) -> Result<()> {
        self.prepare()?;
        ensure!(
            !self.path("relay.key").exists(),
            "use a separate client home to connect to another relay"
        );
        let mut ep = ep.clone();
        ep.url = validate_relay_endpoint_url(&ep.url)?;
        write(&self.path("endpoint.json"), &ep, true)?;
        Ok(())
    }
    /// Resolves the target home directory for a one-shot invite join.
    ///
    /// When `--home` is omitted and the default home belongs to a local relay (`relay.key`)
    /// or is pinned to a different relay fingerprint, isolates automatically under
    /// `<parent>/.horon-network-relays/<relay_fp[..12]>` so existing local nodes are never overwritten.
    pub fn resolve_join_home(
        explicit_home: Option<&Path>,
        default_home: &Home,
        relay_fp: &str,
    ) -> Result<(Home, bool)> {
        ensure!(
            relay_fp.len() >= 12 && relay_fp.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid relay fingerprint"
        );
        let is_local_relay = default_home.path("relay.key").exists();
        let existing_fp = default_home
            .endpoint()
            .ok()
            .map(|ep| ep.relay.fingerprint());
        if explicit_home.is_some() {
            ensure!(
                !is_local_relay,
                "selected --home belongs to a local relay node; choose a separate client --home"
            );
            if let Some(ref cur_fp) = existing_fp {
                ensure!(
                    cur_fp == relay_fp,
                    "selected --home is already pinned to a different relay ({cur_fp}); choose a new --home"
                );
            }
            return Ok((default_home.clone(), false));
        }
        if is_local_relay || existing_fp.as_deref().is_some_and(|fp| fp != relay_fp) {
            let parent = default_home
                .0
                .parent()
                .context("cannot derive isolated relay home directory")?;
            let isolated = parent.join(".horon-network-relays").join(&relay_fp[..12]);
            return Ok((Home(normalize_absolute_path(&isolated)?), true));
        }
        Ok((default_home.clone(), false))
    }
    fn e2ee_cache_path(&self, actor: &str) -> Result<PathBuf> {
        valid_id(actor)?;
        Ok(self.path(&format!("e2ee-keys-{actor}.json")))
    }
    /// Encrypts and persists a verified bootstrapped E2EE room key under this actor's local key.
    pub fn save_bootstrapped_e2ee_key(&self, actor: &str, bs: &BootstrappedE2eeKey) -> Result<()> {
        self.prepare()?;
        let identity = self.identity(actor)?;
        let local_key = identity.derive_local_key(LOCAL_E2EE_CACHE_LABEL);
        let path = self.e2ee_cache_path(actor)?;
        let mut cache = match fs::symlink_metadata(&path) {
            Ok(_) => read::<LocalE2eeCacheFile>(&path).unwrap_or_else(|_| LocalE2eeCacheFile {
                version: 1,
                entries: BTreeMap::new(),
            }),
            Err(_) => LocalE2eeCacheFile {
                version: 1,
                entries: BTreeMap::new(),
            },
        };
        cache.version = 1;
        let aad = local_e2ee_aad(actor, &bs.room, bs.epoch, &bs.owner_fingerprint);
        let sealed = seal(&local_key, &aad, bs.key.as_slice())?;
        cache.entries.insert(
            bs.room.clone(),
            LocalE2eeCacheEntry {
                epoch: bs.epoch,
                owner_fingerprint: bs.owner_fingerprint.clone(),
                sealed: encode_base64(&sealed),
            },
        );
        let bytes = Zeroizing::new(serde_json::to_vec(&cache)?);
        save(&path, &bytes, true)?;
        Ok(())
    }
    /// Seeds all decryptable cached local E2EE bootstrap keys for `actor` into `client`.
    /// Entries that fail decryption (for example after `rotate`) are safely skipped.
    pub async fn load_cached_e2ee_keys(&self, actor: &str, client: &Client) {
        let Ok(path) = self.e2ee_cache_path(actor) else {
            return;
        };
        let Ok(cache) = read::<LocalE2eeCacheFile>(&path) else {
            return;
        };
        if cache.version != 1 || cache.entries.is_empty() {
            return;
        }
        let Ok(identity) = self.identity(actor) else {
            return;
        };
        let local_key = identity.derive_local_key(LOCAL_E2EE_CACHE_LABEL);
        for (room, entry) in cache.entries {
            let Ok(raw_sealed) = decode_base64(&entry.sealed) else {
                continue;
            };
            let aad = local_e2ee_aad(actor, &room, entry.epoch, &entry.owner_fingerprint);
            let Ok(plain) = open(&local_key, &aad, &raw_sealed) else {
                continue;
            };
            let plain = Zeroizing::new(plain);
            let Ok(arr) = <[u8; 32]>::try_from(plain.as_slice()) else {
                continue;
            };
            client
                .seed_e2ee_key(&room, entry.epoch, &entry.owner_fingerprint, arr)
                .await;
        }
    }
    pub fn connect(&self, path: &Path, fingerprint: &str, url: String) -> Result<Value> {
        self.prepare()?;
        ensure!(
            !self.path("relay.key").exists(),
            "use a separate client home to connect to another relay"
        );
        let mut ep: Endpoint = read(path)?;
        ensure!(
            ep.relay.fingerprint() == fingerprint,
            "relay fingerprint mismatch"
        );
        ep.url = validate_relay_endpoint_url(&url)?;
        Client::new(ep.clone(), "check".into(), Identity::generate())?;
        write(&self.path("endpoint.json"), &ep, true)?;
        Ok(json!({"pinned":fingerprint}))
    }
    pub(crate) fn private_dir(path: &Path) -> Result<()> {
        private(path)
    }
    pub(crate) fn lock_state(&self, name: &str) -> Result<bool> {
        let path = self.path(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "lock file must be a regular non-symlink file: {}",
                    path.display()
                );
                meta
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
            options.custom_flags(flags);
        }
        let file = options
            .open(&path)
            .with_context(|| format!("cannot open lock file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fmeta = file.metadata()?;
            ensure!(
                fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "lock file changed concurrently or resolved through symlink: {}",
                path.display()
            );
        }
        #[cfg(not(unix))]
        let _ = meta;
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(fs::TryLockError::WouldBlock) => Ok(true),
            Err(fs::TryLockError::Error(err)) => {
                Err(err).with_context(|| format!("cannot probe lock {}", path.display()))
            }
        }
    }
    pub(crate) fn exclusive(&self, name: &str) -> Result<File> {
        let path = self.path(name);
        let prior_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "lock file must be a regular non-symlink file: {}",
                    path.display()
                );
                Some(meta)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
            options.mode(0o600).custom_flags(flags);
        }
        let file = options.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fmeta = file.metadata()?;
            ensure!(fmeta.is_file(), "lock file must be a regular file");
            if let Some(meta) = prior_meta {
                ensure!(
                    fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                    "lock file changed concurrently or resolved through symlink: {}",
                    path.display()
                );
            } else {
                let cur = fs::symlink_metadata(&path)?;
                ensure!(
                    !cur.file_type().is_symlink()
                        && cur.is_file()
                        && fmeta.ino() == cur.ino()
                        && fmeta.dev() == cur.dev(),
                    "lock file changed concurrently or resolved through symlink: {}",
                    path.display()
                );
            }
        }
        #[cfg(not(unix))]
        let _ = prior_meta;
        file.try_lock()
            .context("another operation holds the lock, stop the daemon before restoring")?;
        Ok(file)
    }
    fn storage(&self) -> Result<Zeroizing<[u8; 32]>> {
        let bytes = read_secret_bytes(&self.path("store.key"))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid storage key"))?;
        Ok(Zeroizing::new(arr))
    }
    fn db(&self) -> Result<Store> {
        Store::load(&self.path("network.db"), *self.storage()?)
    }
    pub async fn setup(&self, bind: Option<SocketAddr>, no_start: bool) -> Result<Value> {
        self.prepare()?;
        let _guard = self.exclusive("lifecycle.lock")?;
        let path = self.path("endpoint.json");
        let db_path = self.path("network.db");
        if path.exists() {
            ensure!(
                self.path("relay.key").exists(),
                "home already connected to an external relay"
            );
        }
        if db_path.exists() {
            for required in ["store.key", "relay.key", "actor-admin.key"] {
                ensure!(
                    self.path(required).exists(),
                    "missing {required}, restore keys before continuing"
                );
            }
        }
        let relay = secret(&self.path("relay.key"))?;
        let admin = secret(&self.identity_path("admin")?)?;
        let mut store = Store::init(
            &db_path,
            *key(&self.path("store.key"))?,
            &admin.public().fingerprint(),
        )?;
        let address = if let Some(addr) = bind {
            addr
        } else if path.exists() {
            self.bind()?
        } else {
            "127.0.0.1:8787".parse()?
        };
        ensure!(
            !address.ip().is_unspecified() && address.port() != 0,
            "setup requires a specific local address and non-zero port, use serve --bind for wildcard listeners"
        );
        let ep = Endpoint {
            url: format!("http://{address}"),
            relay: relay.public(),
        };
        if path.exists() {
            ensure!(
                self.endpoint()?.relay == ep.relay,
                "local relay key changed, check the fingerprint"
            );
        }
        let apply = |s: &mut Store, action| {
            s.apply(
                &admin.public().fingerprint(),
                Request {
                    actor: "admin".into(),
                    nonce: random_id(),
                    time: now(),
                    action,
                },
                now(),
            )
        };
        let roster = apply(&mut store, Action::Agents { query: None })?;
        for id in ["horon", "omp", "claude", "codex", "omo"] {
            if roster
                .as_array()
                .context("invalid roster")?
                .iter()
                .any(|v| v["id"] == id)
            {
                continue;
            }
            let k = secret(&self.identity_path(id)?)?;
            apply(
                &mut store,
                Action::Register {
                    id: id.into(),
                    fingerprint: k.public().fingerprint(),
                    human: false,
                    capability: "chat,mcp,skill".into(),
                },
            )?;
        }
        let installed = horon_network_setup::install(&self.0, &std::env::current_exe()?, &ep.url)?;
        if let Some(sha) = installed["sha256"].as_str() {
            let mut state = horon_network_setup::UpgradeState::load(&self.0)?;
            state.current_version = Some(env!("CARGO_PKG_VERSION").to_owned());
            state.current_sha256 = Some(sha.to_owned());
            state.current_schema_version = u32::try_from(horon_network_core::SCHEMA_VERSION).ok();
            state.save(&self.0)?;
        }
        write(&path, &ep, true)?;
        drop(store);
        if !no_start {
            self.start().await?;
        }
        Ok(
            json!({"home":self.0,"relay":ep.relay.fingerprint(),"url":ep.url,"install":installed,"ready":!no_start}),
        )
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        let ep = self.endpoint()?;
        let rest = ep
            .url
            .strip_prefix("http://")
            .or_else(|| ep.url.strip_prefix("ws://"))
            .context("local relay endpoint must use http:// or ws://")?;
        let host_port = rest.trim_end_matches('/');
        ensure!(
            !host_port.contains('/'),
            "local relay endpoint must not contain a path"
        );
        host_port
            .parse()
            .with_context(|| format!("invalid local relay address `{host_port}`"))
    }
    fn bind(&self) -> Result<SocketAddr> {
        self.local_addr()
    }
    pub fn daemon_state_path(&self) -> PathBuf {
        self.path("daemon-state.json")
    }
    pub fn read_daemon_state(&self) -> Result<Option<Value>> {
        let path = self.daemon_state_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "daemon state must be a regular non-symlink file: {}",
            path.display()
        );
        ensure!(
            meta.len() <= MAX_STATE_BYTES as u64,
            "daemon state exceeds {MAX_STATE_BYTES} bytes"
        );
        let file = open_regular_nofollow(&path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fmeta = file.metadata()?;
            ensure!(
                fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "daemon state changed concurrently or resolved through symlink: {}",
                path.display()
            );
        }
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_STATE_BYTES));
        file.take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            bytes.len() <= MAX_STATE_BYTES,
            "daemon state exceeds {MAX_STATE_BYTES} bytes"
        );
        Ok(Some(serde_json::from_slice(&bytes)?))
    }
    fn remove_state_if_owned(&self) {
        let path = self.daemon_state_path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_STATE_BYTES as u64 {
            return;
        }
        let Ok(file) = open_regular_nofollow(&path) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(fmeta) = file.metadata() else {
                return;
            };
            if !fmeta.is_file() || fmeta.ino() != meta.ino() || fmeta.dev() != meta.dev() {
                return;
            }
        }
        let mut bytes = Vec::new();
        if file
            .take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > MAX_STATE_BYTES
        {
            return;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            return;
        };
        if value["pid"].as_u64() == Some(u64::from(std::process::id())) {
            let _ = fs::remove_file(&path);
        }
    }
    pub async fn serve_with_options(&self, config: LocalServeConfig<'_>) -> Result<()> {
        let mut options = ServeOptions::new(config.bind.unwrap_or(self.bind()?));
        options.socket = config.socket.map(Path::to_path_buf);
        options.handover = config.handover;
        options.db_path = Some(self.path("network.db"));
        options.control_bind = Some(
            config
                .control_bind
                .unwrap_or_else(|| ([127, 0, 0, 1], 0).into()),
        );
        if let Some(secs) = config.drain_secs {
            ensure!(
                (1..=300).contains(&secs),
                "drain timeout must be between 1 and 300 seconds"
            );
            options.drain_timeout = Duration::from_secs(secs);
        }
        if !config.handover {
            let _lock = self.exclusive("daemon.lock")?;
            let relay: Identity = read_secret(&self.path("relay.key"))?;
            ensure!(
                relay.public() == self.endpoint()?.relay,
                "mismatched local relay pin"
            );
            options.ready_file = Some(
                config
                    .ready_file
                    .unwrap_or_else(|| self.daemon_state_path()),
            );
            let (check_stop_tx, check_stop_rx) = tokio::sync::watch::channel(false);
            let checker =
                tokio::spawn(crate::upgrade::auto_check_loop(self.clone(), check_stop_rx));
            let res = horon_network_sdk::serve_with_options(self.db()?, relay, options).await;
            check_stop_tx.send_replace(true);
            let _ = checker.await;
            return res;
        }
        ensure!(
            cfg!(unix),
            "SO_REUSEPORT handover is only supported on macOS and Linux"
        );
        let handover_lock = self.exclusive("daemon-handover.lock")?;
        let relay: Identity = read_secret(&self.path("relay.key"))?;
        ensure!(
            relay.public() == self.endpoint()?.relay,
            "mismatched local relay pin"
        );
        let probe_ready = config
            .ready_file
            .unwrap_or_else(|| self.path(&format!(".handover-ready-{}.json", std::process::id())));
        options.ready_file = Some(probe_ready.clone());

        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let (promoted_tx, promoted_rx) = tokio::sync::watch::channel(false);
        options.handover_promoted = Some(promoted_rx);
        let promoted_lock: Arc<Mutex<Option<File>>> = Arc::new(Mutex::new(None));
        let promoted_slot = promoted_lock.clone();
        let home_clone = self.clone();
        let probe_copy = probe_ready.clone();
        let promoter = tokio::spawn(async move {
            let mut held_handover = Some(handover_lock);
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                if let Ok(primary) = home_clone.exclusive("daemon.lock") {
                    if let Ok(mut guard) = promoted_slot.lock() {
                        *guard = Some(primary);
                    }
                    drop(held_handover.take());
                    // Signal Relay to reload SQLite filters and resync pre-promotion /v1/events
                    // sockets now that the old relay has exited and released daemon.lock.
                    promoted_tx.send_replace(true);
                    // Wait briefly for ready metadata written by serve_with_options, then publish
                    // it as the canonical daemon-state.json now that we own daemon.lock.
                    for _ in 0..40 {
                        if let Ok(meta) = fs::symlink_metadata(&probe_copy)
                            && !meta.file_type().is_symlink()
                            && meta.is_file()
                            && meta.len() <= MAX_STATE_BYTES as u64
                            && let Ok(file) = File::open(&probe_copy)
                        {
                            let mut bytes = Vec::new();
                            if file
                                .take(MAX_STATE_BYTES as u64 + 1)
                                .read_to_end(&mut bytes)
                                .is_ok()
                                && bytes.len() <= MAX_STATE_BYTES
                            {
                                let _ = save(&home_clone.daemon_state_path(), &bytes, true);
                                break;
                            }
                        }
                        if *stop_rx.borrow() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    break;
                }
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        });

        let (check_stop_tx, check_stop_rx) = tokio::sync::watch::channel(false);
        let checker = tokio::spawn(crate::upgrade::auto_check_loop(self.clone(), check_stop_rx));
        let result = horon_network_sdk::serve_with_options(self.db()?, relay, options).await;
        check_stop_tx.send_replace(true);
        let _ = checker.await;
        stop_tx.send_replace(true);
        let _ = promoter.await;
        self.remove_state_if_owned();
        drop(promoted_lock);
        result
    }
    async fn endpoint_reachable(&self) -> bool {
        let Ok(addr) = self.local_addr() else {
            return true;
        };
        matches!(
            tokio::time::timeout(
                Duration::from_millis(80),
                tokio::net::TcpStream::connect(addr)
            )
            .await,
            Ok(Ok(_))
        )
    }
    pub async fn start(&self) -> Result<Value> {
        self.prepare()?;
        let probe = self.local_client("admin")?;
        if self.endpoint_reachable().await
            && let Ok(v) = probe.call(Action::Status { room: None }).await
        {
            return Ok(v);
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env_remove("HORON_NETWORK_ACTOR")
            .env_remove("HORON_NETWORK_URL")
            .arg("--home")
            .arg(&self.0)
            .arg("--as")
            .arg("admin")
            .arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // A background relay must never keep the invoking shell's capture
            // pipes open. Redirecting its own stdio alone leaves other handles inheritable.
            cmd.creation_flags(0x08000000).inherit_handles(false);
        }
        #[cfg(unix)]
        let log_path = {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            let path = self.path("daemon-start.log");
            let prior = match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.is_file(),
                        "daemon log path must be a regular non-symlink file: {}",
                        path.display()
                    );
                    Some(meta)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            };
            let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .mode(0o600)
                .custom_flags(flags)
                .open(&path)?;
            let fmeta = file.metadata()?;
            ensure!(
                fmeta.is_file() && fmeta.permissions().mode() & 0o077 == 0,
                "daemon log must be a private regular file: {}",
                path.display()
            );
            if let Some(ref meta) = prior {
                ensure!(
                    fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                    "daemon log changed concurrently: {}",
                    path.display()
                );
            } else {
                let cur = fs::symlink_metadata(&path)?;
                ensure!(
                    !cur.file_type().is_symlink()
                        && cur.is_file()
                        && fmeta.ino() == cur.ino()
                        && fmeta.dev() == cur.dev(),
                    "daemon log changed concurrently: {}",
                    path.display()
                );
            }
            file.set_len(0)?;
            cmd.stderr(Stdio::from(file));
            path
        };
        let mut child = cmd.spawn()?;
        for _ in 0..160 {
            if let Some(status) = child.try_wait()? {
                #[cfg(unix)]
                let reason = fs::symlink_metadata(&log_path)
                    .ok()
                    .filter(|m| !m.file_type().is_symlink() && m.is_file())
                    .and_then(|meta| {
                        use std::os::unix::fs::MetadataExt;
                        let file = open_regular_nofollow(&log_path).ok()?;
                        let fm = file.metadata().ok()?;
                        (fm.is_file() && fm.ino() == meta.ino() && fm.dev() == meta.dev())
                            .then_some(file)
                    })
                    .map(|file| {
                        let mut buf = Vec::new();
                        let _ = file.take(4096).read_to_end(&mut buf);
                        String::from_utf8_lossy(&buf)
                            .chars()
                            .take(2048)
                            .collect::<String>()
                    })
                    .unwrap_or_default();
                #[cfg(not(unix))]
                let reason = String::new();
                bail!(
                    "daemon exited ({status}) at {}: {}",
                    self.bind()?,
                    reason.trim()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            if self.endpoint_reachable().await
                && let Ok(v) = probe.call(Action::Status { room: None }).await
            {
                return Ok(v);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        bail!("daemon failed its signed readiness check")
    }
    pub fn is_daemon_stopped(&self) -> bool {
        matches!(self.lock_state("daemon.lock"), Ok(false))
            && matches!(self.lock_state("daemon-handover.lock"), Ok(false))
    }
    pub async fn stop_if_running(&self) -> Result<()> {
        if self.is_daemon_stopped() {
            return Ok(());
        }
        let local = self.local_client("admin")?;
        local.call(Action::Shutdown).await?;
        self.await_stop().await
    }
    pub async fn await_stop(&self) -> Result<()> {
        self.await_stop_within(Duration::from_secs(6)).await
    }
    pub async fn await_stop_within(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.is_daemon_stopped() {
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                bail!("waiting for the daemon to close its database timed out");
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
        }
    }
    pub fn backup(&self, to: &Path) -> Result<Value> {
        let tmp = tempfile::tempdir_in(&self.0)?;
        let p = tmp.path().join("snapshot");
        self.db()?.backup(&p)?;
        let storage = self.storage()?;
        let k = Zeroizing::new(derive(&storage, b"backup"));
        let plain = Zeroizing::new(fs::read(p)?);
        save(to, &seal(&k, b"snapshot-v1", &plain)?, false)?;
        Ok(json!({"backup":to,"keys_included":false}))
    }
    pub fn restore(&self, from: &Path) -> Result<Value> {
        let _setup = self.exclusive("lifecycle.lock")?;
        let _daemon = self.exclusive("daemon.lock")?;
        let _handover = self.exclusive("daemon-handover.lock")?;
        let from_meta = fs::symlink_metadata(from)
            .with_context(|| format!("cannot inspect {}", from.display()))?;
        ensure!(
            !from_meta.file_type().is_symlink() && from_meta.is_file(),
            "backup file must be a regular non-symlink file: {}",
            from.display()
        );
        let key = self.storage()?;
        let tmp = tempfile::tempdir_in(&self.0)?;
        let path = tmp.path().join("snapshot");
        let backup_key = Zeroizing::new(derive(&key, b"backup"));
        let opened = Zeroizing::new(open(&backup_key, b"snapshot-v1", &fs::read(from)?)?);
        save(&path, &opened, false)?;
        let mut restored = Store::load(&path, *key)?;
        restored.quarantine(&self.identity("admin")?.public().fingerprint())?;
        let ready = tmp.path().join("clean");
        restored.backup(&ready)?;
        drop(restored);
        let mut ep = self.endpoint()?;
        let relay = Identity::generate();
        ep.relay = relay.public();
        let db = self.path("network.db");
        let rollback = if db.exists() && self.db().is_ok() {
            let file = self.path(&format!("before-restore-{}.hn", random_id()));
            self.backup(&file)?;
            Some(file)
        } else {
            None
        };
        let mut damaged = None;
        if rollback.is_none() {
            for name in [
                "network.db",
                "network.db-wal",
                "network.db-shm",
                "network.db-journal",
            ] {
                if self.path(name).exists() {
                    let dir = damaged
                        .get_or_insert_with(|| self.path(&format!("damaged-{}", random_id())));
                    private(dir)?;
                    fs::rename(self.path(name), dir.join(name))?;
                }
            }
        }
        for suffix in ["network.db-wal", "network.db-shm", "network.db-journal"] {
            ensure!(!self.path(suffix).exists(), "database still open");
        }
        // Switch the network key first. An interrupted restore can never serve a stale snapshot under the old pin.
        write(&self.path("relay.key"), &relay, true)?;
        write(&self.path("endpoint.json"), &ep, true)?;
        let clean_db = Zeroizing::new(fs::read(ready)?);
        save(&db, &clean_db, true)?;
        Ok(
            json!({"restored":true,"rollback":rollback,"damaged":damaged,"new_pin":ep.relay.fingerprint(),"action":"review membership and rekey each trusted participant"}),
        )
    }
    pub async fn rotate(&self, id: &str) -> Result<Value> {
        let _guard = self.exclusive("lifecycle.lock")?;
        let path = self.identity_path(id)?;
        let pending = path.with_extension("next.key");
        let next = secret(&pending)?;
        let fingerprint = next.public().fingerprint();
        let replacement = Client::new(self.resolved_endpoint(None)?, id.into(), next)?;
        if replacement
            .call(Action::Status { room: None })
            .await
            .is_err()
        {
            if !self.identity_path("admin")?.exists() {
                return Ok(
                    json!({"pending":id,"fingerprint":fingerprint,"action":"ask the administrator to rekey, then run rotate again"}),
                );
            }
            self.client("admin")?
                .call(Action::Rekey {
                    id: id.into(),
                    fingerprint: fingerprint.clone(),
                })
                .await?;
        }
        replacement.call(Action::Status { room: None }).await?;
        let pending_bytes = read_secret_bytes(&pending)?;
        save(&path, &pending_bytes, true)?;
        fs::remove_file(pending)?;
        Ok(json!({"rotated":id,"fingerprint":fingerprint}))
    }
    pub fn outbox_pending(&self, actor: &str) -> usize {
        if valid_id(actor).is_err() {
            return 0;
        }
        let dir = self.path(&format!("outbox-{actor}"));
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|entry| {
                !entry.file_name().to_string_lossy().starts_with('.')
                    && entry.file_type().is_ok_and(|ft| ft.is_file())
            })
            .count()
    }
    pub fn enqueue(&self, actor: &str, action: &Action) -> Result<Value> {
        valid_id(actor)?;
        ensure!(
            matches!(action, Action::Send { id: Some(_), .. }),
            "only identified messages can be queued"
        );
        let dir = self.path(&format!("outbox-{actor}"));
        private(&dir)?;
        let key = key(&self.path("queue.key"))?;
        let id = format!(
            "{:020}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos(),
            random_id()
        );
        let binding = format!("{actor}/{}/{}", self.endpoint()?.relay.fingerprint(), id);
        let payload = Zeroizing::new(serde_json::to_vec(action)?);
        save(
            &dir.join(&id),
            &seal(&key, binding.as_bytes(), &payload)?,
            false,
        )?;
        Ok(json!({"queued":id}))
    }
    pub async fn flush(&self, actor: &str) -> Result<Value> {
        valid_id(actor)?;
        let _lock = self.exclusive(&format!("flush-{actor}.lock"))?;
        let dir = self.path(&format!("outbox-{actor}"));
        match fs::symlink_metadata(&dir) {
            Ok(_) => private(&dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(json!({"sent":0}));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", dir.display()));
            }
        }
        let client = self.client(actor)?;
        let mut paths = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        paths.sort_by_key(|p| p.file_name());
        let mut sent = 0;
        let mut rejected = Vec::new();
        let k = key(&self.path("queue.key"))?;
        let pin = self.endpoint()?.relay.fingerprint();
        for entry in paths {
            let id = entry.file_name();
            if id.to_string_lossy().starts_with('.') || !entry.file_type()?.is_file() {
                continue;
            }
            let binding = format!("{actor}/{pin}/{}", id.to_string_lossy());
            let action = (|| -> Result<Action> {
                let mut bytes = Vec::new();
                File::open(entry.path())?
                    .take(horon_network_sdk::MAX_PACKET as u64 + 1)
                    .read_to_end(&mut bytes)?;
                ensure!(
                    bytes.len() <= horon_network_sdk::MAX_PACKET,
                    "queued message exceeds frame limit"
                );
                let plain = Zeroizing::new(open(&k, binding.as_bytes(), &bytes)?);
                Ok(serde_json::from_slice::<Action>(&plain)?)
            })();
            let reason = match action {
                Ok(a @ Action::Send { .. }) => match client.call(a).await {
                    Ok(_) => {
                        fs::remove_file(entry.path())?;
                        sent += 1;
                        continue;
                    }
                    Err(e) if e.is::<horon_network_sdk::Rejected>() => e.to_string(),
                    Err(e) => return Err(e),
                },
                _ => "queue authentication failed".into(),
            };
            let quarantine = self.path(&format!("rejected-{actor}"));
            private(&quarantine)?;
            fs::rename(entry.path(), quarantine.join(&id))?;
            rejected.push(json!({"id":id.to_string_lossy(),"reason":reason}));
        }
        Ok(json!({"sent":sent,"rejected":rejected}))
    }
}

#[cfg(test)]
mod tests {
    use super::Home;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn await_stop_within_honors_custom_timeout_and_observes_release() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("node"));
        home.prepare().unwrap();

        // While daemon.lock is held, a short custom timeout fails promptly rather than waiting 6s.
        let lock = home.exclusive("daemon.lock").unwrap();
        let started = Instant::now();
        let err = home
            .await_stop_within(Duration::from_millis(120))
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err:#}"
        );
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(2),
            "expected custom ~120ms timeout (not hardcoded 6s), got {elapsed:?}"
        );

        // Once the lock is released within the budget, await_stop_within returns Ok promptly.
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(lock);
        });
        home.await_stop_within(Duration::from_secs(2))
            .await
            .unwrap();
        releaser.await.unwrap();

        // R10B-6: lock_state fails closed on symlinked lock files instead of returning Ok(false).
        assert!(!home.lock_state("missing.lock").unwrap());
        let held = home.exclusive("bot-daemon.lock").unwrap();
        assert!(home.lock_state("bot-daemon.lock").unwrap());
        drop(held);
        assert!(!home.lock_state("bot-daemon.lock").unwrap());
        #[cfg(unix)]
        {
            let target = dir.path().join("target.lock");
            std::fs::write(&target, b"").unwrap();
            let sym = home.path("sym.lock");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(
                home.lock_state("sym.lock").is_err(),
                "lock_state must fail closed on symlinked lock files"
            );
        }
    }
}
