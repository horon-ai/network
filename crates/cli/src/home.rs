use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use horon_network_core::valid_id;
use horon_network_crypto::{derive, open, random_key, seal};
use horon_network_sdk::{Action, Client, Endpoint, Identity, Request, Store, now, random_id};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(
        &fs::read(path).with_context(|| format!("cannot open {}", path.display()))?,
    )
    .context("invalid local file")
}
pub fn save(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    if replace {
        f.persist(path)?;
    } else {
        f.persist_noclobber(path)?;
    }
    Ok(())
}
fn write<T: Serialize>(path: &Path, value: &T, replace: bool) -> Result<()> {
    save(path, &serde_json::to_vec(value)?, replace)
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
    if !path.exists() {
        write(path, &Identity::generate(), false)?;
    }
    read(path)
}
fn key(path: &Path) -> Result<[u8; 32]> {
    if !path.exists() {
        save(path, &random_key(), false)?;
    }
    fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid storage key"))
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
        read(&self.identity_path(id)?).context("run keygen or setup first")
    }
    pub fn generate(&self, id: &str) -> Result<Value> {
        self.prepare()?;
        let identity = secret(&self.identity_path(id)?)?;
        Ok(json!({"id":id,"fingerprint":identity.public().fingerprint()}))
    }
    pub fn endpoint(&self) -> Result<Endpoint> {
        read(&self.path("endpoint.json")).context("run setup or connect first")
    }
    pub fn client(&self, id: &str) -> Result<Client> {
        let mut ep = self.endpoint()?;
        if let Ok(url) = std::env::var("HORON_NETWORK_URL") {
            ep.url = url;
        }
        Client::new(ep, id.to_owned(), self.identity(id)?)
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
        ep.url = url;
        Client::new(ep.clone(), "check".into(), Identity::generate())?;
        write(&self.path("endpoint.json"), &ep, true)?;
        Ok(json!({"pinned":fingerprint}))
    }
    fn exclusive(&self, name: &str) -> Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path(name))?;
        FileExt::try_lock_exclusive(&file)
            .context("another operation holds the lock, stop the daemon before restoring")?;
        Ok(file)
    }
    fn storage(&self) -> Result<[u8; 32]> {
        fs::read(self.path("store.key"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid storage key"))
    }
    fn db(&self) -> Result<Store> {
        Store::load(&self.path("network.db"), self.storage()?)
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
            key(&self.path("store.key"))?,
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
        write(&path, &ep, true)?;
        drop(store);
        if !no_start {
            self.start().await?;
        }
        Ok(
            json!({"home":self.0,"relay":ep.relay.fingerprint(),"url":ep.url,"install":installed,"ready":!no_start}),
        )
    }
    fn bind(&self) -> Result<SocketAddr> {
        Ok(self.endpoint()?.url.trim_start_matches("http://").parse()?)
    }
    pub async fn serve(&self, bind: Option<SocketAddr>, socket: Option<&Path>) -> Result<()> {
        let _lock = self.exclusive("daemon.lock")?;
        let relay: Identity = read(&self.path("relay.key"))?;
        ensure!(
            relay.public() == self.endpoint()?.relay,
            "mismatched local relay pin"
        );
        horon_network_sdk::serve(self.db()?, relay, bind.unwrap_or(self.bind()?), socket).await
    }
    pub async fn start(&self) -> Result<Value> {
        let probe = Client::new(self.endpoint()?, "admin".into(), self.identity("admin")?)?;
        if let Ok(v) = probe.call(Action::Status { room: None }).await {
            return Ok(v);
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("--home")
            .arg(&self.0)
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
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        for _ in 0..80 {
            if let Some(status) = child.try_wait()? {
                let mut reason = String::new();
                if let Some(stderr) = child.stderr.take() {
                    use std::io::Read;
                    stderr.take(2048).read_to_string(&mut reason)?;
                }
                bail!(
                    "daemon exited ({status}) at {}: {}",
                    self.bind()?,
                    reason.trim()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(v) = probe.call(Action::Status { room: None }).await {
                return Ok(v);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        bail!("daemon failed its signed readiness check")
    }
    pub async fn stop_if_running(&self) -> Result<()> {
        if self.exclusive("daemon.lock").is_ok() {
            return Ok(());
        }
        let local = Client::new(self.endpoint()?, "admin".into(), self.identity("admin")?)?;
        local.call(Action::Shutdown).await?;
        self.await_stop().await
    }
    pub async fn await_stop(&self) -> Result<()> {
        for _ in 0..60 {
            if self.exclusive("daemon.lock").is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        bail!("waiting for the daemon to close its database timed out")
    }
    pub fn backup(&self, to: &Path) -> Result<Value> {
        let tmp = tempfile::tempdir_in(&self.0)?;
        let p = tmp.path().join("snapshot");
        self.db()?.backup(&p)?;
        let k = derive(&self.storage()?, b"backup");
        save(to, &seal(&k, b"snapshot-v1", &fs::read(p)?)?, false)?;
        Ok(json!({"backup":to,"keys_included":false}))
    }
    pub fn restore(&self, from: &Path) -> Result<Value> {
        let _setup = self.exclusive("lifecycle.lock")?;
        let _daemon = self.exclusive("daemon.lock")?;
        let key = self.storage()?;
        let tmp = tempfile::tempdir_in(&self.0)?;
        let path = tmp.path().join("snapshot");
        save(
            &path,
            &open(&derive(&key, b"backup"), b"snapshot-v1", &fs::read(from)?)?,
            false,
        )?;
        let mut restored = Store::load(&path, key)?;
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
        save(&db, &fs::read(ready)?, true)?;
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
        let replacement = Client::new(self.endpoint()?, id.into(), next)?;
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
        save(&path, &fs::read(&pending)?, true)?;
        fs::remove_file(pending)?;
        Ok(json!({"rotated":id,"fingerprint":fingerprint}))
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
        save(
            &dir.join(&id),
            &seal(&key, binding.as_bytes(), &serde_json::to_vec(action)?)?,
            false,
        )?;
        Ok(json!({"queued":id}))
    }
    pub async fn flush(&self, actor: &str) -> Result<Value> {
        valid_id(actor)?;
        let _lock = self.exclusive(&format!("flush-{actor}.lock"))?;
        let dir = self.path(&format!("outbox-{actor}"));
        if !dir.exists() {
            return Ok(json!({"sent":0}));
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
            let binding = format!("{actor}/{pin}/{}", id.to_string_lossy());
            let bytes = fs::read(entry.path())?;
            let action = open(&k, binding.as_bytes(), &bytes)
                .and_then(|v| Ok(serde_json::from_slice::<Action>(&v)?));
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
