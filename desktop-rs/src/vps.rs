//! macOS only. Keep the wizard independent of the GUI and the privileged TUN helper.
use std::{
    fs,
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::{Command, Stdio},
};

#[path = "vps_admin.rs"]
mod admin;
const INSTALLER: &str = include_str!("../assets/vps/deploy.sh");
const ASKPASS: &str = include_str!("../assets/vps/askpass.applescript");
const DIALOG: &str = include_str!("../assets/vps/dialog.applescript");

pub enum Outcome {
    Done,
    Qr(String),
    Import {
        title: String,
        url: String,
        anchor: String,
        previous: Option<String>,
        backup: bool,
    },
}
#[derive(Debug, PartialEq)]
pub enum Failure {
    Cancel,
    NoBackup,
    Address,
    Local,
    Ssh,
    Server,
    Reply,
}
type Result<T> = std::result::Result<T, Failure>;

struct Host {
    ip: Ipv4Addr,
    port: u16,
    login: String,
}
impl Host {
    fn parse(raw: &str) -> Result<Self> {
        let (login, addr) = raw.trim().split_once('@').unwrap_or(("root", raw.trim()));
        if login.is_empty()
            || login.len() > 32
            || login.starts_with('-')
            || !login
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        {
            return Err(Failure::Address);
        }
        let (ip, port) = addr.split_once(':').unwrap_or((addr, "22"));
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or(Failure::Address)?;
        let ip = ip.parse::<Ipv4Addr>().map_err(|_| Failure::Address)?;
        match ip.octets() {
            [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 0 | 2, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _] => return Err(Failure::Address),
            _ => {}
        }
        Ok(Self {
            ip,
            port,
            login: login.into(),
        })
    }
}

#[derive(Default)]
struct Reply {
    status: String,
    primary: Option<String>,
    backup: Option<String>,
    previous: Option<String>,
}
impl Reply {
    fn parse(ip: Ipv4Addr, stdout: &[u8]) -> Result<Self> {
        let mut r = Self::default();
        let prefix = format!("https://{ip}/sub/");
        for line in String::from_utf8_lossy(stdout).lines() {
            let Some((key, value)) = line.split_once(' ') else {
                continue;
            };
            let slot = match key {
                "TACHYON_VPS_STATUS" if r.status.is_empty() => {
                    r.status = value.into();
                    continue;
                }
                "TACHYON_VPS_STATUS" => return Err(Failure::Reply),
                "TACHYON_VPS_PRIMARY" => &mut r.primary,
                "TACHYON_VPS_BACKUP" => &mut r.backup,
                "TACHYON_VPS_PREVIOUS" => &mut r.previous,
                _ => continue,
            };
            let token = value.strip_prefix(&prefix).ok_or(Failure::Reply)?;
            if slot.is_some()
                || token.len() != 48
                || !token
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            {
                return Err(Failure::Reply);
            }
            *slot = Some(value.into());
        }
        if !matches!(
            r.status.as_str(),
            "ready" | "healthy" | "unhealthy" | "subscriptions"
        ) {
            return Err(Failure::Reply);
        }
        Ok(r)
    }
}

#[derive(Clone, Copy)]
enum Action {
    Status,
    Install,
    Links,
    Restart,
    Rotate,
}
impl Action {
    fn remote(self, host: &Host) -> String {
        let op = match self {
            Self::Status => "status",
            Self::Install => "install",
            Self::Links => "subscriptions",
            Self::Restart => "restart",
            Self::Rotate => "rotate-subscription",
        };
        let sudo = if host.login == "root" {
            ""
        } else {
            "sudo -n -- "
        };
        // Only the typed IP and fixed operation are interpolated. No user-provided shell syntax.
        format!(
            r#"{sudo}/bin/bash -c '
set -eu
umask 077
script=$(mktemp)
trap "rm -f -- \"$script\"" EXIT
cat > "$script"
/usr/bin/timeout --kill-after=30s 600 /bin/bash "$script" "$@" </dev/null
' tachyon-vps --app-{op} {}"#,
            host.ip
        )
    }
}

struct Session {
    dir: PathBuf,
    host: Host,
    en: bool,
}
impl Session {
    fn open(host: Host, en: bool) -> Result<Self> {
        let out = Command::new("/usr/bin/mktemp")
            .args(["-d", "/tmp/tachyon-vps.XXXXXXXX"])
            .output()
            .map_err(|_| Failure::Local)?;
        if !out.status.success() {
            return Err(Failure::Local);
        }
        let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        let s = Self { dir, host, en };
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(s.dir.join("askpass"))
            .and_then(|mut f| f.write_all(ASKPASS.as_bytes()))
            .map_err(|_| Failure::Local)?;
        Ok(s)
    }
    fn ssh(&self) -> Command {
        let mut c = Command::new("/usr/bin/ssh");
        c.args([
            "-F",
            "/dev/null",
            "-T",
            "-o",
            "StrictHostKeyChecking=ask",
            "-o",
            "ForwardAgent=no",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "ConnectTimeout=12",
            "-o",
            "ServerAliveInterval=20",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "PreferredAuthentications=publickey,password",
            "-S",
        ])
        .arg(self.dir.join("socket"))
        .arg("-p")
        .arg(self.host.port.to_string())
        .arg("-l")
        .arg(&self.host.login)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("SSH_ASKPASS", self.dir.join("askpass"))
        .env("TACHYON_VPS_LANG", if self.en { "en" } else { "ru" })
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        c
    }
    fn execute(&self, action: Action, script: &str) -> Result<Vec<u8>> {
        let mut child = self
            .ssh()
            .args(["-o", "ControlMaster=auto", "-o", "ControlPersist=120"])
            .arg(self.host.ip.to_string())
            .arg(action.remote(&self.host))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| Failure::Local)?;
        let write = child
            .stdin
            .take()
            .ok_or(Failure::Local)?
            .write_all(script.as_bytes());
        let out = child.wait_with_output().map_err(|_| Failure::Ssh)?;
        if out.status.code() == Some(255) {
            return Err(Failure::Ssh);
        }
        if write.is_err() || !out.status.success() {
            return Err(Failure::Server);
        }
        Ok(out.stdout)
    }
    fn run(&self, action: Action) -> Result<Reply> {
        let reply = Reply::parse(self.host.ip, &self.execute(action, INSTALLER)?)?;
        reply.validate(action)?;
        Ok(reply)
    }
}
impl Reply {
    fn validate(&self, action: Action) -> Result<()> {
        let links = self.primary.is_some() && self.backup.is_some() && self.primary != self.backup;
        let valid = match action {
            Action::Status => matches!(self.status.as_str(), "healthy" | "unhealthy" | "ready"),
            Action::Restart => self.status == "healthy",
            Action::Install => self.status == "healthy" && links,
            Action::Links => self.status == "subscriptions" && links,
            Action::Rotate => {
                self.status == "subscriptions"
                    && links
                    && self.previous.is_some()
                    && self.previous != self.primary
                    && self.previous != self.backup
            }
        };
        if valid { Ok(()) } else { Err(Failure::Reply) }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.dir.join("socket").exists() {
            let _ = self
                .ssh()
                .args(["-O", "exit"])
                .arg(self.host.ip.to_string())
                .status();
        }
        let _ = fs::remove_file(self.dir.join("askpass"));
        let _ = fs::remove_dir(&self.dir);
    }
}
fn dialog(en: bool, prompt: &str, items: &[&str]) -> Result<String> {
    let heading = if en {
        "Tachyon · My VPS"
    } else {
        "Tachyon · Свой VPS"
    };
    let mut proc = Command::new("/usr/bin/osascript")
        .args(["-", heading, prompt])
        .args(items)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Local)?;
    proc.stdin
        .take()
        .ok_or(Failure::Local)?
        .write_all(DIALOG.as_bytes())
        .map_err(|_| Failure::Local)?;
    let out = proc.wait_with_output().map_err(|_| Failure::Local)?;
    if !out.status.success() {
        return Err(Failure::Cancel);
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn wizard(en: bool, root: PathBuf) -> Result<Outcome> {
    let tr = |ru: &'static str, english: &'static str| if en { english } else { ru };
    fs::create_dir_all(&root).map_err(|_| Failure::Local)?;
    let Some((input, title)) = admin::pick(en, &root)? else {
        return Ok(Outcome::Done);
    };
    let host = Host::parse(&input)?;
    let ip = host.ip;
    let s = Session::open(host, en)?;
    let done = tr("Завершить", "Done");
    let checked = s.run(Action::Status)?;
    admin::remember(&root, &input, &title, &checked.status)?;
    let reply = match checked.status.as_str() {
        "ready" => {
            let install = tr("Установить Tachyon", "Install Tachyon");
            let text = tr(
                "Проверка пройдена. Только для выделенного VPS. Будут установлены пакеты, Nginx, ядро, TLS-сертификат и службы автозапуска. До 10 минут. Нужны TCP 80/443/8448/8459/27710 и UDP 443/27710.",
                "Ready. Dedicated VPS only. Installs packages, Nginx, core, TLS certificate and startup services. Allow 10 minutes. Requires TCP 80/443/8448/8459/27710 and UDP 443/27710.",
            );
            if dialog(en, &format!("{ip} · {text}"), &[done, install])? != install {
                return Ok(Outcome::Done);
            }
            let installed = s.run(Action::Install)?;
            admin::remember(&root, &input, &title, &installed.status)?;
            installed
        }
        status @ ("healthy" | "unhealthy") => {
            let links = tr("Импорт подписки", "Import subscription");
            let restart = tr(
                "Перезапустить службу (прервёт соединения)",
                "Restart service (interrupts connections)",
            );
            let rotate = tr("Заменить основную ссылку…", "Rotate primary URL…");
            let summary = if status == "healthy" {
                tr(
                    "Службы, автозапуск и подписка в порядке",
                    "Services, startup and subscription OK",
                )
            } else {
                tr(
                    "Проверка служб или подписки не прошла",
                    "Service or subscription check failed",
                )
            };
            let more = tr("Гости, QR, трафик и ядро", "Guests, QR, traffic and core");
            let choice = dialog(
                en,
                &format!("{ip} · {summary}"),
                &[done, links, more, restart, rotate],
            )?;
            if choice == more {
                return admin::manage(&s, &root);
            }
            if choice == restart {
                let confirm = tr("Перезапустить", "Restart");
                let warning = tr(
                    "Активные соединения будут прерваны.",
                    "Active connections will be interrupted.",
                );
                if dialog(en, &format!("{ip} · {warning}"), &[done, confirm])? != confirm {
                    return Ok(Outcome::Done);
                }
                if s.run(Action::Restart)?.status != "healthy" {
                    return Err(Failure::Server);
                }
                return Ok(Outcome::Done);
            } else if choice == rotate {
                let confirm = tr("Заменить и импортировать", "Rotate and import");
                let warning = tr(
                    "Старая ссылка перестанет работать на всех устройствах. Уже выданные ключи VPN не отзываются. При сбое импорта повторите импорт с VPS.",
                    "Old URL stops working on all devices. Existing VPN keys are NOT revoked. If import fails, fetch the subscription again.",
                );
                if dialog(en, &format!("{ip} · {warning}"), &[done, confirm])? != confirm {
                    return Ok(Outcome::Done);
                }
                let r = s.run(Action::Rotate)?;
                return Ok(Outcome::Import {
                    title,
                    anchor: r.backup.ok_or(Failure::Reply)?,
                    url: r.primary.ok_or(Failure::Reply)?,
                    previous: Some(r.previous.ok_or(Failure::Reply)?),
                    backup: false,
                });
            } else if choice == links {
                s.run(Action::Links)?
            } else {
                return Ok(Outcome::Done);
            }
        }
        _ => return Err(Failure::Reply),
    };
    let primary = tr("Основная · 4 узла", "Primary · 4 nodes");
    let backup = tr("Резервная · Hysteria2", "Backup · Hysteria2");
    let prompt = tr(
        "Выберите подписку. Активный VPN не переключится.",
        "Choose subscription. The running VPN will not switch.",
    );
    let choice = dialog(en, &format!("{ip} · {prompt}"), &[primary, backup, done])?;
    if choice == done {
        return Ok(Outcome::Done);
    }
    let anchor = reply.backup.clone().ok_or(Failure::Reply)?;
    let url = if choice == backup {
        reply.backup
    } else {
        reply.primary
    };
    Ok(Outcome::Import {
        title,
        anchor,
        url: url.ok_or(Failure::Reply)?,
        previous: None,
        backup: choice == backup,
    })
}

// Sidecar index: no raw links in filenames or contents. The owner's backup
// URL is stable across primary rotation; do not identify a VPS just by IP.
pub fn bind(root: &std::path::Path, url_hash: &str, id: &str) -> Result<()> {
    if !valid_hash(id) || !valid_hash(url_hash) {
        return Err(Failure::Reply);
    }
    admin::save(&root.join(format!("{url_hash}.binding")), id)
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn binding(root: &std::path::Path, url_hash: &str) -> Option<String> {
    if !valid_hash(url_hash) {
        return None;
    }
    fs::read_to_string(root.join(format!("{url_hash}.binding")))
        .ok()
        .filter(|id| valid_hash(id))
}

pub fn managed_ip(url: &str) -> Option<Ipv4Addr> {
    let (ip, token) = url.strip_prefix("https://")?.split_once("/sub/")?;
    if token.len() != 48
        || !token
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let ip = ip.parse::<Ipv4Addr>().ok()?;
    Host::parse(&ip.to_string()).ok().map(|h| h.ip)
}

// Protocol v1 publishes exactly one complete set per role. Don't let a
// truncated response replace an existing subscription and its routing IDs.
pub fn valid_feed(text: &str, ip: Ipv4Addr, backup: bool) -> bool {
    let expected: &[(&str, u16)] = if backup {
        &[("hysteria2", 443)]
    } else {
        &[
            ("vless", 8448),
            ("vless", 443),
            ("tewfai", 8459),
            ("tewfai", 27710),
        ]
    };
    let mut lines = text.lines();
    for (scheme, port) in expected {
        let Some((auth, rest)) = lines.next().and_then(|line| line.split_once('@')) else {
            return false;
        };
        let Some(key) = auth.strip_prefix(&format!("{scheme}://")) else {
            return false;
        };
        if key.is_empty()
            || !key.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
            || !rest.starts_with(&format!("{ip}:{port}?"))
        {
            return false;
        }
    }
    lines.next().is_none()
}

pub fn download(url: &str) -> Result<Vec<u8>> {
    managed_ip(url).ok_or(Failure::Reply)?;
    // URL on stdin only. No curlrc, redirects, TLS exceptions or credential logging.
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--max-filesize",
            "65536",
            "--max-time",
            "20",
            "-fs",
            "-K",
            "-",
            "-w",
            "%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Local)?;
    let write = writeln!(child.stdin.take().ok_or(Failure::Local)?, "url = \"{url}\"");
    let out = child.wait_with_output().map_err(|_| Failure::Server)?;
    if write.is_err() || !out.status.success() {
        return Err(Failure::Server);
    }
    let body = out.stdout.strip_suffix(b"200").ok_or(Failure::Reply)?;
    if body.is_empty() || body.len() > 65536 {
        return Err(Failure::Reply);
    }
    Ok(body.to_vec())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    // Render the actual installer template using only synthetic credentials.
    // Never invoke the deploy entry point, SSH, sudo or network commands.
    pub(crate) fn synthetic_feeds() -> String {
        let render = INSTALLER.split_once("\nmode=deploy\n").unwrap().0;
        let fixture = r#"
stage=$(mktemp -d)
trap cleanup EXIT
ip=8.8.4.4
printf 'PrivateKey: %043d\nPublicKey: %043d\n' 0 0 > "$stage/keys"
printf '%048d\n' 1 > "$stage/hy"
id=11111111-2222-4333-8444-555555555555
render_payload /ws/test /xhttp/test 0102030405060708 "$stage/keys" "$id" "$id" "$id" "$id" "$stage/hy"
cat "$stage/client-four.uris" "$stage/client-backup.uris"
"#;
        let result = Command::new("/bin/bash")
            .args(["-c", &format!("{render}\n{fixture}")])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "render failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }

    #[test]
    fn installer_and_desktop_agree_on_both_feeds() {
        let body = synthetic_feeds();
        let (primary, backup) = body.split_at(body.find("hysteria2://").unwrap());
        let ip = Ipv4Addr::new(8, 8, 4, 4);
        assert!(valid_feed(primary, ip, false));
        assert!(valid_feed(backup, ip, true));
    }

    #[test]
    fn managed_feed_is_complete_and_scoped_to_one_server() {
        let ip = Ipv4Addr::new(8, 8, 4, 4);
        let urls = "vless://ab@8.8.4.4:8448?x\nvless://cd@8.8.4.4:443?x\ntewfai://ef@8.8.4.4:8459?x\ntewfai://12@8.8.4.4:27710?x\n";
        assert!(valid_feed(urls, ip, false));
        assert!(!valid_feed(urls, ip, true));
        assert!(!valid_feed(&urls.replace(":8459?", ":443?"), ip, false));
        assert!(!valid_feed(urls, Ipv4Addr::LOCALHOST, false));
        assert!(!valid_feed(urls.lines().next().unwrap(), ip, false));
        assert!(valid_feed(
            "hysteria2://abcd@8.8.4.4:443?sni=8.8.4.4",
            ip,
            true
        ));
    }

    #[test]
    fn reject_unsafe_hosts() {
        for s in [
            "-oX@8.8.8.8",
            "8.8.8.8;id",
            "root@127.0.0.1",
            "10.0.0.1",
            "8.8.8.8:0",
            "foo@bar@8.8.8.8",
            "192.168.1.2",
            "8.8.8.8:65536",
            "::1",
        ] {
            assert!(Host::parse(s).is_err(), "{s}")
        }
        let h = Host::parse("ubuntu@8.8.4.4:2222").unwrap();
        assert_eq!(h.port, 2222);
        assert!(Action::Install.remote(&h).starts_with("sudo -n -- "));
    }
    #[test]
    fn rotation_from_another_device_retains_role_binding() {
        let s = Session::open(Host::parse("8.8.4.4").unwrap(), false).unwrap();
        let path = s.dir.join("bindings");
        fs::create_dir(&path).unwrap();
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        let backup = "c".repeat(64);
        assert_eq!(binding(&path, &old), None);
        bind(&path, &old, &old).unwrap();
        bind(&path, &new, &old).unwrap();
        bind(&path, &backup, &backup).unwrap();
        assert_eq!(binding(&path, &old), binding(&path, &new));
        assert_ne!(binding(&path, &backup), binding(&path, &new));
        assert!(bind(&path, "../outside", &old).is_err());
        for key in [old, new, backup] {
            fs::remove_file(path.join(format!("{key}.binding"))).unwrap()
        }
        fs::remove_dir(path).unwrap()
    }

    #[test]
    fn strict_url() {
        let url = format!("https://8.8.4.4/sub/{}", "a".repeat(48));
        assert!(managed_ip(&url).is_some());
        for bad in [
            format!("{url}\n"),
            format!("{url}?a"),
            url.replace("8.8.4.4", "user@8.8.4.4"),
            url.replace("https:", "http:"),
        ] {
            assert!(managed_ip(&bad).is_none());
        }
    }

    #[test]
    fn validate_reply() {
        let ip = Ipv4Addr::new(8, 8, 4, 4);
        let prefix = "TACHYON_VPS_STATUS subscriptions\nTACHYON_VPS_PRIMARY ";
        let url = format!("https://{ip}/sub/{}", "a".repeat(48));
        let msg = format!("{prefix}{url}");
        assert_eq!(
            Reply::parse(ip, msg.as_bytes()).unwrap().primary.as_deref(),
            Some(url.as_str())
        );
        for bad in [
            msg.replace("https:", "http:"),
            msg.replace("8.8.4.4", "8.8.4.40"),
            format!("{msg}?x"),
            format!("{msg}\n{msg}"),
            "invalid".into(),
        ] {
            assert!(Reply::parse(ip, bad.as_bytes()).is_err())
        }
    }
    #[test]
    fn reject_incomplete_rotation() {
        let mut r = Reply {
            status: "subscriptions".into(),
            primary: Some("new".into()),
            backup: Some("backup".into()),
            previous: None,
        };
        assert!(r.validate(Action::Links).is_ok());
        assert!(r.validate(Action::Rotate).is_err());
        r.previous = r.primary.clone();
        assert!(r.validate(Action::Rotate).is_err());
        r.previous = Some("old".into());
        assert!(r.validate(Action::Rotate).is_ok());
        assert!(r.validate(Action::Install).is_err());
    }

    #[test]
    fn session_uses_private_helper_and_strict_ssh_without_connecting() {
        use std::os::unix::fs::PermissionsExt;
        let s = Session::open(Host::parse("8.8.4.4").unwrap(), false).unwrap();
        let dir = s.dir.clone();
        assert_eq!(
            fs::metadata(dir.join("askpass"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let cfg = s
            .ssh()
            .args(["-G", "8.8.4.4"])
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        assert!(cfg.status.success());
        let cfg = String::from_utf8_lossy(&cfg.stdout);
        assert!(cfg.contains("stricthostkeychecking ask"));
        assert!(cfg.contains("forwardagent no"));
        drop(s);
        assert!(!dir.exists());
    }

    #[test]
    fn remote_arguments_and_upload() {
        let host = Host::parse("8.8.4.4").unwrap();
        for action in [
            Action::Status,
            Action::Links,
            Action::Restart,
            Action::Install,
            Action::Rotate,
        ] {
            let cmd = action.remote(&host);
            assert!(
                Command::new("/bin/bash")
                    .args(["-n", "-c", &cmd])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(INSTALLER.contains(cmd.split_whitespace().rev().nth(1).unwrap()));
        }
    }
}
