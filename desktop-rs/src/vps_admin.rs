use super::*;
use std::path::Path;
const ADMIN: &str = include_str!("../assets/vps/admin.sh");

fn label(ok: bool, ru: &'static str, en: &'static str) -> &'static str {
    if ok { en } else { ru }
}

pub(super) fn save(file: &Path, body: &str) -> Result<()> {
    let next = file.with_extension(format!("{}.new", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)
        .map_err(|_| Failure::Local)?;
    if f.write_all(body.as_bytes())
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::rename(&next, file))
        .is_err()
    {
        let _ = fs::remove_file(&next);
        return Err(Failure::Local);
    }
    Ok(())
}

pub(super) fn pick(en: bool, root: &Path) -> Result<Option<(String, String)>> {
    let tr = |ru, eng| label(en, ru, eng);
    let add = tr("Добавить VPS", "Add VPS");
    let forget = tr("Забыть адрес на Mac", "Forget saved address");
    let mut cards = Vec::new();
    for entry in fs::read_dir(root).map_err(|_| Failure::Local)? {
        let entry = entry.map_err(|_| Failure::Local)?;
        if !entry.file_type().map_err(|_| Failure::Local)?.is_file() {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().into_owned();
        if let Some(host) = filename.strip_suffix(".host")
            && Host::parse(host).is_ok()
        {
            let data = fs::read_to_string(entry.path()).map_err(|_| Failure::Local)?;
            if let Some((name, status)) = data.split_once('\t')
                && !data.contains(['\n', '\r'])
            {
                cards.push((
                    format!("{name} · {host} · {status}"),
                    host.to_owned(),
                    name.to_owned(),
                ));
            }
        }
    }
    cards.sort();
    if !cards.is_empty() {
        let mut choices = vec![add, forget];
        choices.extend(cards.iter().map(|c| c.0.as_str()));
        let action = dialog(
            en,
            tr(
                "Сохранённые VPS · последний результат проверки",
                "Saved VPS · last check",
            ),
            &choices,
        )?;
        if action == forget {
            let mut list = vec![tr("Отмена", "Cancel")];
            list.extend_from_slice(&choices[2..]);
            let selected = dialog(
                en,
                tr(
                    "Только локальная запись, без удаления сервера",
                    "Only forget the local entry, not the server",
                ),
                &list,
            )?;
            if let Some((_, host, _)) = cards.iter().find(|c| c.0 == selected) {
                fs::remove_file(root.join(format!("{host}.host"))).map_err(|_| Failure::Local)?;
            }
            return Ok(None);
        }
        if let Some((_, host, name)) = cards.iter().find(|c| c.0 == action) {
            return Ok(Some((host.clone(), name.clone())));
        }
    }
    let raw = dialog(
        en,
        tr(
            "SSH: логин@IPv4:порт. Сверьте ключ с консолью провайдера. Сохранится адрес без пароля.",
            "SSH: user@IPv4:port. Verify host key against provider console. Save address, never password.",
        ),
        &["root@"],
    )?;
    let h = Host::parse(&raw)?;
    let title = dialog(en, tr("Название на Mac", "Display name on Mac"), &["VPS"])?;
    if title.is_empty() || title.len() > 96 || title.chars().any(char::is_control) {
        return Err(Failure::Address);
    }
    Ok(Some((format!("{}@{}:{}", h.login, h.ip, h.port), title)))
}

pub(super) fn remember(root: &Path, host: &str, title: &str, status: &str) -> Result<()> {
    Host::parse(host)?;
    save(
        &root.join(format!("{host}.host")),
        &format!("{title}\t{status}"),
    )
}

fn name_ok(name: &str) -> bool {
    name.len() <= 31
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn names_ok(names: &str) -> bool {
    let mut seen = std::collections::HashSet::new();
    names
        .split(',')
        .all(|n| name_ok(n) && seen.insert(n) && seen.len() <= 32)
}

fn script(op: &str, arg: &str) -> Result<String> {
    // Only validated ASCII identifiers, never credentials, go into this preamble.
    let valid = match op {
        "add" | "revoke" | "issue" => name_ok(arg),
        "restore" => names_ok(arg),
        "update" | "list" => arg == "none",
        _ => false,
    };
    if !valid {
        return Err(Failure::Address);
    }
    let marker = "    if [[ -n $app_action ]]; then recover_rotation; fi";
    if !INSTALLER.contains(marker) {
        return Err(Failure::Local);
    }
    let body = format!("{marker}\n{ADMIN}\nadmin {op} {arg}\nexit 0");
    // Run as --app-subscriptions: fail closed if the managed marker is missing.
    Ok(INSTALLER.replacen(marker, &body, 1))
}

#[derive(Default)]
struct Info {
    names: String,
    core: String,
    bytes: Option<(u64, u64)>,
    usage: std::collections::BTreeMap<String, (u64, u64)>,
    guest: Option<String>,
    done: bool,
}
impl Info {
    fn parse(ip: Ipv4Addr, b: &[u8]) -> Result<Self> {
        let mut r = Self::default();
        for line in String::from_utf8_lossy(b).lines() {
            if let Some(names) = line.strip_prefix("VPS_NAMES ") {
                if !names.is_empty() && !names_ok(names) {
                    return Err(Failure::Reply);
                }
                r.names = names.to_string();
            } else if let Some(v) = line.strip_prefix("VPS_CORE ") {
                if v.len() > 32
                    || !v
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c))
                {
                    return Err(Failure::Reply);
                }
                r.core = v.to_owned()
            } else if let Some(row) = line.strip_prefix("VPS_USAGE ") {
                let mut fields = row.split(' ');
                let name = fields.next().ok_or(Failure::Reply)?;
                let mut number = || {
                    fields
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .ok_or(Failure::Reply)
                };
                let pair = (number()?, number()?);
                if fields.next().is_some()
                    || !name_ok(name)
                    || !r.names.split(',').any(|n| n == name)
                    || r.usage.insert(name.into(), pair).is_some()
                {
                    return Err(Failure::Reply);
                }
            } else if let Some(bytes) = line.strip_prefix("VPS_BYTES ") {
                if let Some((x, y)) = bytes.split_once(' ') {
                    r.bytes = x.parse().ok().zip(y.parse().ok())
                }
            } else if let Some(url) = line.strip_prefix("VPS_GUEST ") {
                if managed_ip(url) != Some(ip) || r.guest.is_some() {
                    return Err(Failure::Reply);
                }
                r.guest = Some(url.into())
            } else if matches!(line, "VPS_DONE ok" | "VPS_DONE current") {
                r.done = true
            }
        }
        Ok(r)
    }
}

fn run(s: &Session, op: &str, arg: &str) -> Result<Info> {
    let out = s.execute(Action::Links, &script(op, arg)?)?;
    let info = Info::parse(s.host.ip, &out)?;
    let valid = match op {
        "add" | "issue" => info.guest.is_some(),
        "list" => !info.core.is_empty(),
        _ => info.done,
    };
    if !valid {
        return Err(Failure::Reply);
    }
    Ok(info)
}
pub(super) fn manage(s: &Session, root: &Path) -> Result<Outcome> {
    let en = s.en;
    let tr = |ru, eng| label(en, ru, eng);
    let list = run(s, "list", "none")?;
    let count = if list.names.is_empty() {
        0
    } else {
        list.names.split(',').count()
    };
    let done = tr("Назад без изменений", "Exit without changes");
    let add = tr("Выдать доступ и показать QR", "Create guest and show QR");
    let show = tr("QR гостя", "Guest QR");
    let del = tr("Отозвать доступ…", "Revoke guest…");
    let backup = tr(
        "Сохранить список гостей на Mac",
        "Back up guest list on Mac",
    );
    let restore = tr(
        "Перенести гостей с новыми ключами…",
        "Import guests with new keys…",
    );
    let update = tr(
        "Обновить серверное ядро до 0.7.6…",
        "Update server core to 0.7.6…",
    );
    let bytes = list
        .bytes
        .map(|(rx, tx)| {
            format!(
                "{} · ↓ {} MiB ↑ {} MiB",
                tr(
                    "Интерфейс VPS с момента создания (все службы)",
                    "VPS interface since creation (all services)"
                ),
                rx >> 20,
                tx >> 20
            )
        })
        .unwrap_or_default();
    let mut actions = vec![done];
    if count < 32 {
        actions.push(add)
    }
    let stats = tr("Трафик гостей", "Guest traffic");
    if count > 0 {
        actions.extend([show, del, backup, stats])
    } else {
        actions.push(restore)
    }
    if list.core != "0.7.6" {
        actions.push(update)
    }
    let ip = s.host.ip;
    let guests = tr("Гостей", "Guests");
    let choice = dialog(
        en,
        &format!("{ip} · Core {} · {guests}: {count}\n{bytes}", list.core),
        &actions,
    )?;
    let confirm = tr("Подтверждаю", "Confirm");
    let warning = if choice == add || choice == restore {
        tr(
            "Служба перезапустится. Для счётчиков будет включён локальный API с паролем (127.0.0.1:29090).",
            "Service will restart. Counters enable a password-protected API on 127.0.0.1:29090.",
        )
    } else {
        tr(
            "Служба перезапустится. Соединения прервутся.",
            "Service restart will interrupt connections.",
        )
    };
    if choice == stats {
        let rows: Vec<_> = list
            .names
            .split(',')
            .map(|name| match list.usage.get(name) {
                Some((rx, tx)) => format!("{name} · ↓ {rx} B ↑ {tx} B"),
                None => format!("{name} · —"),
            })
            .collect();
        let mut options = vec![done];
        options.extend(rows.iter().map(String::as_str));
        dialog(
            en,
            tr(
                "С запуска ядра. Прочерк — нет данных.",
                "Since core start. Dash means unavailable.",
            ),
            &options,
        )?;
        return Ok(Outcome::Done);
    }
    let (op, arg) = if choice == add {
        let name = dialog(
            en,
            tr(
                "Имя гостя: латиница, цифры, дефис, подчёркивание (до 31 знака)",
                "Guest name: ASCII letters, digits, hyphen, underscore (up to 31)",
            ),
            &[""],
        )?;
        if !name_ok(&name) || list.names.split(',').any(|n| n == name) {
            return Err(Failure::Address);
        }
        ("add", name)
    } else if choice == show || choice == del {
        let mut names = vec![done];
        names.extend(list.names.split(','));
        let guest = dialog(en, &choice, &names)?;
        if guest == done {
            return Ok(Outcome::Done);
        }
        (if choice == show { "issue" } else { "revoke" }, guest)
    } else if choice == backup {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Failure::Local)?
            .as_secs();
        save(&root.join(format!("{ip}-{stamp}.roster")), &list.names)?;
        return Ok(Outcome::Done);
    } else if choice == restore {
        let mut files = vec![];
        for e in fs::read_dir(root).map_err(|_| Failure::Local)? {
            let e = e.map_err(|_| Failure::Local)?;
            let n = e.file_name().to_string_lossy().to_string();
            if e.file_type().map_err(|_| Failure::Local)?.is_file() && n.ends_with(".roster") {
                files.push(n)
            }
        }
        if files.is_empty() {
            return Err(Failure::NoBackup);
        }
        files.sort();
        let mut labels = vec![done];
        labels.extend(files.iter().rev().map(String::as_str));
        let path = dialog(
            en,
            tr(
                "Только имена. Потребуется выдать новые QR. Старый сервер не меняется.",
                "Names only. Share new QR codes. Source server is unchanged.",
            ),
            &labels,
        )?;
        if path == done {
            return Ok(Outcome::Done);
        }
        if !files.contains(&path) {
            return Err(Failure::Local);
        }
        let names = fs::read_to_string(root.join(path)).map_err(|_| Failure::Local)?;
        if !names_ok(&names) {
            return Err(Failure::Reply);
        }
        ("restore", names)
    } else if choice == update {
        ("update", "none".into())
    } else {
        return Ok(Outcome::Done);
    };
    if op != "issue"
        && dialog(
            en,
            &format!("{ip} · {choice}\n{arg}\n{warning}"),
            &[done, confirm],
        )? != confirm
    {
        return Ok(Outcome::Done);
    }
    let result = run(s, op, &arg)?;
    if let Some(url) = result.guest {
        return Ok(Outcome::Qr(url));
    }
    Ok(Outcome::Done)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_inputs_and_check_scripts() {
        for n in [
            "",
            "hi;id",
            "two words",
            "-name",
            "a\nb",
            "a,a",
            "guest/..",
            "$HOME",
        ] {
            assert!(script("restore", n).is_err());
        }
        for (op, arg) in [
            ("restore", "Alice,Bob"),
            ("revoke", "Bob"),
            ("add", "Alice"),
            ("issue", "Bob"),
            ("update", "none"),
            ("list", "none"),
        ] {
            let data = script(op, arg).unwrap();
            let mut bash = Command::new("/bin/bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            bash.stdin
                .take()
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
            assert!(bash.wait().unwrap().success());
        }
    }
    #[test]
    fn account_usage_is_scoped_to_roster() {
        let ip = Ipv4Addr::new(8, 8, 4, 4);
        let result = Info::parse(ip, b"VPS_NAMES Alice,Bob\nVPS_USAGE Alice 121 129").unwrap();
        assert_eq!(result.usage["Alice"], (121, 129));
        assert!(!result.usage.contains_key("Bob"));
        for bad in ["Bob 1 2", "Alice 1 -2", "Alice 1 2\nVPS_USAGE Alice 2 3"] {
            assert!(
                Info::parse(ip, format!("VPS_NAMES Alice\nVPS_USAGE {bad}").as_bytes()).is_err()
            );
        }
    }
    #[test]
    fn parse_stats_and_reject_wrong_server() {
        let ip = Ipv4Addr::new(8, 8, 4, 4);
        let info = Info::parse(
            ip,
            b"VPS_NAMES Alice,Bob\nVPS_CORE 0.7.6\nVPS_BYTES 123 456",
        )
        .unwrap();
        assert_eq!(info.bytes, Some((123, 456)));
        assert_eq!(info.names, "Alice,Bob");
        assert!(
            Info::parse(
                ip,
                format!("VPS_GUEST https://8.8.8.8/sub/{}", "a".repeat(48)).as_bytes()
            )
            .is_err()
        );
    }
    #[test]
    fn inventory_has_no_password_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let s = Session::open(Host::parse("8.8.4.4").unwrap(), false).unwrap();
        let h = "root@8.8.4.4:22";
        remember(&s.dir, h, "One", "healthy").unwrap();
        let file = s.dir.join(format!("{h}.host"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "One\thealthy");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(file).unwrap();
    }
}
