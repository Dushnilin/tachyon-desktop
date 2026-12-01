//! Локальный loopback Control-IPC (`.control.json` + токен) и клиентские вызовы для CLI.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAX_IPC_REQ_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEndpointInfo {
    pub port: u16,
    pub pid: u32,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequest {
    pub token: String,
    pub action: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub error: String,
}

pub fn control_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(".control.json")
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_hex_token() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let mut s = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

fn write_control_file(path: &Path, info: &ControlEndpointInfo) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_string(info).map_err(|e| io::Error::other(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = std::fs::remove_file(path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(raw.as_bytes())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, raw.as_bytes())?;
    }
    Ok(())
}

pub fn cleanup_control_file_if_owned(data_dir: &Path) {
    let path = control_file_path(data_dir);
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(info) = serde_json::from_str::<ControlEndpointInfo>(&raw)
        && info.pid == std::process::id()
    {
        let _ = std::fs::remove_file(&path);
    }
}

/// Запускает loopback Control-IPC сервер с переданным обработчиком действий.
pub async fn start_control_server<F, Fut>(data_dir: PathBuf, handler: F) -> io::Result<u16>
where
    F: Fn(String, Value) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ControlResponse> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let token = generate_hex_token()?;
    let info = ControlEndpointInfo {
        port,
        pid: std::process::id(),
        token: token.clone(),
    };
    let path = control_file_path(&data_dir);
    write_control_file(&path, &info)?;

    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            let expected = token.clone();
            tokio::spawn(async move {
                let _ = handle_conn(stream, &expected, &*h).await;
            });
        }
    });
    Ok(port)
}

async fn handle_conn<F, Fut>(stream: TcpStream, expected_token: &str, handler: &F) -> io::Result<()>
where
    F: Fn(String, Value) -> Fut,
    Fut: std::future::Future<Output = ControlResponse>,
{
    let (reader, mut writer) = stream.into_split();
    let mut limited = BufReader::new(reader.take(MAX_IPC_REQ_BYTES + 1));
    let mut line = String::new();
    let read_res = tokio::time::timeout(Duration::from_secs(3), limited.read_line(&mut line)).await;
    match read_res {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(()),
        Ok(Ok(_)) => {}
    }
    if line.len() as u64 > MAX_IPC_REQ_BYTES {
        writer
            .write_all(b"{\"ok\":false,\"error\":\"request_too_large\"}\n")
            .await?;
        writer.flush().await?;
        return Ok(());
    }
    let Ok(req) = serde_json::from_str::<ControlRequest>(line.trim()) else {
        writer
            .write_all(b"{\"ok\":false,\"error\":\"invalid_json\"}\n")
            .await?;
        writer.flush().await?;
        return Ok(());
    };
    if !constant_time_eq(req.token.as_bytes(), expected_token.as_bytes()) {
        writer
            .write_all(b"{\"ok\":false,\"error\":\"unauthorized\"}\n")
            .await?;
        writer.flush().await?;
        return Ok(());
    }
    let resp = handler(req.action, req.payload).await;
    let mut out = serde_json::to_string(&resp)
        .unwrap_or_else(|_| json!({"ok":false,"error":"encode_error"}).to_string());
    out.push('\n');
    writer.write_all(out.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Отправляет команду запущенному экземпляру `tachyon-desktop` через `.control.json`.
pub async fn send_control_command(
    data_dir: &Path,
    action: &str,
    payload: Value,
) -> Result<ControlResponse, String> {
    let path = control_file_path(data_dir);
    let raw = std::fs::read_to_string(&path).map_err(|_| {
        "Экземпляр Tachyon Desktop не запущен (.control.json не найден)".to_string()
    })?;
    let info: ControlEndpointInfo =
        serde_json::from_str(&raw).map_err(|e| format!("Повреждён .control.json: {e}"))?;

    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect((Ipv4Addr::LOCALHOST, info.port)),
    )
    .await
    .map_err(|_| "Таймаут подключения к локальному IPC".to_string())?
    .map_err(|e| format!("Не удалось подключиться к локальному IPC: {e}"))?;

    let req = ControlRequest {
        token: info.token,
        action: action.to_string(),
        payload,
    };
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    tokio::time::timeout(Duration::from_secs(8), reader.read_line(&mut resp_line))
        .await
        .map_err(|_| "Таймаут ответа от локального IPC".to_string())?
        .map_err(|e| e.to_string())?;
    serde_json::from_str::<ControlResponse>(resp_line.trim())
        .map_err(|e| format!("Некорректный ответ IPC: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_works() {
        assert!(constant_time_eq(b"abcdef1234", b"abcdef1234"));
        assert!(!constant_time_eq(b"abcdef1234", b"abcdef1235"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[tokio::test]
    async fn loopback_ipc_roundtrip() {
        let dir = std::env::temp_dir().join(format!("tachyon_win_ipc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _port = start_control_server(dir.clone(), |action, _| async move {
            ControlResponse {
                ok: true,
                data: json!({ "echo": action }),
                error: String::new(),
            }
        })
        .await
        .expect("start server");

        let resp = send_control_command(&dir, "status", Value::Null)
            .await
            .expect("send status");
        assert!(resp.ok);
        assert_eq!(resp.data["echo"], "status");
        cleanup_control_file_if_owned(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
