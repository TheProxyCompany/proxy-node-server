//! Cross-platform `cloudflared` binary resolution and GitHub release installer
//! (macOS `darwin-arm64`/`darwin-amd64` `.tgz` and Linux `linux-arm64`/`linux-amd64` binary).

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::process::Command;

use super::{InstallProgress, TunnelManager};

const CLOUDFLARED_VERSION: (u32, u32, u32) = (2026, 12, 2);

fn parse_cloudflared_version(output: &str) -> Option<(u32, u32, u32)> {
    for token in output.split_whitespace() {
        let trimmed = token
            .trim_start_matches('v')
            .trim_end_matches(|c: char| !c.is_ascii_digit());
        let mut parts = trimmed.split('.');
        let (Some(major), Some(minor), Some(patch)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let patch = patch.split(['-', '+']).next().unwrap_or(patch);
        if let (Ok(major), Ok(minor), Ok(patch)) = (
            major.parse::<u32>(),
            minor.parse::<u32>(),
            patch.parse::<u32>(),
        ) {
            return Some((major, minor, patch));
        }
    }
    None
}

async fn cloudflared_meets_min_version(path: &Path) -> bool {
    let output = match tokio::time::timeout(
        Duration::from_secs(5),
        Command::new(path).arg("--version").output(),
    )
    .await
    {
        Ok(Ok(output)) if output.status.success() => output,
        Ok(Ok(output)) => {
            tracing::warn!(
                path = %path.display(),
                status = ?output.status.code(),
                "cloudflared --version exited with non-zero status"
            );
            return false;
        }
        Ok(Err(err)) => {
            tracing::warn!(
                path = %path.display(),
                %err,
                "failed to run cloudflared --version"
            );
            return false;
        }
        Err(_) => {
            tracing::warn!(
                path = %path.display(),
                "cloudflared --version timed out after 5s"
            );
            return false;
        }
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    match parse_cloudflared_version(&combined) {
        Some(version) => version >= CLOUDFLARED_VERSION,
        None => {
            tracing::warn!(
                path = %path.display(),
                output = %combined.trim(),
                "could not parse cloudflared version output"
            );
            false
        }
    }
}

pub fn managed_cloudflared_path() -> Result<PathBuf, String> {
    Ok(application_dir()?.join("bin/cloudflared"))
}

pub(super) fn application_dir() -> Result<PathBuf, String> {
    if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "Could not resolve HOME directory".to_string())?;
        Ok(home.join("Library/Application Support/com.TheProxyCompany.Eden"))
    } else {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .ok_or_else(|| "Could not resolve data directory".to_string())?;
        Ok(base.join("proxy-node-server"))
    }
}

fn cloudflared_release_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent("Proxy/1.0")
        .https_only(true)
        .timeout(Duration::from_secs(180))
}

fn cloudflared_release_url() -> (String, bool) {
    let version = format!(
        "{}.{}.{}",
        CLOUDFLARED_VERSION.0, CLOUDFLARED_VERSION.1, CLOUDFLARED_VERSION.2
    );
    let base = format!("https://github.com/cloudflare/cloudflared/releases/download/{version}");
    if cfg!(target_os = "macos") {
        if cfg!(target_arch = "x86_64") {
            (format!("{base}/cloudflared-darwin-amd64.tgz"), true)
        } else {
            (format!("{base}/cloudflared-darwin-arm64.tgz"), true)
        }
    } else if cfg!(target_arch = "aarch64") {
        (format!("{base}/cloudflared-linux-arm64"), false)
    } else {
        (format!("{base}/cloudflared-linux-amd64"), false)
    }
}

fn cloudflared_release_sha256() -> &'static str {
    if cfg!(target_os = "macos") {
        if cfg!(target_arch = "x86_64") {
            "f64432dc7b116f78f70853900cc2bb2fd8bc2d9b38acd704b23dcdce2cacfa97"
        } else {
            "9a01239dc2fbdb1af4b7ea7230db612069ae2e6a2ca4466ee70e18b04b7156e3"
        }
    } else if cfg!(target_arch = "aarch64") {
        "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947"
    } else {
        "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2"
    }
}

impl TunnelManager {
    pub async fn which_cloudflared(&self) -> Result<String, String> {
        let managed = managed_cloudflared_path()?;
        if managed.exists() {
            if cloudflared_meets_min_version(&managed).await {
                return Ok(managed.to_string_lossy().to_string());
            }
            tracing::warn!(
                path = %managed.display(),
                min_version = ?CLOUDFLARED_VERSION,
                "managed cloudflared is below minimum version; upgrading"
            );
        }

        if let Ok(output) = Command::new("which").arg("cloudflared").output().await
            && output.status.success()
        {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                if cloudflared_meets_min_version(Path::new(&path)).await {
                    return Ok(path);
                }
                tracing::warn!(
                    path = %path,
                    min_version = ?CLOUDFLARED_VERSION,
                    "PATH cloudflared is below minimum version; installing managed binary"
                );
            }
        }

        self.install_cloudflared(&managed).await?;
        Ok(managed.to_string_lossy().to_string())
    }

    async fn install_cloudflared(&self, dest: &Path) -> Result<(), String> {
        let result = self.install_cloudflared_inner(dest).await;
        self.set_install_state(None).await;
        result
    }

    async fn install_cloudflared_inner(&self, dest: &Path) -> Result<(), String> {
        let parent = dest
            .parent()
            .ok_or_else(|| "Managed cloudflared path has no parent".to_string())?;
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|err| format!("Failed to create {}: {}", parent.display(), err))?;

        let (url, is_tgz) = cloudflared_release_url();

        self.set_install_state(Some(InstallProgress {
            phase: "downloading".to_string(),
            progress: 0.0,
        }))
        .await;

        let response = cloudflared_release_client_builder()
            .build()
            .map_err(|err| format!("Failed to build HTTP client: {}", err))?
            .get(url.as_str())
            .send()
            .await
            .map_err(|err| format!("Failed to download cloudflared: {}", err))?
            .error_for_status()
            .map_err(|err| format!("cloudflared download returned error: {}", err))?;

        let total_size = response.content_length();
        let mut stream = response.bytes_stream();
        let mut bytes: Vec<u8> = match total_size {
            Some(n) => Vec::with_capacity(n as usize),
            None => Vec::new(),
        };
        let mut downloaded: u64 = 0;
        let mut last_reported: f64 = 0.0;

        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|err| format!("cloudflared download stream error: {}", err))?;
            bytes.extend_from_slice(&chunk);
            downloaded += chunk.len() as u64;
            if let Some(total) = total_size
                && total > 0
            {
                let progress = (downloaded as f64 / total as f64).min(1.0);
                if progress - last_reported >= 0.01 || progress >= 1.0 {
                    last_reported = progress;
                    self.set_install_state(Some(InstallProgress {
                        phase: "downloading".to_string(),
                        progress,
                    }))
                    .await;
                }
            }
        }

        let expected_sha256 = cloudflared_release_sha256();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let actual_sha256 = format!("{:x}", hasher.finalize());
        if actual_sha256 != expected_sha256 {
            return Err(format!(
                "cloudflared checksum mismatch: expected {expected_sha256}, got {actual_sha256}"
            ));
        }

        self.set_install_state(Some(InstallProgress {
            phase: "extracting".to_string(),
            progress: 0.0,
        }))
        .await;

        let dest_path = dest.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let parent = dest_path
                .parent()
                .ok_or_else(|| "Managed cloudflared path has no parent".to_string())?;
            let tmp_path = parent.join(format!(".cloudflared.tmp-{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp_path);

            let install_result = (|| -> Result<(), String> {
                if is_tgz {
                    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
                    let mut archive = tar::Archive::new(decoder);
                    let mut found = false;
                    for entry in archive
                        .entries()
                        .map_err(|err| format!("Failed to read tarball: {}", err))?
                    {
                        let mut entry =
                            entry.map_err(|err| format!("Tarball entry error: {}", err))?;
                        let entry_path = entry
                            .path()
                            .map_err(|err| format!("Tarball entry path error: {}", err))?
                            .to_path_buf();
                        let file_name = entry_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("");
                        if file_name == "cloudflared" {
                            entry
                                .unpack(&tmp_path)
                                .map_err(|err| format!("Failed to extract cloudflared: {}", err))?;
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        return Err("Tarball did not contain a cloudflared binary".into());
                    }
                } else {
                    std::fs::write(&tmp_path, &bytes)
                        .map_err(|err| format!("Failed to write cloudflared: {}", err))?;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = std::fs::metadata(&tmp_path)
                        .map_err(|err| format!("stat after extract failed: {}", err))?
                        .permissions();
                    perms.set_mode(0o755);
                    std::fs::set_permissions(&tmp_path, perms)
                        .map_err(|err| format!("chmod cloudflared failed: {}", err))?;
                }
                std::fs::rename(&tmp_path, &dest_path)
                    .map_err(|err| format!("Failed to atomically replace cloudflared: {}", err))?;
                Ok(())
            })();

            if install_result.is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
            install_result
        })
        .await
        .map_err(|err| format!("cloudflared extraction task panicked: {}", err))??;

        self.set_install_state(Some(InstallProgress {
            phase: "finalizing".to_string(),
            progress: 1.0,
        }))
        .await;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cloudflared_release_client_starts_tls() {
        use tokio::io::AsyncReadExt;

        let (url, _) = cloudflared_release_url();
        assert!(url.starts_with("https://"), "expected https url, got {url}");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("https://{addr}/");
        let client = cloudflared_release_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let http_err = tokio::time::timeout(
            Duration::from_secs(2),
            client.get(format!("http://{addr}/")).send(),
        )
        .await
        .expect("https_only rejection must fail immediately without connecting")
        .expect_err("production cloudflared client must reject plaintext HTTP URLs");
        assert!(
            http_err.is_builder(),
            "expected reqwest builder rejection for plain http, got: {http_err:?}"
        );
        let hello = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 6];
            stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!((prefix[0], prefix[1], prefix[5]), (22, 3, 1));
        };
        tokio::select! {
            result = client.get(url).send() => panic!("Request ended before ClientHello: {result:?}"),
            result = tokio::time::timeout(std::time::Duration::from_secs(5), hello) => {
                result.expect("ClientHello timed out")
            }
        }
    }
}
