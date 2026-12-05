//! One certificate authority for the home sites of every server.
//! The app keeps the root key; a server gets an intermediate.

use std::path::{Path, PathBuf};

use hyper::StatusCode;

use crate::api::{connect_error, Codec, Resp};
use crate::install::execute::{openssl_bin, run_quiet, systemctl_bin};
use crate::pb;

const DIR: &str = "/etc/caddy/shared-ca";
const STORAGE: &str = "/var/lib/caddy/.local/share/caddy/certificates";
const MARKER: &str = "# gryonixnexus: shared-ca";
const LARGEST_PROFILE: usize = 1 << 20;

fn dir() -> PathBuf {
    PathBuf::from(std::env::var("GRYONIXNEXUSD_SHARED_CA_DIR").unwrap_or_else(|_| DIR.to_string()))
}

fn storage() -> PathBuf {
    PathBuf::from(std::env::var("GRYONIXNEXUSD_CADDY_CERTIFICATES").unwrap_or_else(|_| STORAGE.to_string()))
}

/// The global `pki` lines that point Caddy at the files
pub fn pki_lines(dir: &Path) -> Vec<String> {
    let path = |name: &str| dir.join(name).display().to_string();
    vec![
        "\tpki {".to_string(),
        format!("\t\t{MARKER}"),
        "\t\tca local {".to_string(),
        "\t\t\troot {".to_string(),
        format!("\t\t\t\tcert {}", path("root.crt")),
        "\t\t\t}".to_string(),
        "\t\t\tintermediate {".to_string(),
        format!("\t\t\t\tcert {}", path("intermediate.crt")),
        format!("\t\t\t\tkey {}", path("intermediate.key")),
        "\t\t\t}".to_string(),
        "\t\t}".to_string(),
        "\t}".to_string(),
    ]
}

/// Global block lines without the managed `pki` block
fn without_managed_pki(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let starts = lines[index].trim() == "pki {" && lines.get(index + 1).is_some_and(|next| next.trim() == MARKER);
        if !starts {
            out.push(lines[index].clone());
            index += 1;
            continue;
        }
        let mut depth = 0i32;
        while index < lines.len() {
            depth += lines[index].matches('{').count() as i32 - lines[index].matches('}').count() as i32;
            index += 1;
            if depth <= 0 {
                break;
            }
        }
    }
    out
}

/// Whether Caddy is told to use the shared authority
pub fn is_in_use(caddyfile: &str) -> bool {
    caddyfile.lines().any(|line| line.trim() == MARKER)
}

/// The Caddyfile with the managed `pki` block toggled
pub fn with_pki(caddyfile: &str, dir: Option<&Path>) -> String {
    let blocks: Vec<String> = crate::install::caddy::top_level_blocks(caddyfile)
        .into_iter()
        .map(|block| block.trim().to_string())
        .filter(|block| !block.is_empty())
        .collect();
    let is_global = |block: &String| block.lines().next().is_some_and(|line| line.trim() == "{");
    let global = blocks.iter().find(|block| is_global(block)).cloned();
    if global.is_none() && dir.is_none() {
        return caddyfile.to_string();
    }
    let global = global.unwrap_or_else(|| crate::install::caddy::GLOBAL_OPTIONS.to_string());
    let lines: Vec<String> = global.lines().map(str::to_string).collect();
    let mut kept = without_managed_pki(&lines);
    if let Some(dir) = dir {
        let close = kept.iter().rposition(|line| line.trim() == "}").unwrap_or(kept.len());
        kept.splice(close..close, pki_lines(dir));
    }
    let mut out = vec![kept.join("\n")];
    out.extend(blocks.into_iter().filter(|block| !is_global(block)));
    let text = crate::install::caddy::caddyfile(&out);
    if caddyfile.ends_with('\n') { format!("{text}\n") } else { text }
}

/// PEM blocks of one kind, in order
pub fn pem_blocks(text: &str, label: &str) -> Vec<String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let Some(stop) = rest[start..].find(&end) else { break };
        let stop = start + stop + end.len();
        blocks.push(format!("{}\n", &rest[start..stop]));
        rest = &rest[stop..];
    }
    blocks
}

fn private_key_block(text: &str) -> Option<String> {
    ["PRIVATE KEY", "EC PRIVATE KEY"].iter().find_map(|label| pem_blocks(text, label).into_iter().next())
}

/// The three files, shape-checked
fn validated(req: &pb::SetSharedCaRequest) -> Result<(String, String, String), String> {
    let root = pem_blocks(&req.root_pem, "CERTIFICATE");
    let intermediate = pem_blocks(&req.intermediate_pem, "CERTIFICATE");
    let key = private_key_block(&req.intermediate_key_pem);
    match (root.as_slice(), intermediate.as_slice(), key) {
        ([root], [intermediate], Some(key)) => Ok((root.clone(), intermediate.clone(), key)),
        _ => Err("expected one root, one intermediate and its private key, all PEM".to_string()),
    }
}

async fn openssl_says(args: &[&str]) -> Result<String, String> {
    let out = tokio::process::Command::new(openssl_bin())
        .args(args)
        .output()
        .await
        .map_err(|err| format!("openssl did not run: {err}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// The intermediate chains to the root and matches its key
async fn check_chain(dir: &Path) -> Result<(), String> {
    let file = |name: &str| dir.join(name).display().to_string();
    let (root, intermediate, key) = (file("root.crt"), file("intermediate.crt"), file("intermediate.key"));
    openssl_says(&["verify", "-x509_strict", "-CAfile", &root, &intermediate])
        .await
        .map_err(|why| format!("the intermediate is not signed by the root: {why}"))?;
    let from_cert = openssl_says(&["x509", "-in", &intermediate, "-noout", "-pubkey"]).await?;
    let from_key = openssl_says(&["pkey", "-in", &key, "-pubout"]).await?;
    if from_cert.trim() != from_key.trim() {
        return Err("the private key does not belong to the intermediate".to_string());
    }
    Ok(())
}

fn write_private(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
        .map_err(|err| format!("could not write {}: {err}", path.display()))
}

/// Writes the files into a folder beside the live one
async fn staged_files(req: &pb::SetSharedCaRequest) -> Result<PathBuf, String> {
    let (root, intermediate, key) = validated(req)?;
    let staged = dir().with_extension("new");
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged).map_err(|err| format!("could not create {}: {err}", staged.display()))?;
    write_private(&staged.join("root.crt"), &root, 0o644)?;
    write_private(&staged.join("intermediate.crt"), &intermediate, 0o644)?;
    write_private(&staged.join("intermediate.key"), &key, 0o600)?;
    if let Err(why) = check_chain(&staged).await {
        let _ = std::fs::remove_dir_all(&staged);
        return Err(why);
    }
    let _ = run_quiet("chown", &["-R", "caddy:caddy", &staged.display().to_string()]).await;
    Ok(staged)
}

/// Swaps the staged folder in, keeping the old one aside
fn swap_in(staged: &Path) -> Result<Option<PathBuf>, String> {
    let live = dir();
    let previous = live.with_extension("old");
    let _ = std::fs::remove_dir_all(&previous);
    let kept = live.exists().then(|| previous.clone());
    if let Some(kept) = &kept {
        std::fs::rename(&live, kept).map_err(|err| format!("could not move {}: {err}", live.display()))?;
    }
    std::fs::rename(staged, &live).map_err(|err| format!("could not place {}: {err}", live.display()))?;
    Ok(kept)
}

fn swap_back(kept: Option<PathBuf>) {
    let live = dir();
    let _ = std::fs::remove_dir_all(&live);
    if let Some(kept) = kept {
        let _ = std::fs::rename(kept, &live);
    }
}

/// Forgets issued home-site certificates, so new ones follow the authority
async fn restart_with_fresh_certificates() -> Result<(), String> {
    let _ = std::fs::remove_dir_all(storage().join("local"));
    run_quiet(&systemctl_bin(), &["restart", "caddy"])
        .await
        .map_err(|()| "Caddy did not restart with the new authority".to_string())
}

async fn apply(req: &pb::SetSharedCaRequest) -> Result<(), String> {
    let use_shared = !req.root_pem.trim().is_empty();
    let kept = if use_shared { swap_in(&staged_files(req).await?)? } else { None };
    let live = dir();
    let target = use_shared.then_some(live.as_path());
    let edit = |existing: &str| Ok(with_pki(existing, target));
    if let Err(why) = crate::install::execute::apply_caddyfile_edit(edit).await {
        if use_shared {
            swap_back(kept);
        }
        return Err(why);
    }
    if !use_shared {
        let _ = std::fs::remove_dir_all(&live);
    }
    restart_with_fresh_certificates().await
}

fn state() -> pb::SharedCaState {
    if !is_in_use(&crate::install::execute::current_caddyfile()) {
        return pb::SharedCaState::default();
    }
    let read = |name: &str| std::fs::read_to_string(dir().join(name)).unwrap_or_default();
    pb::SharedCaState { root_pem: read("root.crt"), intermediate_pem: read("intermediate.crt") }
}

/// The shared root PEM, when Caddy uses it
pub fn shared_root_pem() -> Option<String> {
    let root = state().root_pem;
    (!root.is_empty()).then_some(root)
}

pub async fn get_shared_ca(codec: Codec, _req: pb::GetSharedCaRequest) -> Resp {
    reply(codec, &state())
}

pub async fn set_shared_ca(codec: Codec, req: pb::SetSharedCaRequest) -> Resp {
    match apply(&req).await {
        Ok(()) => reply(codec, &state()),
        Err(why) => connect_error(StatusCode::BAD_REQUEST, "failed_precondition", &why),
    }
}

fn reply<M: prost::Message + serde::Serialize>(codec: Codec, message: &M) -> Resp {
    codec
        .encode(message)
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

/// Publicly trusted certificates Caddy holds, by name
pub fn public_certificates(storage: &Path) -> Vec<(String, PathBuf, PathBuf)> {
    let mut found = Vec::new();
    let issuers = std::fs::read_dir(storage).map(|entries| entries.flatten().map(|e| e.path()).collect::<Vec<_>>());
    for issuer in issuers.unwrap_or_default() {
        if issuer.file_name().is_some_and(|name| name == "local") {
            continue;
        }
        let names = std::fs::read_dir(&issuer).map(|entries| entries.flatten().map(|e| e.path()).collect::<Vec<_>>());
        for name_dir in names.unwrap_or_default() {
            let Some(name) = name_dir.file_name().and_then(|n| n.to_str()).map(str::to_string) else { continue };
            let (crt, key) = (name_dir.join(format!("{name}.crt")), name_dir.join(format!("{name}.key")));
            if crt.is_file() && key.is_file() && !name.contains('*') {
                found.push((name, crt, key));
            }
        }
    }
    found.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    found
}

/// The first certificate valid for another day
async fn signing_certificate() -> Option<(String, PathBuf, PathBuf)> {
    for (name, crt, key) in public_certificates(&storage()) {
        let crt_text = crt.display().to_string();
        if openssl_says(&["x509", "-in", &crt_text, "-noout", "-checkend", "86400"]).await.is_ok() {
            return Some((name, crt, key));
        }
    }
    None
}

fn scratch_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let path = std::env::temp_dir().join(format!("gryonixnexus-sign-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&path)
        .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)))
        .map_err(|err| format!("could not create {}: {err}", path.display()))?;
    Ok(path)
}

/// Signs the bytes as CMS, leaf first, chain beside it
pub async fn sign_with(profile: &[u8], crt: &Path, key: &Path) -> Result<Vec<u8>, String> {
    let chain = std::fs::read_to_string(crt).map_err(|err| format!("could not read {}: {err}", crt.display()))?;
    let certs = pem_blocks(&chain, "CERTIFICATE");
    let Some(leaf) = certs.first() else { return Err("the certificate file holds no certificate".to_string()) };
    let scratch = scratch_dir()?;
    let file = |name: &str| scratch.join(name).display().to_string();
    let written = std::fs::write(scratch.join("leaf.crt"), leaf)
        .and_then(|()| std::fs::write(scratch.join("chain.crt"), certs[1..].concat()))
        .and_then(|()| std::fs::write(scratch.join("profile"), profile));
    let mut args = vec!["cms", "-sign", "-binary", "-nodetach", "-outform", "DER", "-md", "sha256"];
    let (leaf_path, chain_path, key_path) = (file("leaf.crt"), file("chain.crt"), key.display().to_string());
    let (in_path, out_path) = (file("profile"), file("signed"));
    args.extend(["-signer", &leaf_path, "-inkey", &key_path, "-in", &in_path, "-out", &out_path]);
    if certs.len() > 1 {
        args.extend(["-certfile", &chain_path]);
    }
    let result = match written {
        Ok(()) => openssl_says(&args).await.and_then(|_| std::fs::read(&out_path).map_err(|err| err.to_string())),
        Err(err) => Err(err.to_string()),
    };
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

pub async fn sign_profile(codec: Codec, req: pb::SignProfileRequest) -> Resp {
    if req.profile.is_empty() || req.profile.len() > LARGEST_PROFILE {
        return connect_error(StatusCode::BAD_REQUEST, "invalid_argument", "the profile is empty or too large");
    }
    let Some((name, crt, key)) = signing_certificate().await else {
        return reply(codec, &pb::SignProfileResponse::default());
    };
    match sign_with(&req.profile, &crt, &key).await {
        Ok(signed) => reply(codec, &pb::SignProfileResponse { signed, signer: name }),
        Err(why) => connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &format!("signing failed: {why}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "{\n\torder respond before forward_auth\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\nvault.home.lan {\n\ttls internal\n\treverse_proxy 127.0.0.1:8082\n}\n";

    #[test]
    fn the_pki_block_goes_in_once_and_comes_out_cleanly() {
        let dir = Path::new("/srv/ca");
        let on = with_pki(FILE, Some(dir));
        assert!(is_in_use(&on), "{on}");
        assert!(on.contains("\t\t\t\tkey /srv/ca/intermediate.key\n"), "{on}");
        assert!(on.ends_with("\treverse_proxy 127.0.0.1:8082\n}\n"), "{on}");
        assert_eq!(with_pki(&on, Some(dir)), on);
        assert_eq!(with_pki(&on, None), FILE);
    }

    #[test]
    fn a_file_without_a_global_block_gets_one() {
        let bare = "vault.local {\n\ttls internal\n}\n";
        let on = with_pki(bare, Some(Path::new("/srv/ca")));
        assert!(on.starts_with("{\n\torder respond before forward_auth"), "{on}");
        assert!(on.contains("vault.local {"), "{on}");
        assert_eq!(with_pki(bare, None), bare);
    }

    #[test]
    fn a_pki_block_the_owner_wrote_is_kept() {
        let own = FILE.replacen("\tservers {", "\tpki {\n\t\tca other {\n\t\t}\n\t}\n\tservers {", 1);
        let on = with_pki(&own, Some(Path::new("/srv/ca")));
        assert!(on.contains("\t\tca other {"), "{on}");
        assert_eq!(with_pki(&on, None), own);
    }

    #[test]
    fn pem_blocks_come_out_in_order() {
        let text = "x\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\nmid\n-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----\n";
        let blocks = pem_blocks(text, "CERTIFICATE");
        assert_eq!(blocks.len(), 2);
        assert!(blocks[1].contains("BB"));
        assert!(private_key_block("-----BEGIN EC PRIVATE KEY-----\nK\n-----END EC PRIVATE KEY-----").is_some());
    }

    #[test]
    fn requests_of_the_wrong_shape_are_refused() {
        let cert = "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n";
        let good = pb::SetSharedCaRequest { root_pem: cert.into(), intermediate_pem: cert.into(), intermediate_key_pem: key.into() };
        assert!(validated(&good).is_ok());
        let two_roots = pb::SetSharedCaRequest { root_pem: format!("{cert}{cert}"), ..good.clone() };
        assert!(validated(&two_roots).is_err());
        let no_key = pb::SetSharedCaRequest { intermediate_key_pem: String::new(), ..good };
        assert!(validated(&no_key).is_err());
    }

    #[test]
    fn only_publicly_issued_named_certificates_sign() {
        let root = std::env::temp_dir().join(format!("gx-pubcerts-{}", std::process::id()));
        for (issuer, name) in [("local", "vault.local"), ("acme-v02", "example.net"), ("acme-v02", "mail.example.net"), ("acme-v02", "*.example.net")] {
            let dir = root.join(issuer).join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.crt")), "c").unwrap();
            std::fs::write(dir.join(format!("{name}.key")), "k").unwrap();
        }
        let names: Vec<String> = public_certificates(&root).into_iter().map(|(name, _, _)| name).collect();
        assert_eq!(names, vec!["example.net".to_string(), "mail.example.net".to_string()]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn has_openssl() -> bool {
        std::process::Command::new(openssl_bin()).arg("version").output().is_ok_and(|out| out.status.success())
    }

    fn run(args: &[&str]) {
        let out = std::process::Command::new(openssl_bin()).args(args).output().unwrap();
        assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A root, an intermediate it signed, and an unrelated key
    fn make_chain(dir: &Path) {
        let p = |name: &str| dir.join(name).display().to_string();
        std::fs::write(dir.join("ext"), "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n").unwrap();
        for name in ["root.key", "intermediate.key", "other.key"] {
            run(&["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", &p(name)]);
        }
        run(&["req", "-x509", "-new", "-key", &p("root.key"), "-subj", "/CN=Test Root", "-days", "30",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", &p("root.crt")]);
        run(&["req", "-new", "-key", &p("intermediate.key"), "-subj", "/CN=Test Intermediate", "-out", &p("i.csr")]);
        run(&["x509", "-req", "-in", &p("i.csr"), "-CA", &p("root.crt"), "-CAkey", &p("root.key"), "-days", "20",
              "-extfile", &p("ext"), "-out", &p("intermediate.crt")]);
    }

    #[tokio::test]
    async fn the_chain_check_takes_a_real_pair_and_refuses_a_foreign_key() {
        if !has_openssl() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("gx-chain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_chain(&dir);
        assert_eq!(check_chain(&dir).await, Ok(()));
        std::fs::copy(dir.join("other.key"), dir.join("intermediate.key")).unwrap();
        assert!(check_chain(&dir).await.unwrap_err().contains("does not belong"));
        std::fs::copy(dir.join("root.crt"), dir.join("intermediate.crt")).unwrap();
        assert!(check_chain(&dir).await.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_signed_profile_verifies_and_carries_the_original_bytes() {
        if !has_openssl() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("gx-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_chain(&dir);
        let p = |name: &str| dir.join(name).display().to_string();
        run(&["req", "-new", "-key", &p("other.key"), "-subj", "/CN=example.net", "-out", &p("l.csr")]);
        run(&["x509", "-req", "-in", &p("l.csr"), "-CA", &p("intermediate.crt"), "-CAkey", &p("intermediate.key"),
              "-days", "10", "-out", &p("leaf.crt")]);
        let full = format!("{}{}", std::fs::read_to_string(dir.join("leaf.crt")).unwrap(),
                           std::fs::read_to_string(dir.join("intermediate.crt")).unwrap());
        std::fs::write(dir.join("example.net.crt"), full).unwrap();
        let profile = b"<?xml version=\"1.0\"?><plist><dict/></plist>";
        let signed = sign_with(profile, &dir.join("example.net.crt"), &dir.join("other.key")).await.unwrap();
        std::fs::write(dir.join("signed.der"), &signed).unwrap();
        run(&["cms", "-verify", "-inform", "DER", "-in", &p("signed.der"), "-CAfile", &p("root.crt"), "-out", &p("back")]);
        assert_eq!(std::fs::read(dir.join("back")).unwrap(), profile);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
