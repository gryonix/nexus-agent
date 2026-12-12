//! Stalwart mailboxes through its JMAP management API on the loopback port

use serde_json::{json, Value};

use super::{human, mailbox, redact, run_command, EngineFailure};
use crate::install::mail::stalwart::{curl_config, request, ADMIN_FILE, SERVICE_ID};
use crate::{discover, pb};

const API_TIMEOUT_SECS: &str = "30";

/// The administrator login the install saved
pub(crate) struct Access {
    user: String,
    password: String,
}

impl Access {
    fn from_admin_file(text: &str) -> Option<Access> {
        let mut lines = text.lines();
        let user = lines.next()?.trim().to_string();
        let password = lines.next()?.trim().to_string();
        if user.is_empty() || password.is_empty() {
            return None;
        }
        Some(Access { user, password })
    }
}

/// The saved administrator login, user then password
pub(crate) async fn admin_login() -> Option<(String, String)> {
    let access = find().await.ok().flatten()?;
    Some((access.user, access.password))
}

pub(super) async fn find() -> Result<Option<Access>, EngineFailure> {
    let dir = discover::directory_of_service(SERVICE_ID).await.map_err(EngineFailure::Unreachable)?;
    let Some(dir) = dir else { return Ok(None) };
    let saved = tokio::fs::read_to_string(dir.join(ADMIN_FILE)).await;
    match saved.ok().as_deref().and_then(Access::from_admin_file) {
        Some(access) => Ok(Some(access)),
        None => Err(EngineFailure::Refused(
            "Stalwart has no saved administrator login, so its mailboxes cannot be managed".to_string(),
        )),
    }
}

// ─────────────────────────── Request bodies ───────────────────────────

const ACCOUNT_PROPERTIES: &str = r#"["emailAddress","roles","usedDiskQuota"]"#;

fn list_calls() -> String {
    format!(
        r##"["x:Account/query",{{}},"q"],["x:Account/get",{{"#ids":{{"resultOf":"q","name":"x:Account/query","path":"/ids"}},"properties":{ACCOUNT_PROPERTIES}}},"g"]"##
    )
}

fn domains_calls() -> String {
    r#"["x:Domain/get",{"ids":null,"properties":["name"]},"d"]"#.to_string()
}

fn create_calls(local: &str, domain_id: &str, password: &str) -> String {
    let body = json!({"create": {"n1": {
        "@type": "User",
        "name": local,
        "domainId": domain_id,
        "credentials": {"0": {"@type": "Password", "secret": password}},
    }}});
    format!(r#"["x:Account/set",{body},"s"]"#)
}

fn password_calls(id: &str, password: &str) -> String {
    let body = json!({"update": {id: {"credentials/0/secret": password}}});
    format!(r#"["x:Account/set",{body},"s"]"#)
}

fn delete_calls(id: &str) -> String {
    let body = json!({"destroy": [id]});
    format!(r#"["x:Account/set",{body},"s"]"#)
}

// ─────────────────────────── Answers ───────────────────────────

/// The call's answer, or the server's own reason
fn answer<'a>(response: &'a Value, call_id: &str) -> Result<&'a Value, String> {
    let calls = response["methodResponses"].as_array().ok_or("Stalwart sent an unreadable answer")?;
    for call in calls {
        if call[2].as_str() != Some(call_id) {
            continue;
        }
        if call[0].as_str() == Some("error") {
            let text = call[1]["description"].as_str().or_else(|| call[1]["type"].as_str()).unwrap_or("error");
            return Err(format!("Stalwart refused the request: {text}"));
        }
        return Ok(&call[1]);
    }
    Err("Stalwart sent no answer to the request".to_string())
}

#[derive(Debug)]
struct Account {
    id: String,
    address: String,
    administrator: bool,
    mailbox: pb::Mailbox,
}

fn detail_of(entry: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if entry["roles"]["@type"].as_str() == Some("Admin") {
        parts.push("administrator".to_string());
    }
    if let Some(used) = entry["usedDiskQuota"].as_u64().filter(|bytes| *bytes > 0) {
        parts.push(format!("( {} )", human(used)));
    }
    parts.join(" ")
}

fn parse_accounts(response: &Value) -> Result<Vec<Account>, String> {
    let result = answer(response, "g")?;
    let Some(entries) = result["list"].as_array() else { return Ok(Vec::new()) };
    let mut accounts: Vec<Account> = Vec::new();
    for entry in entries {
        let (Some(id), Some(address)) = (entry["id"].as_str(), entry["emailAddress"].as_str()) else { continue };
        if accounts.iter().any(|account| account.address == address) {
            continue;
        }
        accounts.push(Account {
            id: id.to_string(),
            address: address.to_string(),
            administrator: entry["roles"]["@type"].as_str() == Some("Admin"),
            mailbox: mailbox(address, &detail_of(entry)),
        });
    }
    Ok(accounts)
}

fn parse_domain_id(response: &Value, domain: &str) -> Result<String, String> {
    let result = answer(response, "d")?;
    let found = result["list"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["name"].as_str().is_some_and(|name| name.eq_ignore_ascii_case(domain)))
        .and_then(|entry| entry["id"].as_str());
    found.map(str::to_string).ok_or_else(|| format!("the domain {domain} is not set up on this server"))
}

/// The server's refusal of a change, in plain words
fn refusal_of(response: &Value, key: &str, id: &str) -> Result<(), String> {
    let result = answer(response, "s")?;
    let Some(failure) = result[key].get(id).filter(|failure| !failure.is_null()) else { return Ok(()) };
    let kind = failure["type"].as_str().unwrap_or("error");
    Err(match kind {
        "primaryKeyViolation" => "this mailbox already exists".to_string(),
        "notFound" => "this mailbox does not exist".to_string(),
        _ => failure["description"].as_str().map(str::to_string).unwrap_or_else(|| format!("Stalwart refused it: {kind}")),
    })
}

// ─────────────────────────── Calls ───────────────────────────

async fn call(access: &Access, calls: &str) -> Result<Value, EngineFailure> {
    let mut command = tokio::process::Command::new("curl");
    command.args(["-sS", "--max-time", API_TIMEOUT_SECS, "-K", "-"]);
    let config = curl_config(&access.user, &access.password, &request(calls));
    let output = run_command(command, Some(&config)).await.map_err(EngineFailure::Unreachable)?;
    if !output.status_ok {
        let reason = redact(&access.password, &output.stderr);
        return Err(EngineFailure::Refused(format!("Stalwart did not answer: {reason}")));
    }
    serde_json::from_str(&output.stdout)
        .map_err(|_| EngineFailure::Refused("Stalwart sent an unreadable answer".to_string()))
}

async fn accounts(access: &Access) -> Result<Vec<Account>, EngineFailure> {
    let response = call(access, &list_calls()).await?;
    parse_accounts(&response).map_err(EngineFailure::Refused)
}

pub(super) async fn list(access: &Access) -> Result<Vec<pb::Mailbox>, EngineFailure> {
    Ok(accounts(access).await?.into_iter().map(|account| account.mailbox).collect())
}

fn find_account<'a>(accounts: &'a [Account], address: &str) -> Result<&'a Account, EngineFailure> {
    accounts
        .iter()
        .find(|account| account.address.eq_ignore_ascii_case(address))
        .ok_or_else(|| EngineFailure::Refused("this mailbox does not exist".to_string()))
}

pub(super) async fn create(access: &Access, address: &str, password: &str) -> Result<(), EngineFailure> {
    let (local, domain) = address.split_once('@').unwrap_or((address, ""));
    let domains = call(access, &domains_calls()).await?;
    let domain_id = parse_domain_id(&domains, domain).map_err(EngineFailure::Refused)?;
    let response = call(access, &create_calls(local, &domain_id, password)).await?;
    refusal_of(&response, "notCreated", "n1").map_err(|reason| EngineFailure::Refused(redact(password, &reason)))
}

/// Makes sure the server handles this domain
pub(super) async fn ensure_domain(access: &Access, domain: &str) -> Result<(), EngineFailure> {
    let domains = call(access, &domains_calls()).await?;
    if parse_domain_id(&domains, domain).is_ok() {
        return Ok(());
    }
    let body = json!({"create": {"d0": {"name": domain}}});
    let response = call(access, &format!(r#"["x:Domain/set",{body},"s"]"#)).await?;
    let result = answer(&response, "s").map_err(EngineFailure::Refused)?;
    match result["notCreated"].get("d0").filter(|failure| !failure.is_null()) {
        None => Ok(()),
        Some(failure) => Err(EngineFailure::Refused(format!(
            "Stalwart did not accept the domain {domain}: {}",
            failure["description"].as_str().or_else(|| failure["type"].as_str()).unwrap_or("error")
        ))),
    }
}

pub(super) async fn set_password(access: &Access, address: &str, password: &str) -> Result<(), EngineFailure> {
    let existing = accounts(access).await?;
    let account = find_account(&existing, address)?;
    let response = call(access, &password_calls(&account.id, password)).await?;
    refusal_of(&response, "notUpdated", &account.id).map_err(|reason| EngineFailure::Refused(redact(password, &reason)))
}

pub(super) async fn delete(access: &Access, address: &str) -> Result<(), EngineFailure> {
    let existing = accounts(access).await?;
    let account = find_account(&existing, address)?;
    if account.administrator {
        return Err(EngineFailure::Refused("the administrator cannot be deleted here".to_string()));
    }
    let response = call(access, &delete_calls(&account.id)).await?;
    refusal_of(&response, "notDestroyed", &account.id).map_err(EngineFailure::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    const LIST: &str = r#"{"methodResponses":[
      ["x:Account/query",{"ids":["c","b"]},"q"],
      ["x:Account/get",{"list":[
        {"id":"c","emailAddress":"anna@example.com","roles":{"@type":"User"},"usedDiskQuota":2048},
        {"id":"b","emailAddress":"admin@example.com","roles":{"@type":"Admin"},"usedDiskQuota":0},
        {"id":"x","emailAddress":"anna@example.com","roles":{"@type":"User"}},
        {"id":"y","roles":{"@type":"User"}}
      ]},"g"]]}"#;

    #[test]
    fn the_listing_gives_addresses_sizes_and_the_administrator() {
        let accounts = parse_accounts(&parsed(LIST)).unwrap();
        let addresses: Vec<&str> = accounts.iter().map(|a| a.address.as_str()).collect();
        assert_eq!(addresses, ["anna@example.com", "admin@example.com"]);
        assert_eq!(accounts[0].mailbox.detail, "( 2.0K )");
        assert_eq!(accounts[1].mailbox.detail, "administrator");
        assert!(accounts[1].administrator && !accounts[0].administrator);
    }

    #[test]
    fn a_server_error_is_a_refusal_with_its_own_words() {
        let denied = parsed(r#"{"methodResponses":[["error",{"type":"forbidden","description":"bootstrap mode"},"g"]]}"#);
        assert!(parse_accounts(&denied).unwrap_err().contains("bootstrap mode"));
        assert!(parse_accounts(&parsed("{}")).is_err());
        assert!(parse_accounts(&parsed(r#"{"methodResponses":[]}"#)).is_err());
    }

    #[test]
    fn the_domain_is_looked_up_ignoring_case() {
        let response = parsed(r#"{"methodResponses":[["x:Domain/get",{"list":[{"id":"b","name":"Example.com"}]},"d"]]}"#);
        assert_eq!(parse_domain_id(&response, "example.com").unwrap(), "b");
        assert!(parse_domain_id(&response, "other.org").unwrap_err().contains("other.org"));
    }

    #[test]
    fn refusals_read_in_words_the_owner_understands() {
        let duplicate = parsed(r#"{"methodResponses":[["x:Account/set",{"notCreated":{"n1":{"type":"primaryKeyViolation"}}},"s"]]}"#);
        assert_eq!(refusal_of(&duplicate, "notCreated", "n1").unwrap_err(), "this mailbox already exists");
        let weak = parsed(r#"{"methodResponses":[["x:Account/set",{"notCreated":{"n1":{"type":"invalidProperties","description":"Password must be at least 8 characters long."}}},"s"]]}"#);
        assert_eq!(refusal_of(&weak, "notCreated", "n1").unwrap_err(), "Password must be at least 8 characters long.");
        let missing = parsed(r#"{"methodResponses":[["x:Account/set",{"notDestroyed":{"zz":{"type":"notFound"}}},"s"]]}"#);
        assert_eq!(refusal_of(&missing, "notDestroyed", "zz").unwrap_err(), "this mailbox does not exist");
        let done = parsed(r#"{"methodResponses":[["x:Account/set",{"created":{"n1":{"id":"c"}}},"s"]]}"#);
        assert!(refusal_of(&done, "notCreated", "n1").is_ok());
    }

    #[test]
    fn the_requests_are_valid_json_and_carry_the_password_only_in_the_body() {
        let create = request(&create_calls("anna", "b", "pa\"ss\\w0rd"));
        let value = parsed(&create);
        assert_eq!(value["methodCalls"][0][1]["create"]["n1"]["credentials"]["0"]["secret"], "pa\"ss\\w0rd");
        assert_eq!(value["methodCalls"][0][1]["create"]["n1"]["domainId"], "b");
        let change = parsed(&request(&password_calls("c", "New-Pw-1")));
        assert_eq!(change["methodCalls"][0][1]["update"]["c"]["credentials/0/secret"], "New-Pw-1");
        let list = parsed(&request(&list_calls()));
        assert_eq!(list["methodCalls"][1][1]["#ids"]["resultOf"], "q");
        assert_eq!(parsed(&request(&delete_calls("c")))["methodCalls"][0][1]["destroy"][0], "c");
        parsed(&request(&domains_calls()));
    }

    #[test]
    fn the_saved_login_is_two_lines_and_nothing_less() {
        let access = Access::from_admin_file("admin@example.com\nsecret\n").unwrap();
        assert_eq!((access.user.as_str(), access.password.as_str()), ("admin@example.com", "secret"));
        assert!(Access::from_admin_file("admin@example.com\n").is_none());
        assert!(Access::from_admin_file("").is_none());
        assert!(Access::from_admin_file("\n\n").is_none());
    }

    #[test]
    fn the_engine_is_addressed_through_the_same_catalog_gate_as_everything_else() {
        assert!(discover::known_service(SERVICE_ID).is_some());
    }
}
