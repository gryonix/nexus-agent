//! One access mode per service; the site guard, the ports and the home name follow it.

use hyper::StatusCode;

use crate::api::{connect_error, Codec, Resp};
use crate::install::firewall::Port;
use crate::install::{home_only_ports, local_alias};
use crate::pb;

const FILE: &str = "access.txt";
const MAX_SERVICES: usize = 128;
const MAX_HOSTS: usize = 16;
const MAX_PORTS: usize = 64;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    HomeOnly,
    HomeAndVpn,
    Internet,
}

impl Mode {
    fn from_pb(value: i32) -> Option<Self> {
        match pb::AccessMode::try_from(value).ok()? {
            pb::AccessMode::HomeOnly => Some(Mode::HomeOnly),
            pb::AccessMode::HomeAndVpn => Some(Mode::HomeAndVpn),
            pb::AccessMode::Internet => Some(Mode::Internet),
            pb::AccessMode::Unspecified => None,
        }
    }

    fn to_pb(self) -> pb::AccessMode {
        match self {
            Mode::HomeOnly => pb::AccessMode::HomeOnly,
            Mode::HomeAndVpn => pb::AccessMode::HomeAndVpn,
            Mode::Internet => pb::AccessMode::Internet,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Mode::HomeOnly => "home",
            Mode::HomeAndVpn => "home_vpn",
            Mode::Internet => "internet",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [Mode::HomeOnly, Mode::HomeAndVpn, Mode::Internet].into_iter().find(|mode| mode.word() == word)
    }

    fn closed(self) -> bool {
        self != Mode::Internet
    }
}

/// What the agent keeps for one service
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub service: String,
    pub mode: Mode,
    pub hosts: Vec<String>,
    pub ports: Vec<Port>,
}

/// The settings as they are on the machine
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Live {
    pub has_guard: bool,
    pub guard_covers_all: bool,
    pub guarded: Vec<String>,
    pub deny_vpn: Vec<String>,
    pub ports: Vec<Port>,
    pub aliased: Vec<String>,
}

/// The settings a change leads to
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    pub guarded: Vec<String>,
    pub deny_vpn: Vec<String>,
    pub ports: Vec<Port>,
    pub alias_on: Vec<String>,
    pub alias_off: Vec<String>,
}

fn sorted(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list.dedup();
    list
}

/// Live settings with this service's old and new parts swapped
pub(crate) fn plan(live: &Live, old: Option<&Entry>, new: &Entry) -> Result<Plan, String> {
    if live.guard_covers_all && !new.mode.closed() {
        return Err("every site is closed by the lockdown of all sites; open them there first".to_string());
    }
    if new.mode.closed() && !new.hosts.is_empty() && !live.has_guard {
        return Err("this server has no lockdown wrapper: it serves no web sites".to_string());
    }
    let old_hosts: &[String] = old.map_or(&[], |entry| entry.hosts.as_slice());
    let old_ports: &[Port] = old.map_or(&[], |entry| entry.ports.as_slice());
    let mine = |host: &String| new.hosts.contains(host) || old_hosts.contains(host);
    let mut guarded: Vec<String> = live.guarded.iter().filter(|host| !mine(host)).cloned().collect();
    let mut deny_vpn: Vec<String> = live.deny_vpn.iter().filter(|host| !mine(host)).cloned().collect();
    let mut ports: Vec<Port> =
        live.ports.iter().filter(|port| !new.ports.contains(port) && !old_ports.contains(port)).copied().collect();
    if new.mode.closed() {
        guarded.extend(new.hosts.iter().cloned());
        ports.extend(new.ports.iter().copied());
    }
    if new.mode == Mode::HomeOnly {
        deny_vpn.extend(new.hosts.iter().cloned());
    }
    let alias_on = if new.mode.closed() { new.hosts.clone() } else { Vec::new() };
    let alias_off = Vec::new();
    Ok(Plan { guarded: sorted(guarded), deny_vpn: sorted(deny_vpn), ports, alias_on, alias_off })
}

pub(crate) fn problems(live: &Live, entry: &Entry) -> Vec<String> {
    let mut found: Vec<&str> = Vec::new();
    if entry.mode.closed() {
        for host in &entry.hosts {
            if !live.guard_covers_all && !live.guarded.contains(host) {
                found.push("guard");
            }
            let denied = live.deny_vpn.contains(host);
            if !live.guard_covers_all && (entry.mode == Mode::HomeOnly) != denied {
                found.push("vpn_rule");
            }
            if local_alias::alias_for(host).is_some() && !live.aliased.contains(host) {
                found.push("local_name");
            }
        }
        if entry.ports.iter().any(|port| !live.ports.contains(port)) {
            found.push("ports");
        }
    }
    found.sort_unstable();
    found.dedup();
    found.into_iter().map(str::to_string).collect()
}

fn render(entries: &[Entry]) -> String {
    let mut lines: Vec<String> = entries
        .iter()
        .map(|entry| {
            let ports: Vec<String> = entry.ports.iter().map(|port| format!("{}:{}", port.proto, port.port)).collect();
            format!("{}\t{}\t{}\t{}\n", entry.service, entry.mode.word(), entry.hosts.join(","), ports.join(","))
        })
        .collect();
    lines.sort();
    lines.concat()
}

fn parse_ports(text: &str) -> Vec<Port> {
    let pairs: Vec<(String, u32)> = text
        .split(',')
        .filter_map(|item| item.split_once(':'))
        .filter_map(|(proto, port)| Some((proto.to_string(), port.parse::<u32>().ok()?)))
        .collect();
    home_only_ports::parse(&pairs).unwrap_or_default()
}

fn parse(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let service = fields.next().filter(|id| crate::service_names::plain_id(id))?.to_string();
            let mode = Mode::from_word(fields.next()?).filter(|mode| mode.closed())?;
            let hosts = fields.next()?.split(',').filter(|host| crate::lockdown::is_valid_host(host)).map(str::to_string).collect();
            Some(Entry { service, mode, hosts, ports: parse_ports(fields.next().unwrap_or("")) })
        })
        .take(MAX_SERVICES)
        .collect()
}

fn read_entries() -> Vec<Entry> {
    parse(&std::fs::read_to_string(crate::util::state_dir().join(FILE)).unwrap_or_default())
}

fn write_entries(entries: &[Entry]) -> Result<(), String> {
    let dir = crate::util::state_dir();
    std::fs::create_dir_all(&dir)
        .and_then(|()| crate::util::write_file_atomic(&dir.join(FILE), render(entries).as_bytes(), 0o644))
        .map_err(|err| format!("could not store the access modes: {err}"))
}

fn invalid(why: &str) -> Resp {
    connect_error(StatusCode::BAD_REQUEST, "invalid_argument", why)
}

/// Mail services other servers must always reach
const MAIL_SERVICES: [&str; 4] = ["mailcow", "docker-mailserver", "mailu", "stalwart"];

fn is_mail(service: &str) -> bool {
    MAIL_SERVICES.contains(&service)
}

/// The entry a request describes, or why not
fn entry_of(req: &pb::SetAccessRequest) -> Result<Entry, String> {
    let service = req.service.trim().to_string();
    if !crate::service_names::plain_id(&service) {
        return Err("the service id is not a catalog id".to_string());
    }
    let mode = Mode::from_pb(req.mode).ok_or("the access mode is required")?;
    if mode.closed() && is_mail(&service) {
        return Err("mail must stay open to the internet, or other servers cannot deliver".to_string());
    }
    let hosts = sorted(req.hosts.iter().map(|host| host.trim().to_ascii_lowercase()).collect());
    if hosts.len() > MAX_HOSTS || hosts.iter().any(|host| !crate::lockdown::is_valid_host(host)) {
        return Err(format!("between 0 and {MAX_HOSTS} plain host names"));
    }
    if req.ports.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} ports"));
    }
    let pairs: Vec<(String, u32)> = req.ports.iter().map(|port| (port.proto.clone(), port.port)).collect();
    Ok(Entry { service, mode, hosts, ports: home_only_ports::parse(&pairs)? })
}

async fn read_live() -> Result<Live, String> {
    let guard = crate::lockdown::read_guard().await;
    let (has_guard, covers_all, guarded) = match guard {
        None => (false, false, Vec::new()),
        Some(Err(why)) => return Err(why),
        Some(Ok(state)) => {
            let all = state.mode == pb::LockdownMode::All as i32;
            let only = state.mode == pb::LockdownMode::Only as i32;
            (true, all, if only { state.hosts } else { Vec::new() })
        }
    };
    let drop_in = std::fs::read_to_string(crate::install::firewall::drop_in_path(home_only_ports::LABEL)).unwrap_or_default();
    let aliased = local_alias::local_aliases(&crate::install::execute::current_caddyfile()).into_iter().map(|(host, _)| host).collect();
    Ok(Live {
        has_guard,
        guard_covers_all: covers_all,
        guarded: sorted(guarded),
        deny_vpn: crate::lockdown::deny_vpn_hosts(),
        ports: home_only_ports::installed(&drop_in),
        aliased,
    })
}

/// Reopens port 25 for incoming mail
pub async fn release_mail_delivery() {
    let _turn = LOCK.lock().await;
    open_mail_services().await;
    let path = crate::install::firewall::drop_in_path(home_only_ports::LABEL);
    let live = home_only_ports::installed(&std::fs::read_to_string(path).unwrap_or_default());
    if !live.contains(&home_only_ports::MAIL_DELIVERY) {
        return;
    }
    let kept: Vec<_> = live.into_iter().filter(|port| *port != home_only_ports::MAIL_DELIVERY).collect();
    match crate::exposure::apply_home_only_ports(&kept).await {
        Ok(()) => tracing::info!("port 25 is open again, so mail from other servers arrives"),
        Err(why) => tracing::warn!(%why, "could not open port 25 again"),
    }
}

/// Opens mail that an older app closed
async fn open_mail_services() {
    let mut entries = read_entries();
    let closed: Vec<Entry> = entries.iter().filter(|entry| is_mail(&entry.service) && entry.mode.closed()).cloned().collect();
    for old in closed {
        let Ok(live) = read_live().await else { return };
        let open = Entry { mode: Mode::Internet, ..old.clone() };
        // The full lockdown closes websites, not mail ports
        let ports_only = Live { guard_covers_all: false, ..live.clone() };
        let outcome = match plan(&ports_only, Some(&old), &open) {
            Ok(planned) => apply(&live, &planned).await,
            Err(why) => Err(why),
        };
        match outcome {
            Ok(()) => {
                entries.retain(|kept| kept.service != old.service);
                tracing::info!(service = old.service, "mail is open to the internet again");
            }
            Err(why) => tracing::warn!(%why, service = old.service, "could not open mail again"),
        }
    }
    if let Err(why) = write_entries(&entries) {
        tracing::warn!(%why, "could not keep the access modes");
    }
}

async fn apply(live: &Live, plan: &Plan) -> Result<(), String> {
    if !live.guard_covers_all && (plan.guarded != live.guarded || plan.deny_vpn != live.deny_vpn) {
        crate::lockdown::guard_only(&plan.guarded, &plan.deny_vpn).await?;
    }
    if plan.ports != live.ports {
        crate::exposure::apply_home_only_ports(&plan.ports).await?;
    }
    for (hosts, on) in [(&plan.alias_on, true), (&plan.alias_off, false)] {
        for host in hosts.iter().filter(|host| local_alias::alias_for(host).is_some()) {
            if live.aliased.contains(host) == on {
                continue;
            }
            let edit = |existing: &str| local_alias::with_local_alias(existing, host, on);
            if let Err(why) = crate::install::execute::apply_caddyfile_edit(edit).await {
                tracing::warn!(%why, host, on, "could not change the site's .local name");
            }
        }
    }
    crate::local_names::wake();
    Ok(())
}

/// Every site on a home server gets its .local name
pub async fn heal_local_names() {
    let _turn = LOCK.lock().await;
    let Ok(live) = read_live().await else { return };
    let mut wanted: Vec<String> = read_entries().into_iter().filter(|entry| entry.mode.closed()).flat_map(|entry| entry.hosts).collect();
    if crate::home_dns::home_v4().await.is_some() {
        wanted.extend(local_alias::managed_sites(&crate::install::execute::current_caddyfile()));
    }
    let missing: Vec<String> = sorted(wanted)
        .into_iter()
        .filter(|host| local_alias::alias_for(host).is_some() && !live.aliased.contains(host))
        .collect();
    for host in &missing {
        let edit = |existing: &str| local_alias::with_local_alias(existing, host, true);
        if let Err(why) = crate::install::execute::apply_caddyfile_edit(edit).await {
            tracing::warn!(%why, host, "could not give the site its .local name back");
        }
    }
}

fn state_of(entries: &[Entry], live: &Live) -> pb::AccessState {
    let caddyfile = crate::install::execute::current_caddyfile();
    let names = local_alias::local_aliases(&caddyfile);
    let services = entries
        .iter()
        .map(|entry| {
            let problems = problems(live, entry);
            pb::ServiceAccess {
                service: entry.service.clone(),
                mode: entry.mode.to_pb() as i32,
                hosts: entry.hosts.clone(),
                ports: entry.ports.iter().map(|p| pb::HomeOnlyPort { proto: p.proto.to_string(), port: u32::from(p.port) }).collect(),
                in_sync: problems.is_empty(),
                problems,
                local_names: names
                    .iter()
                    .filter(|(host, _)| entry.hosts.contains(host))
                    .map(|(host, alias)| pb::LocalAlias { host: host.clone(), alias: alias.clone() })
                    .collect(),
            }
        })
        .collect::<Vec<_>>();
    let mut services = services;
    services.extend(open_sites(entries, &caddyfile, &names));
    pb::AccessState { services }
}

/// Home names of the sites of open services
fn open_sites(entries: &[Entry], caddyfile: &str, names: &[(String, String)]) -> Vec<pb::ServiceAccess> {
    local_alias::sites_by_service(caddyfile)
        .into_iter()
        .filter(|(service, _)| !entries.iter().any(|entry| entry.service == *service))
        .filter_map(|(service, hosts)| {
            let local_names: Vec<pb::LocalAlias> = names
                .iter()
                .filter(|(host, _)| hosts.contains(host))
                .map(|(host, alias)| pb::LocalAlias { host: host.clone(), alias: alias.clone() })
                .collect();
            (!local_names.is_empty()).then(|| pb::ServiceAccess {
                service,
                mode: Mode::Internet.to_pb() as i32,
                hosts: Vec::new(),
                ports: Vec::new(),
                in_sync: true,
                problems: Vec::new(),
                local_names,
            })
        })
        .collect()
}

fn reply(codec: Codec, state: &pb::AccessState) -> Resp {
    codec.encode(state).unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

fn refused(why: &str) -> Resp {
    connect_error(StatusCode::UNPROCESSABLE_ENTITY, "failed_precondition", why)
}

/// Every service the agent keeps a mode for
pub async fn get_access(codec: Codec, _req: pb::GetAccessRequest) -> Resp {
    let live = match read_live().await {
        Ok(live) => live,
        Err(why) => return refused(&why),
    };
    reply(codec, &state_of(&read_entries(), &live))
}

/// Sets one service's mode and brings the machine to it
pub async fn set_access(codec: Codec, req: pb::SetAccessRequest) -> Resp {
    let _turn = LOCK.lock().await;
    let entry = match entry_of(&req) {
        Ok(entry) => entry,
        Err(why) => return invalid(&why),
    };
    let mut entries = read_entries();
    let old = entries.iter().find(|kept| kept.service == entry.service).cloned();
    let live = match read_live().await {
        Ok(live) => live,
        Err(why) => return refused(&why),
    };
    let planned = match plan(&live, old.as_ref(), &entry) {
        Ok(planned) => planned,
        Err(why) => return refused(&why),
    };
    if let Err(why) = apply(&live, &planned).await {
        return refused(&why);
    }
    entries.retain(|kept| kept.service != entry.service);
    if entry.mode.closed() {
        entries.push(entry);
    }
    if let Err(why) = write_entries(&entries) {
        return connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &why);
    }
    let after = read_live().await.unwrap_or(live);
    reply(codec, &state_of(&entries, &after))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mode: Mode, hosts: &[&str], ports: &[Port]) -> Entry {
        Entry { service: "home-assistant".into(), mode, hosts: hosts.iter().map(|h| h.to_string()).collect(), ports: ports.to_vec() }
    }

    #[test]
    fn mail_cannot_be_closed() {
        let req = pb::SetAccessRequest { service: "mailcow".into(), mode: pb::AccessMode::HomeAndVpn as i32, ..Default::default() };
        assert!(entry_of(&req).unwrap_err().contains("mail must stay open"));
        let open = pb::SetAccessRequest { service: "mailcow".into(), mode: pb::AccessMode::Internet as i32, ..Default::default() };
        assert!(entry_of(&open).is_ok());
    }

    fn live() -> Live {
        Live { has_guard: true, ..Live::default() }
    }

    #[test]
    fn home_only_guards_the_site_refuses_vpn_and_names_it_at_home() {
        let planned = plan(&live(), None, &entry(Mode::HomeOnly, &["home.example.net"], &[Port::tcp(8123)])).unwrap();
        assert_eq!(planned.guarded, ["home.example.net"]);
        assert_eq!(planned.deny_vpn, ["home.example.net"]);
        assert_eq!(planned.ports, [Port::tcp(8123)]);
        assert_eq!(planned.alias_on, ["home.example.net"]);
        assert!(planned.alias_off.is_empty());
    }

    #[test]
    fn home_and_vpn_lets_vpn_clients_in() {
        let mut before = live();
        before.guarded = vec!["home.example.net".into()];
        before.deny_vpn = vec!["home.example.net".into()];
        let old = entry(Mode::HomeOnly, &["home.example.net"], &[]);
        let planned = plan(&before, Some(&old), &entry(Mode::HomeAndVpn, &["home.example.net"], &[])).unwrap();
        assert_eq!(planned.guarded, ["home.example.net"]);
        assert!(planned.deny_vpn.is_empty());
    }

    #[test]
    fn other_services_guards_and_ports_stay() {
        let mut before = live();
        before.guarded = vec!["vault.example.net".into(), "home.example.net".into()];
        before.deny_vpn = vec!["vault.example.net".into()];
        before.ports = vec![Port::udp(51820), Port::tcp(8123)];
        let old = entry(Mode::HomeOnly, &["home.example.net"], &[Port::tcp(8123)]);
        let planned = plan(&before, Some(&old), &entry(Mode::Internet, &["home.example.net"], &[Port::tcp(8123)])).unwrap();
        assert_eq!(planned.guarded, ["vault.example.net"]);
        assert_eq!(planned.deny_vpn, ["vault.example.net"]);
        assert_eq!(planned.ports, [Port::udp(51820)]);
        assert!(planned.alias_off.is_empty(), "a home site keeps its name when opened");
        assert!(planned.alias_on.is_empty());
    }

    #[test]
    fn a_host_dropped_from_a_closed_service_is_opened_and_keeps_its_name() {
        let mut before = live();
        before.guarded = vec!["a.example.net".into(), "b.example.net".into()];
        let old = entry(Mode::HomeAndVpn, &["a.example.net", "b.example.net"], &[]);
        let planned = plan(&before, Some(&old), &entry(Mode::HomeAndVpn, &["a.example.net"], &[])).unwrap();
        assert_eq!(planned.guarded, ["a.example.net"]);
        assert!(planned.alias_off.is_empty());
    }

    #[test]
    fn opening_a_site_under_the_lockdown_of_all_is_refused() {
        let mut before = live();
        before.guard_covers_all = true;
        assert!(plan(&before, None, &entry(Mode::Internet, &["home.example.net"], &[])).is_err());
        assert!(plan(&before, None, &entry(Mode::HomeOnly, &["home.example.net"], &[])).is_ok());
    }

    #[test]
    fn a_server_without_a_guard_cannot_close_a_site_but_can_close_ports() {
        let bare = Live::default();
        assert!(plan(&bare, None, &entry(Mode::HomeOnly, &["home.example.net"], &[])).is_err());
        assert!(plan(&bare, None, &entry(Mode::HomeOnly, &[], &[Port::udp(51820)])).is_ok());
    }

    #[test]
    fn problems_name_what_the_machine_no_longer_matches() {
        let wanted = entry(Mode::HomeOnly, &["home.example.net"], &[Port::tcp(8123)]);
        assert_eq!(problems(&live(), &wanted), ["guard", "local_name", "ports", "vpn_rule"]);
        let mut ok = live();
        ok.guarded = vec!["home.example.net".into()];
        ok.deny_vpn = vec!["home.example.net".into()];
        ok.ports = vec![Port::tcp(8123)];
        ok.aliased = vec!["home.example.net".into()];
        assert!(problems(&ok, &wanted).is_empty());
        let vpn = entry(Mode::HomeAndVpn, &["home.example.net"], &[Port::tcp(8123)]);
        assert_eq!(problems(&ok, &vpn), ["vpn_rule"]);
    }

    #[test]
    fn an_open_service_has_no_problems_to_report() {
        assert!(problems(&live(), &entry(Mode::Internet, &["home.example.net"], &[Port::tcp(8123)])).is_empty());
    }

    #[test]
    fn stored_modes_survive_a_round_trip_and_bad_lines_are_dropped() {
        let kept = vec![
            entry(Mode::HomeOnly, &["home.example.net"], &[Port::tcp(8123), Port::udp(5353)]),
            Entry { service: "vault".into(), ..entry(Mode::HomeAndVpn, &[], &[]) },
        ];
        let text = render(&kept);
        let mut back = parse(&format!("{text}../etc\thome\t\t\nvault\tinternet\t\t\nnonsense\n"));
        back.sort_by(|a, b| a.service.cmp(&b.service));
        let mut expected = kept.clone();
        expected.sort_by(|a, b| a.service.cmp(&b.service));
        assert_eq!(back, expected);
    }

    #[test]
    fn requests_are_checked_before_anything_changes() {
        let ask = |service: &str, mode: pb::AccessMode, hosts: &[&str]| pb::SetAccessRequest {
            service: service.into(),
            mode: mode as i32,
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            ports: vec![],
        };
        assert!(entry_of(&ask("home-assistant", pb::AccessMode::HomeOnly, &["Home.Example.net"])).is_ok());
        assert_eq!(entry_of(&ask("home-assistant", pb::AccessMode::HomeOnly, &["Home.Example.net"])).unwrap().hosts, ["home.example.net"]);
        assert!(entry_of(&ask("home-assistant", pb::AccessMode::Unspecified, &[])).is_err());
        assert!(entry_of(&ask("../x", pb::AccessMode::HomeOnly, &[])).is_err());
        assert!(entry_of(&ask("a", pb::AccessMode::HomeOnly, &["bad;host"])).is_err());
    }
}
