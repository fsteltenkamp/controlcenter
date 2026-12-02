use crate::browser::FileBrowser;
use crate::chooser::{Choice, Chooser};
use crate::config::{self, AppConfig, Paths};
use crate::docker::{self, ContainerLog, DockerMsg, DockerPane, DockerView, Engine, Row as DockerRow};
use crate::logs::{Entry, Journal, LogTarget, Ring};
use crate::rdp::{self, ActiveRdp, RdpStatus};
use crate::report;
use crate::scripts::{self, ScriptMsg};
use crate::sftp::{self, MsgKind, RemoteBrowser, SftpMsg};
use crate::ssh::{self, SessionOutcome};
use crate::theme::{self, Theme};
use crate::tunnel::{self, ActiveTunnel, Status};
use crate::types::{
    canonical_vpn_requirement, parse_vpn_requirement, ssh_entry_of, ssh_entry_ref, tunnel_conflict,
    profile_covers, vpn_requirement_label, ForwardType, OpenvpnProfile, RdpConnection, Requires, SshHost,
    TailscaleProfile, Tunnel, VpnConfig, WireguardProfile, VPN_ANY,
};
use crate::ui;
use crate::vpn::openvpn::{self, ActiveOvpn, OvpnStatus};
use crate::vpn::scan::{self, Foreign, LinkKind, Scan};
use crate::vpn::{
    self, privileged, wireguard, ProviderId, Verification, VpnEnv, VpnMsg, VpnProfile, VpnStatus,
};
use crate::Tui;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const THROUGHPUT_HISTORY: usize = 120;
const VPN_REFRESH_SECS: u64 = 5;
/// How often the Docker tab lists its engines while it is in front. Only then:
/// a remote engine is an ssh connection per listing.
const DOCKER_REFRESH: Duration = Duration::from_secs(5);
/// How often the machine is swept for VPN connections controlcenter is not
/// holding. The same clock as a status poll: an orphan is only interesting
/// while the user is looking at a connection that will not stay up.
const SCAN_SECS: u64 = 5;
/// How often the sudo ticket is refreshed, when there is one. Comfortably
/// inside sudo's default five-minute timeout.
const TICKET_REFRESH: Duration = Duration::from_secs(120);
/// How long a dependent connection waits for its tunnel to come up.
const DEPENDENCY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an sftp session may take to answer for itself before it is taken
/// to be stuck. It cannot be waiting on us — it has a key, a stored password
/// or `BatchMode=yes` — so what is left is a network that is not there.
const SFTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Bringing a VPN up may sit through a browser login, so it gets much longer.
const VPN_TIMEOUT: Duration = Duration::from_secs(120);
/// And while a browser login is actually waiting, the clock is on the person at
/// the keyboard rather than on the client: picking an account and getting past
/// whatever the provider asks for takes as long as it takes, and a plan that
/// gave up underneath it would report a timeout for a login that then succeeds.
/// This is only the point at which the device code itself has certainly expired.
const VPN_LOGIN_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Vpn,
    Tunnels,
    Ssh,
    Rdp,
    Docker,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Dashboard,
        Tab::Vpn,
        Tab::Tunnels,
        Tab::Ssh,
        Tab::Rdp,
        Tab::Docker,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Vpn => "VPN",
            Self::Tunnels => "Tunnels",
            Self::Ssh => "SSH",
            Self::Rdp => "RDP",
            Self::Docker => "Docker",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// One visible row in a grouped list (tunnels, ssh hosts, rdp connections):
/// a group header, or an entry at the given index in the underlying list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowItem {
    Group(String),
    Item(usize),
}

/// Lay a list out for display: ungrouped entries first, then each group in
/// order of first appearance with its members underneath it.
pub fn build_rows<T>(items: &[T], group_of: impl Fn(&T) -> &str) -> Vec<RowItem> {
    let mut rows = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if group_of(item).is_empty() {
            rows.push(RowItem::Item(i));
        }
    }
    let mut groups: Vec<&str> = Vec::new();
    for item in items {
        let g = group_of(item);
        if !g.is_empty() && !groups.contains(&g) {
            groups.push(g);
        }
    }
    for g in groups {
        rows.push(RowItem::Group(g.to_string()));
        for (i, item) in items.iter().enumerate() {
            if group_of(item) == g {
                rows.push(RowItem::Item(i));
            }
        }
    }
    rows
}

/// Indices of the entries in `group`.
pub fn members_of<T>(items: &[T], group_of: impl Fn(&T) -> &str, group: &str) -> Vec<usize> {
    items
        .iter()
        .enumerate()
        .filter(|(_, item)| group_of(item) == group)
        .map(|(i, _)| i)
        .collect()
}

/// Which way a reorder pushes the row under the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    Up,
    Down,
}

impl Move {
    /// The end of the list this direction runs into, for the message a row
    /// already sitting there gets.
    fn edge(self) -> &'static str {
        match self {
            Self::Up => "first",
            Self::Down => "last",
        }
    }

    /// Where `at` goes in a list of `len`, or `None` at the end.
    fn target(self, at: usize, len: usize) -> Option<usize> {
        match self {
            Self::Up => at.checked_sub(1),
            Self::Down => (at + 1 < len).then_some(at + 1),
        }
    }
}

/// Move the row under the cursor one place. Only moves [`build_rows`] can lay
/// out again are possible, which is what decides the two cases: an entry moves
/// among the members of its own group — or among the ungrouped entries, which
/// are a block of their own at the top — and a group header takes the whole
/// group past the next one. Returns the row as it is after the move, so the
/// cursor can follow it, or `None` when it was already at that end.
pub fn reorder<T>(
    items: &mut Vec<T>,
    group_of: impl Fn(&T) -> &str,
    row: &RowItem,
    dir: Move,
) -> Option<RowItem> {
    match row {
        RowItem::Item(i) => {
            let i = *i;
            let group = group_of(items.get(i)?).to_string();
            let peers = members_of(items, &group_of, &group);
            let at = peers.iter().position(|p| *p == i)?;
            let to = dir.target(at, peers.len())?;
            items.swap(peers[at], peers[to]);
            Some(RowItem::Item(peers[to]))
        }
        RowItem::Group(g) => {
            let mut order: Vec<String> = Vec::new();
            for item in items.iter() {
                let name = group_of(item);
                if !name.is_empty() && !order.iter().any(|o| o == name) {
                    order.push(name.to_string());
                }
            }
            let at = order.iter().position(|o| o == g)?;
            let to = dir.target(at, order.len())?;
            order.swap(at, to);
            // A group is a run of entries that need not be adjacent in the
            // file, so the whole list is laid out again in the new group
            // order. Nothing changes places inside a group, or among the
            // ungrouped entries.
            let mut blocks: Vec<Vec<T>> = order.iter().map(|_| Vec::new()).collect();
            let mut ungrouped: Vec<T> = Vec::new();
            for item in std::mem::take(items) {
                match order.iter().position(|o| o == group_of(&item)) {
                    Some(idx) => blocks[idx].push(item),
                    None => ungrouped.push(item),
                }
            }
            items.extend(ungrouped);
            for block in blocks {
                items.extend(block);
            }
            Some(RowItem::Group(g.clone()))
        }
    }
}

/// Move the entry called `name` one place in a flat list — the VPN tab's
/// profiles, which have no groups. Returns where it landed.
fn move_named<T>(
    items: &mut [T],
    name_of: impl Fn(&T) -> &str,
    name: &str,
    dir: Move,
) -> Option<usize> {
    let at = items.iter().position(|i| name_of(i) == name)?;
    let to = dir.target(at, items.len())?;
    items.swap(at, to);
    Some(to)
}

/// How far `PgUp` and `PgDn` take the cursor. The lists are drawn by ratatui,
/// which keeps the scroll offset to itself, so a page is a fixed step — the
/// same ten lines the log pane scrolls by.
const PAGE: usize = 10;

/// Where the cursor lands a page away. Unlike the arrows this stops at the
/// ends rather than wrapping: a jump of ten that came out at the other end of
/// the list is one the eye cannot follow.
fn page_to(at: usize, len: usize, dir: Move) -> usize {
    match dir {
        Move::Up => at.saturating_sub(PAGE),
        Move::Down => (at + PAGE).min(len.saturating_sub(1)),
    }
}

/// What to say when a row cannot go any further the way it was pushed.
fn reorder_edge_note(row: &RowItem, dir: Move) -> String {
    match row {
        RowItem::Group(g) => format!("'{g}' is already the {} group", dir.edge()),
        RowItem::Item(_) => format!("already the {} entry here", dir.edge()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormMode {
    None,
    Add,
    Edit(usize),
    DeleteConfirm(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    Name,
    Group,
    SshHost,
    Forward,
    LocalPort,
    RemoteHost,
    RemotePort,
    ExtraArgs,
    AutoReconnect,
    RequiresVpn,
    DependsOn,
}

pub const FORM_FIELDS: &[FormField] = &[
    FormField::Name,
    FormField::Group,
    FormField::SshHost,
    FormField::Forward,
    FormField::LocalPort,
    FormField::RemoteHost,
    FormField::RemotePort,
    FormField::ExtraArgs,
    FormField::AutoReconnect,
    FormField::RequiresVpn,
    FormField::DependsOn,
];

impl FormField {
    pub fn label(self, forward: ForwardType) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Group => "Group (optional)",
            Self::SshHost => "SSH host (Ctrl+O or user@host)",
            Self::Forward => "Forward type",
            Self::LocalPort => match forward {
                ForwardType::Remote => "Local destination port",
                ForwardType::Dynamic => "SOCKS listen port",
                ForwardType::Local => "Local listen port",
            },
            Self::RemoteHost => match forward {
                ForwardType::Remote => "Local destination host (empty = 127.0.0.1)",
                _ => "Remote destination host",
            },
            Self::RemotePort => match forward {
                ForwardType::Remote => "Listen port on SSH host",
                _ => "Remote destination port",
            },
            Self::ExtraArgs => "Extra ssh args (optional)",
            Self::AutoReconnect => "Auto-reconnect",
            Self::RequiresVpn => "Requires VPN",
            Self::DependsOn => "Requires tunnel",
        }
    }

    /// Whether the field applies to the given forward type.
    pub fn applies(self, forward: ForwardType) -> bool {
        match self {
            Self::RemoteHost | Self::RemotePort => forward != ForwardType::Dynamic,
            _ => true,
        }
    }

    /// Toggled with ◂ ▸ instead of typed into.
    pub fn is_picker(self) -> bool {
        matches!(
            self,
            Self::Forward | Self::AutoReconnect | Self::RequiresVpn | Self::DependsOn
        )
    }
}

#[derive(Debug, Clone)]
pub struct TunnelForm {
    pub field_idx: usize,
    pub name: String,
    pub group: String,
    pub ssh_host: String,
    pub forward: ForwardType,
    pub local_port: String,
    pub remote_host: String,
    pub remote_port: String,
    pub extra_args: String,
    pub auto_reconnect: bool,
    pub vpn: Picker,
    pub dep: Picker,
    pub error: Option<String>,
}

impl TunnelForm {
    pub fn empty(ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: String::new(),
            group: String::new(),
            ssh_host: String::new(),
            forward: ForwardType::Local,
            local_port: String::new(),
            remote_host: String::new(),
            remote_port: String::new(),
            extra_args: String::new(),
            auto_reconnect: false,
            vpn: Picker::vpn(ctx.vpn, ""),
            dep: Picker::tunnels(ctx.tunnels, "", None),
            error: None,
        }
    }

    pub fn from_tunnel(t: &Tunnel, ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: t.name.clone(),
            group: t.group.clone(),
            ssh_host: t.ssh_host.clone(),
            forward: t.forward,
            local_port: t.local_port.to_string(),
            remote_host: t.remote_host.clone(),
            remote_port: if t.remote_port == 0 {
                String::new()
            } else {
                t.remote_port.to_string()
            },
            extra_args: t.extra_args.clone(),
            auto_reconnect: t.auto_reconnect,
            vpn: Picker::vpn(ctx.vpn, &t.requires_vpn),
            // A tunnel cannot depend on itself.
            dep: Picker::tunnels(ctx.tunnels, &t.depends_on, Some(&t.name)),
            error: None,
        }
    }

    pub fn field(&self) -> FormField {
        FORM_FIELDS[self.field_idx]
    }

    pub fn next_field(&mut self) {
        loop {
            self.field_idx = (self.field_idx + 1) % FORM_FIELDS.len();
            if self.field().applies(self.forward) {
                break;
            }
        }
    }

    pub fn prev_field(&mut self) {
        loop {
            self.field_idx = (self.field_idx + FORM_FIELDS.len() - 1) % FORM_FIELDS.len();
            if self.field().applies(self.forward) {
                break;
            }
        }
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.field() {
            FormField::Name => Some(&mut self.name),
            FormField::Group => Some(&mut self.group),
            FormField::SshHost => Some(&mut self.ssh_host),
            FormField::LocalPort => Some(&mut self.local_port),
            FormField::RemoteHost => Some(&mut self.remote_host),
            FormField::RemotePort => Some(&mut self.remote_port),
            FormField::ExtraArgs => Some(&mut self.extra_args),
            FormField::Forward
            | FormField::AutoReconnect
            | FormField::RequiresVpn
            | FormField::DependsOn => None,
        }
    }

    pub fn to_tunnel(&self) -> Result<Tunnel, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("name is required".into());
        }
        let ssh_host = self.ssh_host.trim().to_string();
        if ssh_host.is_empty() {
            return Err("ssh host is required".into());
        }
        let local_port: u16 = self
            .local_port
            .trim()
            .parse()
            .map_err(|_| "local port must be a number 1-65535".to_string())?;
        if local_port == 0 {
            return Err("local port must be a number 1-65535".into());
        }
        let remote_host = self.remote_host.trim().to_string();
        let mut remote_port: u16 = 0;
        if self.forward != ForwardType::Dynamic {
            remote_port = self
                .remote_port
                .trim()
                .parse()
                .map_err(|_| "remote port must be a number 1-65535".to_string())?;
            if remote_port == 0 {
                return Err("remote port must be a number 1-65535".into());
            }
            if self.forward == ForwardType::Local && remote_host.is_empty() {
                return Err("remote destination host is required for -L".into());
            }
        }
        Ok(Tunnel {
            name,
            group: self.group.trim().to_string(),
            ssh_host,
            forward: self.forward,
            local_port,
            remote_host,
            remote_port,
            extra_args: self.extra_args.trim().to_string(),
            auto_reconnect: self.auto_reconnect,
            requires_vpn: self.vpn.value(),
            depends_on: self.dep.value(),
        })
    }
}

// ---------------------------------------------------------------------------
// Dependencies
// ---------------------------------------------------------------------------

/// What a [`Picker`] cycles through, which decides how empty and special
/// values are labelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerKind {
    Tunnel,
    Vpn,
}

/// Cycling picker used by the forms to link a connection to what it needs:
/// "(none)" plus every configured tunnel, or "(none)", "(any profile)" and
/// every VPN profile.
///
/// `◂ ▸` walks the options in order; `Ctrl+O` opens the same options as a
/// [`Chooser`], which is the only way to find anything once a list is long.
/// Both set `idx`, so nothing downstream knows or cares which was used.
#[derive(Debug, Clone)]
pub struct Picker {
    pub kind: PickerKind,
    pub options: Vec<Choice>,
    pub idx: usize,
}

impl Picker {
    /// `exclude` keeps a tunnel from being offered as its own dependency.
    pub fn tunnels(tunnels: &[Tunnel], current: &str, exclude: Option<&str>) -> Self {
        let mut options = vec![Choice::plain("", "(none)")];
        options.extend(
            tunnels
                .iter()
                .filter(|t| Some(t.name.as_str()) != exclude)
                .map(|t| Choice::in_folder(&t.name, &t.name, &t.group)),
        );
        Self::build(PickerKind::Tunnel, options, current)
    }

    /// "(none)", "(any VPN)", then each provider's "any profile" entry followed
    /// by its profiles. The provider is the folder the list picker files a
    /// profile under, which is what it already is in the stored value.
    ///
    /// A provider that is not installed is still offered once it has profiles
    /// configured, so a dependency can be wired up before the client is there.
    pub fn vpn(view: &VpnView, current: &str) -> Self {
        let mut options = vec![
            Choice::plain("", "(none)"),
            Choice::plain(VPN_ANY, "any VPN"),
        ];
        for state in &view.providers {
            if !state.installed && state.profiles.is_empty() {
                continue;
            }
            let slug = state.id.slug();
            options.push(Choice::in_folder(
                format!("{slug}:{VPN_ANY}"),
                "(any profile)",
                slug,
            ));
            let mut parents: Vec<&str> = Vec::new();
            for p in &state.profiles {
                let value = format!("{slug}:{}", p.name);
                let Some(within) = &p.within else {
                    options.push(Choice::in_folder(value, &p.name, slug));
                    continue;
                };
                let path = vec![slug.to_string(), within.parent.clone()];
                if !parents.contains(&within.parent.as_str()) {
                    parents.push(&within.parent);
                    options.push(Choice::in_path(
                        format!("{slug}:{}", within.parent),
                        "(any organisation)",
                        path.clone(),
                    ));
                }
                options.push(Choice::in_path(value, &within.label, path));
            }
        }
        Self::build(PickerKind::Vpn, options, &canonical_vpn_requirement(current))
    }

    fn build(kind: PickerKind, mut options: Vec<Choice>, current: &str) -> Self {
        // Keep a dangling requirement visible instead of silently dropping it —
        // the tunnel may have been deleted, or the VPN may just be unreachable.
        if !current.is_empty() && !options.iter().any(|o| o.value == current) {
            options.push(Choice::plain(current, format!("{current} (missing)")));
        }
        let idx = options.iter().position(|o| o.value == current).unwrap_or(0);
        Self { kind, options, idx }
    }

    pub fn value(&self) -> String {
        self.options
            .get(self.idx)
            .map(|o| o.value.clone())
            .unwrap_or_default()
    }

    pub fn label(&self) -> String {
        let v = self.value();
        match (self.kind, v.as_str()) {
            (_, "") => "(none)".into(),
            (PickerKind::Vpn, _) => vpn_requirement_label(&v),
            _ => v,
        }
    }

    /// The options as the list picker lays them out.
    pub fn choices(&self) -> Vec<Choice> {
        self.options.clone()
    }

    /// Just the stored values, in order.
    #[cfg(test)]
    pub fn values(&self) -> Vec<&str> {
        self.options.iter().map(|o| o.value.as_str()).collect()
    }

    /// Move to the option with this value, for a pick made in the list picker.
    pub fn set(&mut self, value: &str) {
        if let Some(i) = self.options.iter().position(|o| o.value == value) {
            self.idx = i;
        }
    }

    pub fn next(&mut self) {
        self.idx = (self.idx + 1) % self.options.len();
    }

    pub fn prev(&mut self) {
        self.idx = (self.idx + self.options.len() - 1) % self.options.len();
    }
}

/// Which field a [`Chooser`] was opened over, so the pick goes back where it
/// came from. The forms' picker fields all store a name, and the tunnel's
/// "SSH host" is a text field that can hold one, so there is nothing else to
/// tell them apart by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChooserTarget {
    TunnelSshHost,
    TunnelVpn,
    TunnelDep,
    SshVpn,
    SshDep,
    RdpVpn,
    RdpDep,
    /// The script field of the run form.
    Script,
}

impl ChooserTarget {
    /// What is missing when there is nothing to pick from.
    fn subject(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::TunnelSshHost => "ssh host",
            Self::TunnelVpn | Self::SshVpn | Self::RdpVpn => "VPN profile",
            Self::TunnelDep | Self::SshDep | Self::RdpDep => "tunnel",
        }
    }
}

// ---------------------------------------------------------------------------
// Run form: a script on a host or in a container, or a shell in a container
// ---------------------------------------------------------------------------

/// The shell a container gets when the form names none: bash where the image
/// has it, sh where it does not — and every image has sh.
const AUTO_SHELL: &str = "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunField {
    /// Script or shell — a container only.
    Mode,
    Script,
    Args,
    Shell,
    /// `docker exec -u` — a container only.
    User,
}

impl RunField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Mode => "run",
            Self::Script => "script",
            Self::Args => "arguments",
            Self::Shell => "shell",
            Self::User => "user (uid[:gid] or name)",
        }
    }

    /// A field set by its picker rather than typed into.
    pub fn is_picker(self) -> bool {
        matches!(self, Self::Mode | Self::Script)
    }
}

/// What `!` acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunSubject {
    Host(String),
    Container {
        engine: Engine,
        name: String,
        project: String,
    },
}

impl RunSubject {
    /// The log a run on it belongs under — and the key its last form is
    /// remembered by.
    pub fn target(&self) -> LogTarget {
        match self {
            Self::Host(n) => LogTarget::Ssh(n.clone()),
            Self::Container {
                engine,
                name,
                project,
            } => LogTarget::docker(engine.key(), project, name),
        }
    }
}

/// The form `!` opens. Enter on it is the confirmation: it shows the script
/// and the exact command line before anything runs, which is what makes it
/// reasonable to run a file someone else pushed to a repository.
#[derive(Debug, Clone)]
pub struct RunForm {
    pub subject: RunSubject,
    /// A container's interactive shell rather than a script.
    pub shell: bool,
    pub script: Option<scripts::Script>,
    pub args: String,
    /// Empty is [`AUTO_SHELL`].
    pub shell_cmd: String,
    pub user: String,
    pub field: usize,
    pub error: Option<String>,
}

impl RunForm {
    pub fn new(subject: RunSubject) -> Self {
        Self {
            subject,
            shell: false,
            script: None,
            args: String::new(),
            shell_cmd: String::new(),
            user: String::new(),
            field: 0,
            error: None,
        }
    }

    pub fn in_container(&self) -> bool {
        matches!(self.subject, RunSubject::Container { .. })
    }

    pub fn fields(&self) -> Vec<RunField> {
        match (self.in_container(), self.shell) {
            (false, _) => vec![RunField::Script, RunField::Args],
            (true, false) => vec![RunField::Mode, RunField::Script, RunField::Args, RunField::User],
            (true, true) => vec![RunField::Mode, RunField::Shell, RunField::User],
        }
    }

    pub fn field(&self) -> RunField {
        let fields = self.fields();
        fields[self.field.min(fields.len() - 1)]
    }

    fn focus(&mut self, want: RunField) {
        if let Some(i) = self.fields().iter().position(|f| *f == want) {
            self.field = i;
        }
    }

    pub fn next_field(&mut self) {
        self.field = (self.field + 1) % self.fields().len();
    }

    pub fn prev_field(&mut self) {
        let n = self.fields().len();
        self.field = (self.field + n - 1) % n;
    }

    pub fn toggle_mode(&mut self) {
        if self.in_container() {
            self.shell = !self.shell;
            self.focus(RunField::Mode);
        }
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.field() {
            RunField::Args => Some(&mut self.args),
            RunField::Shell => Some(&mut self.shell_cmd),
            RunField::User => Some(&mut self.user),
            RunField::Mode | RunField::Script => None,
        }
    }
}

/// A shell in a container, waiting for the main loop: it needs a terminal, a
/// window's or this one.
pub struct ShellLaunch {
    pub target: LogTarget,
    pub argv: Vec<String>,
    pub password: String,
}

/// What submitting the run form turns into.
enum RunPlan {
    Script(scripts::Launch),
    Shell(ShellLaunch),
}

/// The last sync of one script repository.
#[derive(Debug, Clone, Default)]
pub struct RepoSync {
    pub at: Option<Instant>,
    pub busy: bool,
    pub error: Option<String>,
}

/// How long a repository is left alone after a sync. `!` syncs anything
/// older, so a push shows up the next time a script is picked — without a
/// fetch on every keystroke.
const REPO_SYNC_EVERY: Duration = Duration::from_secs(300);
/// Runs kept for their panes once they have finished, across every host.
const RUNS_KEPT: usize = 50;

/// The lists a form needs to build its pickers.
#[derive(Clone, Copy)]
pub struct FormContext<'a> {
    pub tunnels: &'a [Tunnel],
    pub vpn: &'a VpnView,
}

// ---------------------------------------------------------------------------
// RDP form / modal state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpField {
    Name,
    Group,
    Host,
    Port,
    Domain,
    Username,
    ExtraArgs,
    RequiresVpn,
    DependsOn,
}

pub const RDP_FIELDS: &[RdpField] = &[
    RdpField::Name,
    RdpField::Group,
    RdpField::Host,
    RdpField::Port,
    RdpField::Domain,
    RdpField::Username,
    RdpField::ExtraArgs,
    RdpField::RequiresVpn,
    RdpField::DependsOn,
];

impl RdpField {
    pub fn label(self, client: rdp::Client) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Group => "Group (optional)",
            Self::Host => "Host / IP",
            Self::Port => "Port",
            Self::Domain => "Domain (optional)",
            Self::Username => "Username",
            Self::ExtraArgs => client.extra_args_hint(),
            Self::RequiresVpn => "Requires VPN",
            Self::DependsOn => "Requires tunnel",
        }
    }

    /// Toggled with ◂ ▸ instead of typed into.
    pub fn is_picker(self) -> bool {
        matches!(self, Self::RequiresVpn | Self::DependsOn)
    }
}

#[derive(Debug, Clone)]
pub struct RdpForm {
    pub field_idx: usize,
    pub name: String,
    pub group: String,
    pub host: String,
    pub port: String,
    pub domain: String,
    pub username: String,
    pub extra_args: String,
    pub vpn: Picker,
    pub dep: Picker,
    pub error: Option<String>,
}

impl RdpForm {
    pub fn empty(ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: String::new(),
            group: String::new(),
            host: String::new(),
            port: "3389".into(),
            domain: String::new(),
            username: String::new(),
            extra_args: String::new(),
            vpn: Picker::vpn(ctx.vpn, ""),
            dep: Picker::tunnels(ctx.tunnels, "", None),
            error: None,
        }
    }

    pub fn from_connection(c: &RdpConnection, ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: c.name.clone(),
            group: c.group.clone(),
            host: c.host.clone(),
            port: c.port.to_string(),
            domain: c.domain.clone(),
            username: c.username.clone(),
            extra_args: c.extra_args.clone(),
            vpn: Picker::vpn(ctx.vpn, &c.requires_vpn),
            dep: Picker::tunnels(ctx.tunnels, &c.depends_on, None),
            error: None,
        }
    }

    pub fn field(&self) -> RdpField {
        RDP_FIELDS[self.field_idx]
    }

    pub fn next_field(&mut self) {
        self.field_idx = (self.field_idx + 1) % RDP_FIELDS.len();
    }

    pub fn prev_field(&mut self) {
        self.field_idx = (self.field_idx + RDP_FIELDS.len() - 1) % RDP_FIELDS.len();
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.field() {
            RdpField::Name => Some(&mut self.name),
            RdpField::Group => Some(&mut self.group),
            RdpField::Host => Some(&mut self.host),
            RdpField::Port => Some(&mut self.port),
            RdpField::Domain => Some(&mut self.domain),
            RdpField::Username => Some(&mut self.username),
            RdpField::ExtraArgs => Some(&mut self.extra_args),
            RdpField::RequiresVpn | RdpField::DependsOn => None,
        }
    }

    pub fn to_connection(&self) -> Result<RdpConnection, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("name is required".into());
        }
        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err("host is required".into());
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .map_err(|_| "port must be a number 1-65535".to_string())?;
        if port == 0 {
            return Err("port must be a number 1-65535".into());
        }
        let username = self.username.trim().to_string();
        if username.is_empty() {
            return Err("username is required".into());
        }
        Ok(RdpConnection {
            name,
            group: self.group.trim().to_string(),
            host,
            port,
            domain: self.domain.trim().to_string(),
            username,
            extra_args: self.extra_args.trim().to_string(),
            depends_on: self.dep.value(),
            requires_vpn: self.vpn.value(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpMode {
    None,
    Add,
    Edit(usize),
    DeleteConfirm(usize),
    /// Masked password prompt. A group start asks for each member in turn,
    /// so `pending` holds the connections still to be asked about (current
    /// one first) and `collected` the answers already given; the whole lot is
    /// started as one plan once the last one is answered.
    Password {
        pending: Vec<usize>,
        collected: Vec<Step>,
        input: String,
    },
}

// ---------------------------------------------------------------------------
// SSH host form / modal state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshField {
    Name,
    Group,
    Host,
    Port,
    Username,
    KeyPath,
    Password,
    SkipHostKey,
    RequiresVpn,
    DependsOn,
    ExtraArgs,
    RemoteDir,
    Docker,
}

pub const SSH_FIELDS: &[SshField] = &[
    SshField::Name,
    SshField::Group,
    SshField::Host,
    SshField::Port,
    SshField::Username,
    SshField::KeyPath,
    SshField::Password,
    SshField::SkipHostKey,
    SshField::RequiresVpn,
    SshField::DependsOn,
    SshField::ExtraArgs,
    SshField::RemoteDir,
    SshField::Docker,
];

impl SshField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Group => "Group (optional)",
            Self::Host => "Host / IP",
            Self::Port => "Port",
            Self::Username => "Username (optional)",
            Self::KeyPath => "Key file (optional, ~ ok)",
            Self::Password => "Password (optional, cleartext!)",
            Self::SkipHostKey => "Skip host key verification",
            Self::RequiresVpn => "Requires VPN",
            Self::DependsOn => "Requires tunnel",
            Self::ExtraArgs => "Extra ssh args (optional)",
            Self::RemoteDir => "Transfers start in (optional)",
            Self::Docker => "Docker on this host",
        }
    }

    /// Toggled with ◂ ▸ instead of typed into.
    pub fn is_picker(self) -> bool {
        matches!(
            self,
            Self::SkipHostKey | Self::RequiresVpn | Self::DependsOn | Self::Docker
        )
    }
}

#[derive(Debug, Clone)]
pub struct SshForm {
    pub field_idx: usize,
    pub name: String,
    pub group: String,
    pub host: String,
    pub port: String,
    pub username: String,
    pub key_path: String,
    pub password: String,
    pub skip_host_key_check: bool,
    pub vpn: Picker,
    pub dep: Picker,
    pub extra_args: String,
    pub remote_dir: String,
    pub docker: bool,
    pub error: Option<String>,
    /// Set once the user has acknowledged the cleartext-password warning for
    /// this edit, so saving again does not ask twice.
    pub password_ack: bool,
}

impl SshForm {
    pub fn empty(ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: String::new(),
            group: String::new(),
            host: String::new(),
            port: "22".into(),
            username: String::new(),
            key_path: String::new(),
            password: String::new(),
            skip_host_key_check: false,
            vpn: Picker::vpn(ctx.vpn, ""),
            dep: Picker::tunnels(ctx.tunnels, "", None),
            extra_args: String::new(),
            remote_dir: String::new(),
            docker: false,
            error: None,
            password_ack: false,
        }
    }

    pub fn from_host(h: &SshHost, ctx: FormContext) -> Self {
        Self {
            field_idx: 0,
            name: h.name.clone(),
            group: h.group.clone(),
            host: h.host.clone(),
            port: h.port.to_string(),
            username: h.username.clone(),
            key_path: h.key_path.clone(),
            password: h.password.clone(),
            skip_host_key_check: h.skip_host_key_check,
            vpn: Picker::vpn(ctx.vpn, &h.requires_vpn),
            dep: Picker::tunnels(ctx.tunnels, &h.depends_on, None),
            extra_args: h.extra_args.clone(),
            remote_dir: h.remote_dir.clone(),
            docker: h.docker,
            error: None,
            // Already stored: the warning was accepted when it was first saved.
            password_ack: !h.password.is_empty(),
        }
    }

    pub fn field(&self) -> SshField {
        SSH_FIELDS[self.field_idx]
    }

    pub fn next_field(&mut self) {
        self.field_idx = (self.field_idx + 1) % SSH_FIELDS.len();
    }

    pub fn prev_field(&mut self) {
        self.field_idx = (self.field_idx + SSH_FIELDS.len() - 1) % SSH_FIELDS.len();
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.field() {
            SshField::Name => Some(&mut self.name),
            SshField::Group => Some(&mut self.group),
            SshField::Host => Some(&mut self.host),
            SshField::Port => Some(&mut self.port),
            SshField::Username => Some(&mut self.username),
            SshField::KeyPath => Some(&mut self.key_path),
            SshField::Password => Some(&mut self.password),
            SshField::ExtraArgs => Some(&mut self.extra_args),
            SshField::RemoteDir => Some(&mut self.remote_dir),
            SshField::SkipHostKey
            | SshField::RequiresVpn
            | SshField::DependsOn
            | SshField::Docker => None,
        }
    }

    pub fn to_host(&self) -> Result<SshHost, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("name is required".into());
        }
        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err("host is required".into());
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .map_err(|_| "port must be a number 1-65535".to_string())?;
        if port == 0 {
            return Err("port must be a number 1-65535".into());
        }
        Ok(SshHost {
            name,
            group: self.group.trim().to_string(),
            host,
            port,
            username: self.username.trim().to_string(),
            key_path: self.key_path.trim().to_string(),
            password: self.password.clone(),
            skip_host_key_check: self.skip_host_key_check,
            extra_args: self.extra_args.trim().to_string(),
            depends_on: self.dep.value(),
            requires_vpn: self.vpn.value(),
            remote_dir: self.remote_dir.trim().to_string(),
            docker: self.docker,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshMode {
    None,
    Add,
    Edit(usize),
    DeleteConfirm(usize),
    /// Cleartext-password warning shown before the form is saved.
    PasswordWarning,
}

// ---------------------------------------------------------------------------
// Transfers
// ---------------------------------------------------------------------------

/// Which half of the transfer browser the keys act on.
///
/// The focused pane is where a copy comes *from* and the other one is where it
/// lands, so there is no upload key and no download key that could disagree
/// about which way round they are: the panes already say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Local,
    Remote,
}

impl Pane {
    pub fn other(self) -> Self {
        match self {
            Self::Local => Self::Remote,
            Self::Remote => Self::Local,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

/// Where the sftp session behind the remote pane has got to.
pub enum Link {
    Connecting,
    Up,
    /// Gone, with what it said on the way out. The browser stays up: the
    /// reason is the last useful thing on the screen.
    Down(String),
}

/// A copy the browser has started and is waiting on. One at a time, because
/// the session serves one command at a time and a queue nobody can see the
/// state of is worse than a wait.
pub struct InFlight {
    /// "/srv/app/dump.sql → /home/me/", for the status line and the log.
    pub what: String,
    /// The pane the copy lands in, and so the listing that goes stale.
    pub to: Pane,
    pub size: u64,
    /// The file being written, when it is one we can watch. A download is: its
    /// size on disk is the only progress an sftp on a pipe will ever give us,
    /// and an upload's is the server's business, which it does not report.
    pub watch: Option<PathBuf>,
    pub done: u64,
    pub started: Instant,
}

/// A copy, worked out and ready to run. Held rather than started while the
/// overwrite question is on screen.
#[derive(Debug, Clone)]
pub struct PendingCopy {
    pub to: Pane,
    pub src: String,
    pub dst: String,
    pub name: String,
    pub size: u64,
}

impl PendingCopy {
    pub fn what(&self) -> String {
        format!("{} → {}", self.src, self.dst)
    }
}

/// What pressing Enter in the browser turns out to mean.
enum CopyPlan {
    Nothing,
    /// A folder was walked into; the remote pane may now need a listing.
    Descended,
    Refused(String, bool),
    /// Something is already called that at the far end.
    Ask(PendingCopy),
    Go(PendingCopy),
}

/// The two-pane browser: this machine on the left, the host on the right.
pub struct TransferView {
    pub host: String,
    pub focus: Pane,
    pub local: FileBrowser,
    pub remote: RemoteBrowser,
    pub link: Link,
    pub session: Option<sftp::Session>,
    pub in_flight: Option<InFlight>,
    /// A copy that would land on a name that is already there, waiting for the
    /// user to say whether that is what they meant.
    pub confirm: Option<PendingCopy>,
    pub opened: Instant,
}

impl TransferView {
    /// The directory the focused pane is showing, and the one the other is —
    /// which is where a copy would land.
    pub fn source_dir(&self) -> String {
        match self.focus {
            Pane::Local => self.local.dir.to_string_lossy().into_owned(),
            Pane::Remote => self.remote.dir.clone(),
        }
    }

    pub fn to_dir(&self) -> String {
        match self.focus {
            Pane::Local => self.remote.dir.clone(),
            Pane::Remote => self.local.dir.to_string_lossy().into_owned(),
        }
    }

    pub fn status(&self) -> String {
        match &self.link {
            Link::Connecting => "connecting…".into(),
            Link::Down(why) => why.clone(),
            Link::Up => match &self.in_flight {
                Some(f) => f.what.clone(),
                None => format!("{} → {}", self.source_dir(), self.to_dir()),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Activation plans
// ---------------------------------------------------------------------------

/// Follow the tunnel chain from `start` and report the loop if it bites its
/// own tail.
///
/// A tunnel has two ways to name another one: its own `depends_on`, and the
/// `depends_on` of the SSH host it rides — which has to be up too, or the
/// tunnel has nothing to run over. Both are followed, so this is a walk of a
/// tree rather than of a line.
pub fn tunnel_cycle(tunnels: &[Tunnel], ssh_hosts: &[SshHost], start: &str) -> Option<String> {
    fn walk(
        tunnels: &[Tunnel],
        ssh_hosts: &[SshHost],
        name: &str,
        seen: &mut Vec<String>,
    ) -> Option<String> {
        if let Some(at) = seen.iter().position(|n| n == name) {
            let mut loop_back: Vec<String> = seen[at..].to_vec();
            loop_back.push(name.to_string());
            return Some(loop_back.join(" → "));
        }
        let Some(t) = tunnels.iter().find(|t| t.name == name) else {
            // A dependency on a tunnel that is not there is not a loop; the
            // row says it is missing and activation reports it.
            return None;
        };
        let mut next: Vec<String> = Vec::new();
        if !t.depends_on.is_empty() {
            next.push(t.depends_on.clone());
        }
        if let Some(host) = t
            .ssh_entry()
            .and_then(|n| ssh_hosts.iter().find(|h| h.name == n))
        {
            if !host.depends_on.is_empty() {
                next.push(host.depends_on.clone());
            }
        }
        seen.push(name.to_string());
        for n in next {
            if let Some(cycle) = walk(tunnels, ssh_hosts, &n, seen) {
                return Some(cycle);
            }
        }
        seen.pop();
        None
    }
    walk(tunnels, ssh_hosts, start, &mut Vec::new())
}

/// One thing to bring up. A plan is an ordered list of these: the VPN first
/// (at most one), then tunnels from the bottom of the stack up, then the
/// connection the user actually asked for.
///
/// Steps carry names rather than indices so that editing a list while a plan
/// is running cannot redirect it at something else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Vpn(String),
    Tunnel(String),
    Ssh(String),
    /// The transfer browser on an SSH host. A session of its own, brought up
    /// through the same chain as a login to the same host.
    Transfer(String),
    /// The docker engine on an SSH host: nothing is opened, but it is reached
    /// over the same ssh, so it waits for the same chain as a login does.
    Docker(String),
    /// A script run on an SSH host, waiting in `App::pending_runs` for the
    /// chain a login to the host would need.
    Script(String),
    Rdp { name: String, password: String },
}

impl Step {
    pub fn describe(&self) -> String {
        match self {
            Self::Vpn(p) => format!("vpn {}", vpn_requirement_label(p)),
            Self::Tunnel(n) => format!("tunnel '{n}'"),
            Self::Ssh(n) => format!("ssh '{n}'"),
            Self::Transfer(n) => format!("files on '{n}'"),
            Self::Docker(n) => format!("docker on '{n}'"),
            Self::Script(n) => format!("script on '{n}'"),
            Self::Rdp { name, .. } => format!("rdp '{name}'"),
        }
    }

    /// Compact form for the dependency chain shown in the details panels.
    pub fn short(&self) -> String {
        match self {
            Self::Vpn(p) => format!("vpn {}", vpn_requirement_label(p)),
            Self::Tunnel(n) => format!("tun {n}"),
            Self::Ssh(n) => format!("ssh {n}"),
            Self::Transfer(n) => format!("files {n}"),
            Self::Docker(n) => format!("docker {n}"),
            Self::Script(n) => format!("script {n}"),
            Self::Rdp { name, .. } => format!("rdp {name}"),
        }
    }

    /// The log this step's news belongs in. A VPN requirement that names no
    /// provider is nobody's in particular, so it goes to the program's.
    pub fn log_target(&self) -> LogTarget {
        match self {
            Self::Vpn(req) => match parse_vpn_requirement(req).and_then(|r| {
                r.provider.map(|p| (p, r.profile.unwrap_or_default()))
            }) {
                Some((provider, profile)) => LogTarget::Vpn(provider, profile),
                None => LogTarget::Program,
            },
            Self::Tunnel(n) => LogTarget::Tunnel(n.clone()),
            // A transfer is something done to a host, not a connection of its
            // own: it belongs in that host's log and in that host's report.
            Self::Ssh(n) | Self::Transfer(n) | Self::Script(n) => LogTarget::Ssh(n.clone()),
            Self::Docker(n) => Engine::Ssh(n.clone()).target(),
            Self::Rdp { name, .. } => LogTarget::Rdp(name.clone()),
        }
    }

    /// Steps that only fire and forget; everything else is waited on.
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Ssh(_) | Self::Transfer(_) | Self::Docker(_) | Self::Script(_) | Self::Rdp { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StepState {
    Ready,
    Waiting,
    Failed(String),
}

/// What happened when a plan tried to begin a step.
enum StartOutcome {
    /// Under way; the plan now waits for it.
    Started,
    /// Not yet possible for a reason that should pass on its own.
    Retry,
    Failed(String),
}

/// A read-only view of the configured connections, so a plan can be built and
/// tested without the rest of the application state.
#[derive(Clone, Copy)]
pub struct Catalog<'a> {
    pub tunnels: &'a [Tunnel],
    pub ssh_hosts: &'a [SshHost],
    pub rdp_conns: &'a [RdpConnection],
}

impl Catalog<'_> {
    /// The running tunnels and RDP sessions that ride on exactly this VPN
    /// requirement — what taking it down would cut. `tunnel_up` and `rdp_up`
    /// answer for the two lists separately, because a tunnel and an RDP
    /// connection may share a name.
    /// `coming` is what replaces it, for a switch, and `""` when nothing does:
    /// moving an account to another organisation takes a tunnel on the old
    /// organisation with it, and leaves one that only asked for the account.
    fn riders_cut_by(
        &self,
        going: &str,
        coming: &str,
        tunnel_up: &dyn Fn(&str) -> bool,
        rdp_up: &dyn Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<String>) {
        let going = parse_vpn_requirement(going);
        let coming = parse_vpn_requirement(coming);
        let matches = |r: &str| {
            let Some(rider) = parse_vpn_requirement(r) else {
                return false;
            };
            going.as_ref().is_some_and(|g| rider.rides_on(g))
                && !coming.as_ref().is_some_and(|c| rider.rides_on(c))
        };
        let tunnels = self
            .tunnels
            .iter()
            .filter(|t| {
                // Either the tunnel needs this VPN, or the SSH host it runs
                // over does — taking it down cuts the tunnel just the same.
                let via = ssh_entry_of(self.ssh_hosts, t);
                (matches(&t.requires_vpn) || via.is_some_and(|h| matches(&h.requires_vpn)))
                    && tunnel_up(&t.name)
            })
            .map(|t| t.name.clone())
            .collect();
        let rdp = self
            .rdp_conns
            .iter()
            .filter(|c| matches(&c.requires_vpn) && rdp_up(&c.name))
            .map(|c| c.name.clone())
            .collect();
        (tunnels, rdp)
    }

    /// What the named connection needs before it can start — its own
    /// requirements, and then those of the SSH host a tunnel rides through.
    ///
    /// Two sets rather than one merged one, because a tunnel and its host can
    /// each name a tunnel of their own and both have to be up: the host is
    /// only reachable the way the host says it is.
    fn requires_of(&self, step: &Step) -> Vec<Requires> {
        let own = match step {
            Step::Vpn(_) => Requires::default(),
            Step::Tunnel(n) => self
                .tunnels
                .iter()
                .find(|t| &t.name == n)
                .map(Tunnel::requires)
                .unwrap_or_default(),
            // A transfer rides the host, so it waits for exactly what a
            // session to that host waits for.
            Step::Ssh(n) | Step::Transfer(n) | Step::Docker(n) | Step::Script(n) => self
                .ssh_hosts
                .iter()
                .find(|h| &h.name == n)
                .map(SshHost::requires)
                .unwrap_or_default(),
            Step::Rdp { name, .. } => self
                .rdp_conns
                .iter()
                .find(|c| &c.name == name)
                .map(RdpConnection::requires)
                .unwrap_or_default(),
        };
        let mut out = vec![own];
        if let Step::Tunnel(n) = step {
            if let Some(host) = self
                .tunnels
                .iter()
                .find(|t| &t.name == n)
                .and_then(|t| ssh_entry_of(self.ssh_hosts, t))
            {
                out.push(host.requires());
            }
        }
        out
    }

    /// Fold a new VPN requirement into the ones the plan already has.
    ///
    /// Requirements are held one per provider, so a chain may legitimately need
    /// wireguard *and* tailscale. Within a provider a named profile beats "any
    /// profile", and two different profiles of the same provider still cannot
    /// both hold. A bare "any VPN" is satisfied by anything already required.
    fn merge_vpn(current: &mut Vec<String>, want: &str) -> Result<(), String> {
        let Some(req) = parse_vpn_requirement(want) else {
            return Ok(());
        };
        let Some(provider) = req.provider else {
            if current.is_empty() {
                current.push(req.canonical());
            }
            return Ok(());
        };
        // Something specific supersedes a bare "any VPN".
        current.retain(|c| c != VPN_ANY);

        let existing = current.iter_mut().find(|c| {
            parse_vpn_requirement(c).and_then(|r| r.provider) == Some(provider)
        });
        let Some(slot) = existing else {
            current.push(req.canonical());
            return Ok(());
        };
        let have = parse_vpn_requirement(slot).unwrap_or(req.clone());
        match (&have.profile, &req.profile) {
            // "any profile of this provider" adds nothing to a named one.
            (_, None) => {}
            (None, Some(_)) => *slot = req.canonical(),
            (Some(a), Some(b)) if profile_covers(provider, b, a) => {}
            // The account was asked for and now a place on it is: the same
            // client session, just more specific.
            (Some(a), Some(b)) if profile_covers(provider, a, b) => *slot = req.canonical(),
            (Some(a), Some(b)) => {
                return Err(format!(
                    "needs {} profile '{a}' and '{b}' at the same time",
                    provider.slug()
                ))
            }
        }
        Ok(())
    }

    /// Append the tunnel and everything under it, deepest first.
    fn collect_tunnel(
        &self,
        name: &str,
        steps: &mut Vec<Step>,
        vpn: &mut Vec<String>,
        chain: &mut Vec<String>,
    ) -> Result<(), String> {
        if steps.iter().any(|s| s == &Step::Tunnel(name.to_string())) {
            return Ok(());
        }
        if chain.iter().any(|n| n == name) {
            chain.push(name.to_string());
            return Err(format!("dependency cycle: {}", chain.join(" → ")));
        }
        if !self.tunnels.iter().any(|t| t.name == name) {
            return Err(format!("tunnel '{name}' no longer exists"));
        }
        let requires = self.requires_of(&Step::Tunnel(name.to_string()));
        for r in &requires {
            Self::merge_vpn(vpn, &r.vpn)?;
        }
        chain.push(name.to_string());
        for r in &requires {
            if !r.tunnel.is_empty() {
                self.collect_tunnel(&r.tunnel, steps, vpn, chain)?;
            }
        }
        chain.pop();
        steps.push(Step::Tunnel(name.to_string()));
        Ok(())
    }

    /// Resolve everything `targets` need into one ordered plan: the VPN first,
    /// then tunnels from the bottom of the stack up, then the targets.
    pub fn build_plan(&self, targets: Vec<Step>) -> Result<Vec<Step>, String> {
        let mut steps: Vec<Step> = Vec::new();
        let mut vpn: Vec<String> = Vec::new();
        for target in targets {
            for requires in self.requires_of(&target) {
                Self::merge_vpn(&mut vpn, &requires.vpn)?;
                if !requires.tunnel.is_empty() {
                    let mut chain = match &target {
                        // A tunnel is part of its own chain, so a loop back to
                        // it is caught as a cycle.
                        Step::Tunnel(n) => vec![n.clone()],
                        _ => Vec::new(),
                    };
                    self.collect_tunnel(&requires.tunnel, &mut steps, &mut vpn, &mut chain)?;
                }
            }
            if !steps.contains(&target) {
                steps.push(target);
            }
        }
        // Every VPN the chain needs goes first, in a stable provider order.
        vpn.sort_by_key(|req| {
            parse_vpn_requirement(req)
                .and_then(|r| r.provider)
                .map(ProviderId::index)
                .unwrap_or(usize::MAX)
        });
        for (i, req) in vpn.into_iter().enumerate() {
            steps.insert(i, Step::Vpn(req));
        }
        Ok(steps)
    }
}

/// A plan being executed, one step at a time.
pub struct Activation {
    /// Remaining steps, front first. The front stays here until it starts, so
    /// a conflict prompt can hold the plan and retry the same step.
    pub steps: VecDeque<Step>,
    /// Step that was started and is now being waited on.
    pub waiting: Option<(Step, Instant)>,
    /// What the user asked for, for messages.
    pub target: String,
    pub total: usize,
    pub done: usize,
    /// Tunnels this plan started. A later step fighting one of these is a
    /// broken config, not something worth a prompt.
    started: Vec<String>,
    /// The step whose conflict the user has already accepted. What stood in
    /// the way is gone, but the resource it held can take a moment to come
    /// free — a VPN profile only switches once the client says so — and
    /// without this the same step would be asked about again on every tick.
    approved: Option<Step>,
}

impl Activation {
    /// "2/4 · tunnel 'bastion'" for the status bar.
    pub fn progress(&self) -> String {
        let current = self
            .waiting
            .as_ref()
            .map(|(s, _)| s.describe())
            .or_else(|| self.steps.front().map(Step::describe))
            .unwrap_or_else(|| "finishing".into());
        format!("{}/{} · {current}", self.done + 1, self.total)
    }
}

/// Something already running that stands in the way of a step, and what
/// accepting the prompt will do about it.
pub struct ConflictPrompt {
    /// The step being held up; retried once the conflict is resolved.
    pub step: Step,
    /// The contested resource, e.g. "local port 5432".
    pub resource: String,
    /// Active tunnels to disconnect on accept.
    pub stop_tunnels: Vec<String>,
    /// Running RDP sessions to disconnect on accept.
    pub stop_rdp: Vec<String>,
    /// Extra explanation, e.g. the profile switch being made.
    pub note: Option<String>,
}

impl ConflictPrompt {
    /// Everything that goes away if the user accepts.
    pub fn blocking(&self) -> Vec<String> {
        let mut all: Vec<String> = self.stop_tunnels.iter().map(|n| format!("tunnel '{n}'")).collect();
        all.extend(self.stop_rdp.iter().map(|n| format!("rdp '{n}'")));
        all
    }
}

/// A tunnel whose local port the kernel refused outright, with what to do about
/// it on this system.
///
/// A popup of its own rather than a flash: the answer is a command the user has
/// to run in a shell, and a status line that clears itself after a few seconds
/// is gone before they have switched windows to act on it.
pub struct PortPrompt {
    pub tunnel: String,
    pub port: u16,
    /// From [`crate::platform::port_refused_advice`], one paragraph per entry.
    pub advice: Vec<crate::platform::Advice>,
}

/// A VPN client older than the release this build was checked against, and the
/// offer to update it. Raised once per check and dismissed for the session:
/// asking again on every poll would make it a nag rather than a notice.
pub struct UpdatePrompt {
    pub provider: ProviderId,
    pub installed: String,
    pub supported: &'static str,
}

/// A client command that needs the terminal to itself. A login asks questions
/// and an update may ask for a password, and run from a thread either would draw
/// over the TUI and read its keys — so the main loop hands the terminal over the
/// way it does for an inline ssh session, and takes it back when it is done.
pub struct Handoff {
    pub provider: ProviderId,
    pub target: LogTarget,
    pub args: Vec<String>,
    /// What to do once it has succeeded. Nothing follows a failure: the person
    /// has just watched it fail, and the log says so.
    pub then: AfterHandoff,
}

pub enum AfterHandoff {
    /// Bring the profile up that the login was for.
    Connect(Option<String>),
    /// Look at the version again, and at everything else, since the binary has
    /// changed under the poll.
    Recheck,
}

// ---------------------------------------------------------------------------
// VPN state
// ---------------------------------------------------------------------------

/// A browser login a client is waiting on, as it reported it.
#[derive(Debug, Clone)]
pub struct SsoLogin {
    pub profile: String,
    pub url: String,
    /// Only where the URL does not already carry it — see [`Verification`].
    pub code: Option<String>,
    /// The client process waiting on the browser, where it named one; what
    /// [`App::cancel_login`] stops.
    pub pid: Option<u32>,
    pub since: Instant,
}

/// The popup a login raises, in either of the two shapes it comes in: the login
/// that is waiting on a browser right now, and the one that has already failed
/// and has to be dealt with before the profile can come up.
///
/// It is held by the app rather than by the VPN tab because a plan started from
/// any tab can need a login: a tunnel that requires a user-device profile hits
/// exactly the same wall.
pub struct SsoPrompt {
    pub provider: ProviderId,
    pub profile: String,
    /// `None` when the attempt never got as far as a URL, i.e. when all that is
    /// known is that this profile has no session.
    pub login: Option<SsoLogin>,
    /// What the client said when it gave up, for the failed shape.
    pub error: Option<String>,
}

/// One VPN client as the tab sees it.
pub struct ProviderState {
    pub id: ProviderId,
    pub installed: bool,
    pub profiles: Vec<VpnProfile>,
    pub status: VpnStatus,
    pub selected: usize,
    /// Description of the action currently running in the background.
    pub busy: Option<String>,
    pub error: Option<String>,
    /// What the client itself printed, for the clients driven by a command whose
    /// output is worth reading as it arrives: netbird's `up` says what a login is
    /// waiting on. One ring per client, merged into the pane by
    /// [`App::rings_for`] like any child process's.
    pub log: Arc<Ring>,
    /// A browser login this client is sitting on, while it sits on it. Kept on
    /// the client rather than in the popup, so dismissing the popup does not
    /// lose what the client is still waiting for.
    pub sso: Option<SsoLogin>,
    /// Set when controlcenter called a login off itself, so that the failure
    /// which follows — the client giving up, as asked — is not put back in front
    /// of the user as something to do something about. It holds until the next
    /// attempt on this client, because until then it is still the answer.
    login_cancelled: bool,
    last_refresh: Instant,
}

impl ProviderState {
    fn new(id: ProviderId) -> Self {
        Self {
            id,
            installed: vpn::installed(id),
            profiles: Vec::new(),
            status: VpnStatus::default(),
            selected: 0,
            busy: None,
            error: None,
            log: Arc::new(Ring::new(id.slug())),
            sso: None,
            login_cancelled: false,
            // Far enough in the past that the first tick refreshes.
            last_refresh: Instant::now() - Duration::from_secs(VPN_REFRESH_SECS * 2),
        }
    }

    pub fn selected_profile(&self) -> Option<&VpnProfile> {
        self.profiles.get(self.selected)
    }

    /// The profile that is up, as the provider reports it. A connection
    /// controlcenter is not holding never speaks for the client: it is
    /// reported so it can be dealt with, not counted as this client being up.
    pub fn active_profile(&self) -> Option<&str> {
        self.status.active_profile.as_deref().or_else(|| {
            self.profiles
                .iter()
                .find(|p| p.active && p.is_stored())
                .map(|p| p.name.as_str())
        })
    }

    /// The one profile this client has, when it has exactly one — and an account
    /// on several organisations is still one profile, named as the account, so
    /// the client stays on whichever it has selected.
    pub fn sole_profile(&self) -> Option<String> {
        let mut names = self
            .profiles
            .iter()
            .map(|p| p.within.as_ref().map_or(&p.name, |w| &w.parent));
        let first = names.next()?;
        names.all(|n| n == first).then(|| first.clone())
    }

    /// The rows that are stored profiles, i.e. the ones `a`, `e`, `d` and `p`
    /// mean anything on.
    pub fn stored(&self) -> impl Iterator<Item = &VpnProfile> {
        self.profiles.iter().filter(|p| p.is_stored())
    }

    /// The connections found on the machine that this client is not holding.
    pub fn foreign(&self) -> impl Iterator<Item = &VpnProfile> {
        self.profiles.iter().filter(|p| !p.is_stored())
    }

    fn clamp_selection(&mut self) {
        if self.selected >= self.profiles.len() {
            self.selected = self.profiles.len().saturating_sub(1);
        }
    }
}

/// Which of the VPN tab's two lists has the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnPane {
    Clients,
    Profiles,
}

pub struct VpnView {
    /// One per [`ProviderId`], in `ProviderId::ALL` order.
    pub providers: Vec<ProviderState>,
    pub client_idx: usize,
    pub focus: VpnPane,
}

impl VpnView {
    fn new() -> Self {
        Self {
            providers: ProviderId::ALL.into_iter().map(ProviderState::new).collect(),
            client_idx: 0,
            focus: VpnPane::Clients,
        }
    }

    pub fn get(&self, id: ProviderId) -> &ProviderState {
        &self.providers[id.index()]
    }

    fn get_mut(&mut self, id: ProviderId) -> &mut ProviderState {
        &mut self.providers[id.index()]
    }

    pub fn current(&self) -> &ProviderState {
        &self.providers[self.client_idx.min(self.providers.len() - 1)]
    }

    fn current_mut(&mut self) -> &mut ProviderState {
        let idx = self.client_idx.min(self.providers.len() - 1);
        &mut self.providers[idx]
    }

    pub fn current_id(&self) -> ProviderId {
        self.current().id
    }

    /// The clients that are connected, for the header and the dashboard.
    pub fn connected(&self) -> Vec<&ProviderState> {
        self.providers
            .iter()
            .filter(|p| p.status.connected)
            .collect()
    }

    pub fn any_installed(&self) -> bool {
        self.providers.iter().any(|p| p.installed)
    }

    pub fn any_busy(&self) -> bool {
        self.providers.iter().any(|p| p.busy.is_some())
    }
}

// ---------------------------------------------------------------------------
// VPN profile form
// ---------------------------------------------------------------------------

/// One line of a VPN profile form. The three providers whose profiles
/// controlcenter owns have very different fields but identical form behaviour,
/// so they share one table-driven form rather than three near-copies.
pub struct VpnFieldSpec {
    /// Key into the form's value maps, and the config field it maps to.
    pub id: &'static str,
    pub label: &'static str,
    /// Toggled with ◂ ▸ instead of typed into.
    pub flag: bool,
    /// Masked in the form and a reason to warn before saving.
    pub secret: bool,
}

const fn text(id: &'static str, label: &'static str) -> VpnFieldSpec {
    VpnFieldSpec { id, label, flag: false, secret: false }
}

const fn secret(id: &'static str, label: &'static str) -> VpnFieldSpec {
    VpnFieldSpec { id, label, flag: false, secret: true }
}

const fn flag(id: &'static str, label: &'static str) -> VpnFieldSpec {
    VpnFieldSpec { id, label, flag: true, secret: false }
}

pub const WIREGUARD_FIELDS: &[VpnFieldSpec] = &[
    text("name", "Name (also the interface)"),
    text("config_path", "Existing .conf (optional)"),
    secret("private_key", "Private key (g generates)"),
    text("address", "Address, e.g. 10.0.0.2/24"),
    text("dns", "DNS (optional, needs resolvconf)"),
    text("listen_port", "Listen port (0 = any)"),
    text("mtu", "MTU (0 = default)"),
    text("peer_public_key", "Peer public key"),
    secret("preshared_key", "Preshared key (optional)"),
    text("endpoint", "Endpoint host:port"),
    text("allowed_ips", "Allowed IPs"),
    text("persistent_keepalive", "Keepalive secs (0 = off)"),
];

pub const OPENVPN_FIELDS: &[VpnFieldSpec] = &[
    text("name", "Name"),
    text("config_path", "Config file (.ovpn, ~ ok)"),
    flag("import", "Import it and its certificates"),
    text("username", "Username (optional)"),
    secret("password", "Password (optional, cleartext!)"),
    text("extra_args", "Extra openvpn args (optional)"),
];

pub const TAILSCALE_FIELDS: &[VpnFieldSpec] = &[
    text("name", "Name"),
    text("login_server", "Login server (optional, Headscale)"),
    text("exit_node", "Exit node (optional)"),
    flag("exit_node_allow_lan", "Allow LAN access via exit node"),
    flag("accept_routes", "Accept subnet routes"),
    flag("accept_dns", "Accept MagicDNS"),
    flag("ssh", "Enable Tailscale SSH"),
    flag("shields_up", "Shields up (block incoming)"),
    text("hostname", "Hostname (optional)"),
    text("advertise_routes", "Advertise routes (optional)"),
    flag("advertise_exit_node", "Advertise as an exit node"),
    text("extra_args", "Extra tailscale args (optional)"),
];

/// Said wherever a profile key is pressed on a client that keeps its own
/// profiles. Every key means something on every tab, so these say why rather
/// than doing nothing; see the keymap contract in AGENTS.md.
fn managed_elsewhere(provider: ProviderId) -> &'static str {
    match provider {
        ProviderId::Pangolin => "pangolin accounts are managed by pangolin itself — use `pangolin login`",
        _ => "netbird profiles are managed by netbird itself",
    }
}

pub fn vpn_fields(provider: ProviderId) -> &'static [VpnFieldSpec] {
    match provider {
        ProviderId::Wireguard => WIREGUARD_FIELDS,
        ProviderId::Openvpn => OPENVPN_FIELDS,
        ProviderId::Tailscale => TAILSCALE_FIELDS,
        // These profiles live in the client itself; there is nothing to edit here.
        ProviderId::Netbird | ProviderId::Pangolin => &[],
    }
}

pub struct VpnForm {
    pub provider: ProviderId,
    pub field_idx: usize,
    text: HashMap<&'static str, String>,
    flags: HashMap<&'static str, bool>,
    pub error: Option<String>,
    /// Set once the cleartext-secret warning has been acknowledged for this edit.
    pub secret_ack: bool,
}

impl VpnForm {
    pub fn empty(provider: ProviderId) -> Self {
        let mut form = Self {
            provider,
            field_idx: 0,
            text: HashMap::new(),
            flags: HashMap::new(),
            error: None,
            secret_ack: false,
        };
        match provider {
            ProviderId::Wireguard => {
                form.set("allowed_ips", crate::types::default_allowed_ips());
                form.set("listen_port", "0");
                form.set("mtu", "0");
                form.set("persistent_keepalive", "25");
            }
            ProviderId::Openvpn => {
                // A downloaded profile almost always ships certificates next to
                // the .ovpn, so importing is the sensible default.
                form.flags.insert("import", true);
            }
            ProviderId::Tailscale => {
                let d = TailscaleProfile::default();
                form.flags.insert("accept_routes", d.accept_routes);
                form.flags.insert("accept_dns", d.accept_dns);
            }
            _ => {}
        }
        form
    }

    pub fn from_wireguard(w: &WireguardProfile) -> Self {
        let mut f = Self::empty(ProviderId::Wireguard);
        f.set("name", &w.name);
        f.set("config_path", &w.config_path);
        f.set("private_key", &w.private_key);
        f.set("address", &w.address);
        f.set("dns", &w.dns);
        f.set("listen_port", w.listen_port.to_string());
        f.set("mtu", w.mtu.to_string());
        f.set("peer_public_key", &w.peer_public_key);
        f.set("preshared_key", &w.preshared_key);
        f.set("endpoint", &w.endpoint);
        f.set("allowed_ips", &w.allowed_ips);
        f.set("persistent_keepalive", w.persistent_keepalive.to_string());
        f.secret_ack = !w.private_key.is_empty();
        f
    }

    pub fn from_openvpn(o: &OpenvpnProfile) -> Self {
        let mut f = Self::empty(ProviderId::Openvpn);
        f.set("name", &o.name);
        f.set("config_path", &o.config_path);
        f.set("username", &o.username);
        f.set("password", &o.password);
        f.set("extra_args", &o.extra_args);
        f.flags.insert("import", o.import);
        f.secret_ack = !o.password.is_empty();
        f
    }

    pub fn from_tailscale(t: &TailscaleProfile) -> Self {
        let mut f = Self::empty(ProviderId::Tailscale);
        f.set("name", &t.name);
        f.set("login_server", &t.login_server);
        f.set("exit_node", &t.exit_node);
        f.set("hostname", &t.hostname);
        f.set("advertise_routes", &t.advertise_routes);
        f.set("extra_args", &t.extra_args);
        f.flags.insert("exit_node_allow_lan", t.exit_node_allow_lan);
        f.flags.insert("accept_routes", t.accept_routes);
        f.flags.insert("accept_dns", t.accept_dns);
        f.flags.insert("ssh", t.ssh);
        f.flags.insert("shields_up", t.shields_up);
        f.flags.insert("advertise_exit_node", t.advertise_exit_node);
        f
    }

    fn set(&mut self, id: &'static str, value: impl Into<String>) {
        self.text.insert(id, value.into());
    }

    pub fn fields(&self) -> &'static [VpnFieldSpec] {
        vpn_fields(self.provider)
    }

    /// `None` only for a provider with nothing to edit, i.e. netbird — which
    /// never opens a form, but the arithmetic below must not assume that.
    pub fn field(&self) -> Option<&'static VpnFieldSpec> {
        self.fields().get(self.field_idx.min(self.fields().len().saturating_sub(1)))
    }

    pub fn next_field(&mut self) {
        let n = self.fields().len();
        if n > 0 {
            self.field_idx = (self.field_idx + 1) % n;
        }
    }

    pub fn prev_field(&mut self) {
        let n = self.fields().len();
        if n > 0 {
            self.field_idx = (self.field_idx + n - 1) % n;
        }
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        let spec = self.field()?;
        if spec.flag {
            return None;
        }
        Some(self.text.entry(spec.id).or_default())
    }

    /// Flip the flag under the cursor. Text fields ignore ◂ ▸.
    pub fn toggle(&mut self) {
        let Some(spec) = self.field() else { return };
        if spec.flag {
            let e = self.flags.entry(spec.id).or_default();
            *e = !*e;
        }
    }

    pub fn str_value(&self, id: &str) -> &str {
        self.text.get(id).map(String::as_str).unwrap_or("")
    }

    pub fn bool_value(&self, id: &str) -> bool {
        self.flags.get(id).copied().unwrap_or(false)
    }

    /// What the form shows for a field: flags as yes/no, secrets as dots.
    pub fn display(&self, spec: &VpnFieldSpec) -> String {
        if spec.flag {
            return if self.bool_value(spec.id) { "yes".into() } else { "no".into() };
        }
        let v = self.str_value(spec.id);
        if spec.secret && !v.is_empty() {
            "•".repeat(v.chars().count().min(24))
        } else {
            v.to_string()
        }
    }

    /// Whether saving would write a secret to disk in the clear.
    pub fn stores_secret(&self) -> bool {
        self.fields()
            .iter()
            .any(|f| f.secret && !self.str_value(f.id).is_empty())
    }

    fn trimmed(&self, id: &str) -> String {
        self.str_value(id).trim().to_string()
    }

    fn number(&self, id: &str, label: &str) -> Result<u16, String> {
        let raw = self.trimmed(id);
        if raw.is_empty() {
            return Ok(0);
        }
        raw.parse()
            .map_err(|_| format!("{label} must be a number 0-65535"))
    }

    pub fn to_wireguard(&self) -> Result<WireguardProfile, String> {
        let p = WireguardProfile {
            name: self.trimmed("name"),
            config_path: expand_tilde(&self.trimmed("config_path")),
            private_key: self.trimmed("private_key"),
            address: self.trimmed("address"),
            dns: self.trimmed("dns"),
            listen_port: self.number("listen_port", "listen port")?,
            mtu: self.number("mtu", "MTU")?,
            peer_public_key: self.trimmed("peer_public_key"),
            preshared_key: self.trimmed("preshared_key"),
            endpoint: self.trimmed("endpoint"),
            allowed_ips: self.trimmed("allowed_ips"),
            persistent_keepalive: self.number("persistent_keepalive", "keepalive")?,
        };
        wireguard::validate(&p)?;
        Ok(p)
    }

    pub fn to_openvpn(&self) -> Result<OpenvpnProfile, String> {
        let name = self.trimmed("name");
        // The name becomes a directory under openvpn/, so it has to be one.
        if name.is_empty() {
            return Err("name is required".into());
        }
        if name.contains(['/', '\\']) || name.starts_with('.') {
            return Err("name cannot contain a path separator or start with '.'".into());
        }
        let config_path = expand_tilde(&self.trimmed("config_path"));
        if config_path.is_empty() {
            return Err("a .ovpn config file is required".into());
        }
        if !self.trimmed("password").is_empty() && self.trimmed("username").is_empty() {
            return Err("a password without a username will not be used".into());
        }
        Ok(OpenvpnProfile {
            name,
            config_path,
            import: self.bool_value("import"),
            username: self.trimmed("username"),
            password: self.str_value("password").to_string(),
            extra_args: self.trimmed("extra_args"),
        })
    }

    pub fn to_tailscale(&self) -> Result<TailscaleProfile, String> {
        let name = self.trimmed("name");
        if name.is_empty() {
            return Err("name is required".into());
        }
        Ok(TailscaleProfile {
            name,
            login_server: self.trimmed("login_server"),
            exit_node: self.trimmed("exit_node"),
            exit_node_allow_lan: self.bool_value("exit_node_allow_lan"),
            accept_routes: self.bool_value("accept_routes"),
            accept_dns: self.bool_value("accept_dns"),
            ssh: self.bool_value("ssh"),
            shields_up: self.bool_value("shields_up"),
            hostname: self.trimmed("hostname"),
            advertise_routes: self.trimmed("advertise_routes"),
            advertise_exit_node: self.bool_value("advertise_exit_node"),
            extra_args: self.trimmed("extra_args"),
        })
    }
}

/// `~/x` is what a person types; every other tool here takes a real path.
fn expand_tilde(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => match crate::platform::home() {
            Some(home) => home.join(rest).to_string_lossy().into_owned(),
            None => path.to_string(),
        },
        None => path.to_string(),
    }
}

/// What the VPN tab has open on top of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnMode {
    None,
    /// Adding, or editing the profile at this index of its provider's list.
    Form {
        provider: ProviderId,
        edit: Option<usize>,
    },
    DeleteConfirm {
        provider: ProviderId,
        idx: usize,
    },
    /// Cleartext-secret warning shown before the form is saved.
    SecretWarning {
        provider: ProviderId,
        edit: Option<usize>,
    },
}

/// The log pane, which is the same popup on every tab: it shows what
/// controlcenter did about one connection merged with what the process it
/// started printed, and it is the only place a report is exported from.
///
/// There is one of these rather than one per tab, because a log is a log — see
/// [`LogTarget`] for what a pane can be about.
pub struct LogPane {
    pub target: LogTarget,
    /// How many lines back from the newest the view is scrolled. 0 follows the
    /// tail, which is what a log that is still being written wants.
    pub scroll: usize,
    /// On a stack's pane, which container's tile the arrows act on. A stack's
    /// containers are drawn side by side rather than merged into one stream,
    /// because one chatty service would otherwise bury what the others say.
    pub tile: usize,
    /// How far back each tile is scrolled, by container name — each follows
    /// its own tail, so scrolling one back leaves the others live.
    pub tile_scroll: HashMap<String, usize>,
    /// The stack pane a single container was opened out of with `Enter`,
    /// which `Esc` goes back to.
    pub back: Option<Box<LogPane>>,
    /// On a script run's pane, the host or container whose run form `Esc`
    /// goes back to, so the next script is one key away rather than three.
    pub back_to_form: Option<RunSubject>,
}

impl LogPane {
    fn new(target: LogTarget) -> Self {
        Self {
            target,
            scroll: 0,
            tile: 0,
            tile_scroll: HashMap::new(),
            back: None,
            back_to_form: None,
        }
    }
}

/// Whether a key closes a popup that only displays something — a log, the
/// help. `q` closes whatever is focused, `Esc` cancels, and `l` closes the log
/// it opened; nothing here types, so all three can mean "close".
fn closes_view(key: KeyEvent) -> bool {
    matches!(
        key.code,
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('l')
    )
}

/// What the panic button is about to take down, gathered while it asks.
pub struct PanicSummary {
    pub tunnels: usize,
    pub rdp: usize,
    pub ssh: usize,
    /// Shells in containers, in windows of their own.
    pub shells: usize,
    /// Scripts still running.
    pub scripts: usize,
    /// `provider:profile` for every VPN profile currently up.
    pub vpn: Vec<String>,
}

impl PanicSummary {
    pub fn is_empty(&self) -> bool {
        self.tunnels == 0
            && self.rdp == 0
            && self.ssh == 0
            && self.shells == 0
            && self.scripts == 0
            && self.vpn.is_empty()
    }

    /// One line per kind, leaving out the kinds that have nothing up.
    pub fn lines(&self) -> Vec<String> {
        let plural = |n: usize, one: &str| {
            if n == 1 {
                format!("1 {one}")
            } else {
                format!("{n} {one}s")
            }
        };
        let mut out = Vec::new();
        if self.tunnels > 0 {
            out.push(plural(self.tunnels, "tunnel"));
        }
        if self.rdp > 0 {
            out.push(plural(self.rdp, "RDP session"));
        }
        if self.ssh > 0 {
            out.push(plural(self.ssh, "SSH window"));
        }
        if self.shells > 0 {
            out.push(plural(self.shells, "container shell"));
        }
        if self.scripts > 0 {
            out.push(plural(self.scripts, "running script"));
        }
        if !self.vpn.is_empty() {
            out.push(format!("VPN: {}", self.vpn.join(", ")));
        }
        out
    }
}

/// A docker action that removes something, while it asks.
pub struct DockerConfirm {
    pub question: String,
    engine: Engine,
    target: LogTarget,
    what: String,
    args: Vec<String>,
}

/// What quitting would leave behind, while it asks what to do about it.
///
/// Only OpenVPN sessions: a tunnel is an ssh child that goes when the terminal
/// does, an RDP or SSH session is a window the user can see, but an OpenVPN
/// session is a *root* process started through pkexec, and once controlcenter
/// is gone nothing is left that knows how to reach it. Left running it keeps
/// holding the server's slot, and the next attempt at the same profile is
/// thrown off it every couple of minutes by the one still there.
pub struct QuitPrompt {
    /// `profile — state`, one line each.
    pub sessions: Vec<String>,
}

struct ReconnectState {
    next_at: Instant,
    attempts: u32,
}

pub struct App {
    pub tunnels: Vec<Tunnel>,
    pub active: HashMap<String, ActiveTunnel>,
    pub tab: Tab,
    pub rows: Vec<RowItem>,
    pub selected: usize,
    pub form: TunnelForm,
    pub form_mode: FormMode,
    pub show_help: bool,
    /// The keybinding cheat sheet, opened with `k`.
    pub show_keys: bool,
    /// What `x` is about to tear down, while it asks whether to.
    pub panic: Option<PanicSummary>,
    /// What quitting would leave running as root, while it asks whether to.
    pub quit_prompt: Option<QuitPrompt>,
    pub theme: Theme,
    omarchy_watch: theme::OmarchyWatch,
    pub status_msg: Option<(String, bool, Instant)>,
    pub paths: Paths,
    pub app_config: AppConfig,
    pub throughput_history: VecDeque<u64>,
    pub vpn: VpnView,
    /// Profiles controlcenter owns, from `vpn.toml`.
    pub vpn_cfg: VpnConfig,
    pub vpn_form: VpnForm,
    pub vpn_mode: VpnMode,
    /// OpenVPN sessions, owned the same way RDP sessions are.
    pub ovpn_active: HashMap<String, ActiveOvpn>,
    /// What the last sweep of the machine found: every VPN process and tunnel
    /// device, whoever started it. Subtracting the sessions above is what
    /// [`App::foreign_for`] does.
    pub scan: Scan,
    scan_at: Instant,
    /// A sweep is on a thread and has not reported back yet.
    scan_pending: bool,
    /// Processes that have already been sent a `SIGTERM` from here, so a second
    /// attempt on one that ignored it can escalate.
    termed: std::collections::HashSet<u32>,
    ticket_at: Instant,
    pub rdp_conns: Vec<RdpConnection>,
    pub rdp_active: HashMap<String, ActiveRdp>,
    pub rdp_rows: Vec<RowItem>,
    /// Index into `rdp_rows`, not into `rdp_conns`.
    pub rdp_selected: usize,
    pub rdp_form: RdpForm,
    pub rdp_mode: RdpMode,
    pub rdp_installed: bool,
    /// Which client opens an RDP session on this machine.
    pub rdp_client: rdp::Client,
    pub ssh_hosts: Vec<SshHost>,
    pub ssh_rows: Vec<RowItem>,
    /// Index into `ssh_rows`, not into `ssh_hosts`.
    pub ssh_selected: usize,
    pub ssh_form: SshForm,
    pub ssh_mode: SshMode,
    /// Form state to come back to when the password warning is dismissed.
    ssh_return_mode: SshMode,
    /// How a stored SSH password is carried to ssh on this machine.
    pub ssh_password_helper: ssh::PasswordHelper,
    /// Outcome of the last finished interactive session, by host name.
    pub ssh_last: HashMap<String, SessionOutcome>,
    /// Sessions running in windows of their own, by host name. A host can have
    /// several — they are separate windows, nothing stops the user opening two.
    pub ssh_windows: HashMap<String, Vec<ssh::WindowSession>>,
    /// Where a session opens: its own window, or this terminal.
    pub ssh_launcher: ssh::Launch,
    /// The log pane, whichever tab opened it.
    pub log_pane: Option<LogPane>,
    /// Everything controlcenter has done this run, for the log panes and the
    /// reports they export.
    pub journal: Journal,
    /// The file picker, open over whichever form asked for it.
    pub browser: Option<FileBrowser>,
    /// The transfer browser, open over the SSH tab.
    pub transfer: Option<TransferView>,
    /// What each host's sftp sessions have printed, kept per host rather than
    /// with the session so that closing the browser does not take the log of
    /// what it did with it.
    sftp_logs: HashMap<String, Arc<Ring>>,
    sftp_tx: Sender<SftpMsg>,
    sftp_rx: Receiver<SftpMsg>,
    /// Bumped for every session opened, so an answer from one that has already
    /// been closed is dropped rather than drawn over the one that replaced it.
    sftp_gen: u64,
    /// Where the local pane opens: the last directory it was left in, so a
    /// second transfer does not start at the beginning again.
    transfer_local: String,
    /// The list picker, open over whichever form field asked for it. The same
    /// `Ctrl+O` as the file browser, and never both at once.
    pub chooser: Option<(ChooserTarget, Chooser)>,
    /// The Docker tab: every engine, what is on it, and the cursor.
    pub docker: DockerView,
    /// Whether there is a docker CLI here for this machine's engine. A remote
    /// engine runs the one on its host and needs nothing here but ssh.
    pub docker_installed: bool,
    /// Actions on a stack or container still running, by what they are about.
    pub docker_busy: HashMap<LogTarget, String>,
    /// What each action printed, kept per stack or container so the pane on
    /// one is not the narration of every other.
    docker_actions: HashMap<LogTarget, Arc<Ring>>,
    /// Container logs, by the container's target, followed while a pane is
    /// open on the container or its stack.
    docker_logs: HashMap<LogTarget, ContainerLog>,
    /// A `compose down` or `docker rm`, while it asks.
    pub docker_confirm: Option<DockerConfirm>,
    docker_tx: Sender<DockerMsg>,
    docker_rx: Receiver<DockerMsg>,
    /// The form `!` opened, while it is open.
    pub run_form: Option<RunForm>,
    /// The last form submitted for each host or container, so running the
    /// same thing again is `!` and Enter.
    run_memory: HashMap<LogTarget, RunForm>,
    /// Script runs, running and finished, oldest first.
    pub script_runs: Vec<scripts::Run>,
    script_next: u64,
    /// Runs on SSH hosts waiting for the host's chain, by host.
    pending_runs: Vec<(String, scripts::Launch)>,
    /// Script repositories, by name, and when each was last brought up to date.
    pub repo_sync: HashMap<String, RepoSync>,
    /// What git printed doing it. A repository is the program's business, not
    /// any one host's, so this is in the program's pane.
    git_log: Arc<Ring>,
    script_tx: Sender<ScriptMsg>,
    script_rx: Receiver<ScriptMsg>,
    /// Container shells waiting for the main loop to hand them a terminal.
    shell_launch: VecDeque<ShellLaunch>,
    /// Container shells open in windows of their own, by what they are in.
    pub shell_windows: Vec<(LogTarget, ssh::WindowSession)>,
    /// Plan currently being executed, if any.
    pub activation: Option<Activation>,
    /// Tunnel-binding conflict awaiting the user's decision.
    pub conflict: Option<ConflictPrompt>,
    /// A local port the kernel would not give us, and the fix for it.
    pub port_prompt: Option<PortPrompt>,
    /// A VPN login waiting on a browser, or one that has already failed, while
    /// it is in front of the user. Dismissing it leaves the login itself alone;
    /// what the client is still waiting on lives on the client.
    pub sso_prompt: Option<SsoPrompt>,
    pub update_prompt: Option<UpdatePrompt>,
    /// Client commands waiting for the main loop to hand them the terminal.
    handoffs: VecDeque<Handoff>,
    /// Name of the host cleared to run; the main loop owns the terminal and
    /// hands it to ssh.
    /// Sessions waiting for the main loop to open them. A queue, because a
    /// group start asks for several at once.
    ssh_launch: VecDeque<String>,
    vpn_tx: Sender<VpnMsg>,
    vpn_rx: Receiver<VpnMsg>,
    reconnect: HashMap<String, ReconnectState>,
    last_tick: Instant,
    should_quit: bool,
}

impl App {
    pub fn new(
        tunnels: Vec<Tunnel>,
        rdp_conns: Vec<RdpConnection>,
        ssh_hosts: Vec<SshHost>,
        vpn_cfg: VpnConfig,
        paths: Paths,
        app_config: AppConfig,
    ) -> Self {
        let theme = theme::by_name(&app_config.ui.theme);
        let app_config_terminal = app_config.ssh.terminal.clone();
        let rdp_client = rdp::resolve_client(&app_config.rdp.client);
        let (vpn_tx, vpn_rx) = channel();
        let (sftp_tx, sftp_rx) = channel();
        let (docker_tx, docker_rx) = channel();
        let (script_tx, script_rx) = channel();
        let vpn_view = VpnView::new();
        let empty_ctx = FormContext {
            tunnels: &tunnels,
            vpn: &vpn_view,
        };
        let ssh_form = SshForm::empty(empty_ctx);
        let rdp_form = RdpForm::empty(empty_ctx);
        let tunnel_form = TunnelForm::empty(empty_ctx);
        let mut app = Self {
            tunnels,
            active: HashMap::new(),
            tab: Tab::Dashboard,
            rows: Vec::new(),
            selected: 0,
            form: tunnel_form,
            form_mode: FormMode::None,
            show_help: false,
            show_keys: false,
            panic: None,
            quit_prompt: None,
            theme,
            omarchy_watch: theme::OmarchyWatch::default(),
            status_msg: None,
            paths,
            app_config,
            throughput_history: VecDeque::with_capacity(THROUGHPUT_HISTORY),
            vpn: vpn_view,
            vpn_cfg,
            vpn_form: VpnForm::empty(ProviderId::Wireguard),
            vpn_mode: VpnMode::None,
            ovpn_active: HashMap::new(),
            scan: Scan::default(),
            // Far enough in the past that the first tick sweeps.
            scan_at: Instant::now() - Duration::from_secs(SCAN_SECS * 2),
            scan_pending: false,
            termed: std::collections::HashSet::new(),
            ticket_at: Instant::now(),
            rdp_conns,
            rdp_active: HashMap::new(),
            rdp_rows: Vec::new(),
            rdp_selected: 0,
            rdp_form,
            rdp_mode: RdpMode::None,
            rdp_installed: rdp::installed(rdp_client),
            rdp_client,
            ssh_hosts,
            ssh_rows: Vec::new(),
            ssh_selected: 0,
            ssh_form,
            ssh_mode: SshMode::None,
            ssh_return_mode: SshMode::None,
            ssh_password_helper: ssh::password_helper(),
            ssh_last: HashMap::new(),
            ssh_windows: HashMap::new(),
            ssh_launcher: ssh::resolve_launch(&app_config_terminal),
            log_pane: None,
            journal: Journal::default(),
            browser: None,
            transfer: None,
            sftp_logs: HashMap::new(),
            sftp_tx,
            sftp_rx,
            sftp_gen: 0,
            transfer_local: String::new(),
            chooser: None,
            docker: DockerView::new(),
            docker_installed: docker::installed(),
            docker_busy: HashMap::new(),
            docker_actions: HashMap::new(),
            docker_logs: HashMap::new(),
            docker_confirm: None,
            docker_tx,
            docker_rx,
            run_form: None,
            run_memory: HashMap::new(),
            script_runs: Vec::new(),
            script_next: 0,
            pending_runs: Vec::new(),
            repo_sync: HashMap::new(),
            git_log: Arc::new(Ring::new("git")),
            script_tx,
            script_rx,
            shell_launch: VecDeque::new(),
            shell_windows: Vec::new(),
            activation: None,
            conflict: None,
            port_prompt: None,
            sso_prompt: None,
            update_prompt: None,
            handoffs: VecDeque::new(),
            ssh_launch: VecDeque::new(),
            vpn_tx,
            vpn_rx,
            reconnect: HashMap::new(),
            last_tick: Instant::now(),
            should_quit: false,
        };
        app.rebuild_rows();
        app.rebuild_ssh_rows();
        app.rebuild_rdp_rows();
        app.sync_docker_engines();
        for id in ProviderId::ALL {
            app.refresh_provider(id);
            if app.vpn.get(id).installed {
                vpn::check_version(id, app.vpn_tx.clone());
            }
        }
        app
    }

    pub fn run(mut self, terminal: &mut Tui) -> Result<()> {
        let tick_rate = Duration::from_millis(1000);
        loop {
            terminal.draw(|f| ui::render(f, &self))?;

            let mut timeout = tick_rate
                .checked_sub(self.last_tick.elapsed())
                .unwrap_or(Duration::ZERO);
            // A listing comes back on a thread, and a browser that sat on it
            // until the next tick would answer a keystroke a second late. The
            // shorter wait costs a redraw of a popup that is already open.
            if self.transfer.is_some() {
                timeout = timeout.min(Duration::from_millis(100));
            }
            // The same for a script that is still printing: its pane should
            // read like a terminal, not like a page that refreshes.
            if self.script_runs.iter().any(scripts::Run::running) {
                timeout = timeout.min(Duration::from_millis(200));
            }
            if event::poll(timeout)? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        self.on_key(key);
                    }
                }
            }
            self.drain_sftp();
            self.poll_transfer();
            self.drain_scripts();
            if self.last_tick.elapsed() >= tick_rate {
                self.on_tick();
                self.last_tick = Instant::now();
            }
            // An interactive ssh session needs the terminal to itself.
            // A group start queues several; inline sessions then run one
            // after the other, windowed ones all open at once.
            while let Some(name) = self.ssh_launch.pop_front() {
                self.run_ssh_session(terminal, &name)?;
                self.last_tick = Instant::now();
            }
            while let Some(handoff) = self.handoffs.pop_front() {
                self.run_handoff(terminal, handoff)?;
                self.last_tick = Instant::now();
            }
            while let Some(shell) = self.shell_launch.pop_front() {
                self.run_shell(terminal, shell)?;
                self.last_tick = Instant::now();
            }
            if self.should_quit {
                break;
            }
        }
        // A transfer session is a child of ours like any other: it goes when
        // the program does, rather than being left holding a connection.
        self.close_transfer();
        // A script is a child of ours too, and on a host an ssh connection.
        for run in self.script_runs.iter().filter(|r| r.running()) {
            run.stop();
        }
        // A follow is a child of ours, and on a remote engine an ssh
        // connection: it goes with the program. The containers stay.
        for log in self.docker_logs.values_mut() {
            log.stop();
        }
        for (_, mut t) in self.active.drain() {
            t.stop();
        }
        // A login still waiting on a browser would come back to nothing: there
        // would be no controlcenter left to hold what it brought up.
        for id in ProviderId::ALL {
            self.cancel_login(id, "controlcenter is exiting");
        }
        // RDP sessions are user-facing windows; leave them running on quit.
        Ok(())
    }

    /// Sorted names of active tunnels, as listed on the Dashboard.
    pub fn active_tunnel_names(&self) -> Vec<&String> {
        let mut names: Vec<&String> = self.active.keys().collect();
        names.sort();
        names
    }

    /// Sorted names of RDP sessions (running or recently exited).
    pub fn rdp_session_names(&self) -> Vec<&String> {
        let mut names: Vec<&String> = self.rdp_active.keys().collect();
        names.sort();
        names
    }

    /// Lists the forms use to populate their requirement pickers.
    fn form_ctx(&self) -> FormContext<'_> {
        FormContext {
            tunnels: &self.tunnels,
            vpn: &self.vpn,
        }
    }

    pub fn rebuild_rows(&mut self) {
        self.rows = build_rows(&self.tunnels, |t| &t.group);
        if self.selected >= self.rows.len() {
            self.selected = self.rows.len().saturating_sub(1);
        }
    }

    pub fn rebuild_ssh_rows(&mut self) {
        self.ssh_rows = build_rows(&self.ssh_hosts, |h| &h.group);
        if self.ssh_selected >= self.ssh_rows.len() {
            self.ssh_selected = self.ssh_rows.len().saturating_sub(1);
        }
    }

    pub fn rebuild_rdp_rows(&mut self) {
        self.rdp_rows = build_rows(&self.rdp_conns, |c| &c.group);
        if self.rdp_selected >= self.rdp_rows.len() {
            self.rdp_selected = self.rdp_rows.len().saturating_sub(1);
        }
    }

    pub fn group_members(&self, group: &str) -> Vec<usize> {
        members_of(&self.tunnels, |t| &t.group, group)
    }

    pub fn ssh_group_members(&self, group: &str) -> Vec<usize> {
        members_of(&self.ssh_hosts, |h| &h.group, group)
    }

    pub fn rdp_group_members(&self, group: &str) -> Vec<usize> {
        members_of(&self.rdp_conns, |c| &c.group, group)
    }

    /// The ssh host under the cursor, or `None` on a group header.
    pub fn selected_ssh_host(&self) -> Option<usize> {
        match self.ssh_rows.get(self.ssh_selected) {
            Some(RowItem::Item(i)) => Some(*i),
            _ => None,
        }
    }

    /// The rdp connection under the cursor, or `None` on a group header.
    pub fn selected_rdp_conn(&self) -> Option<usize> {
        match self.rdp_rows.get(self.rdp_selected) {
            Some(RowItem::Item(i)) => Some(*i),
            _ => None,
        }
    }

    fn flash(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_msg = Some((msg.into(), is_error, Instant::now()));
    }

    // -----------------------------------------------------------------------
    // Log panes
    //
    // One pane, opened from every tab with `l` and exported with `s`. What it
    // shows is what controlcenter did about a connection merged with what the
    // process it started printed — the two halves of any answer to "why did
    // that not come up".
    // -----------------------------------------------------------------------

    /// Record something in the log of the connection it is about, without
    /// saying it in the status bar. The mechanics go here — a command line, an
    /// exit code — while what the user has to read now goes through
    /// [`Self::report`].
    fn note(&mut self, target: LogTarget, msg: impl Into<String>) {
        self.journal.note(target, msg);
    }

    /// Say it in the status bar *and* keep it in the log of what it is about,
    /// so it outlives the few seconds a flash lasts.
    fn report(&mut self, target: LogTarget, msg: impl Into<String>, is_error: bool) {
        let msg = msg.into();
        if is_error {
            self.journal.fail(target, msg.clone());
        } else {
            self.journal.note(target, msg.clone());
        }
        self.flash(msg, is_error);
    }

    /// The line buffers a pane on `target` shows. An SSH host has one only
    /// once files have been moved to or from it: an interactive session runs
    /// in a terminal window of its own and its output stays there, while an
    /// sftp session is a child process of ours like any other.
    fn rings_for(&self, target: &LogTarget) -> Vec<&Ring> {
        let mut rings: Vec<&Ring> = Vec::new();
        for (name, a) in &self.active {
            if target.covers(&LogTarget::Tunnel(name.clone())) {
                rings.push(&a.stderr_log);
            }
        }
        for (name, a) in &self.rdp_active {
            if target.covers(&LogTarget::Rdp(name.clone())) {
                rings.push(&a.log);
            }
        }
        for (name, a) in &self.ovpn_active {
            if target.covers(&LogTarget::Vpn(ProviderId::Openvpn, name.clone())) {
                rings.push(&a.log);
            }
        }
        for (name, ring) in &self.sftp_logs {
            if target.covers(&LogTarget::Ssh(name.clone())) {
                rings.push(ring);
            }
        }
        // What a client printed itself, as opposed to what one of its sessions
        // did: netbird's `up` carries the login exchange, and a pane on any of
        // its profiles is where that belongs.
        for st in &self.vpn.providers {
            if target.covers(&LogTarget::vpn(st.id)) {
                rings.push(&st.log);
            }
        }
        for (about, ring) in &self.docker_actions {
            if target.covers(about) {
                rings.push(ring);
            }
        }
        for run in &self.script_runs {
            if target.covers(&run.target) {
                rings.push(&run.ring);
            }
        }
        if *target == LogTarget::Program {
            rings.push(&self.git_log);
        }
        rings
    }

    /// The container logs a pane shows, each with the name to tag its lines
    /// with — or none, on a pane about that one container.
    ///
    /// Not through [`Self::rings_for`], because what a container printed is not
    /// something done *to* it: a container pane shows its own, a stack pane
    /// shows every one of its containers tagged so they can be told apart, and
    /// an engine or the whole program shows none, because a log of everything
    /// every container ever said would bury what the program did.
    fn docker_rings_for(&self, target: &LogTarget) -> Vec<(&Ring, Option<String>)> {
        let LogTarget::Docker {
            engine,
            stack,
            container,
        } = target
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (about, log) in &self.docker_logs {
            let LogTarget::Docker {
                engine: e,
                stack: s,
                container: c,
            } = about
            else {
                continue;
            };
            if e != engine {
                continue;
            }
            if !container.is_empty() {
                if c == container && s == stack {
                    out.push((&*log.ring, None));
                }
            } else if !stack.is_empty() && s == stack {
                let label = self
                    .docker
                    .get(&Engine::from_key(e))
                    .and_then(|st| st.containers.iter().find(|x| &x.name == c))
                    .map(|x| x.label().to_string())
                    .unwrap_or_else(|| c.clone());
                out.push((&*log.ring, Some(label)));
            }
        }
        out
    }

    /// What a pane shows, oldest first.
    pub fn log_lines(&self, target: &LogTarget) -> Vec<Entry> {
        let mut lines = self.journal.entries_for(target);
        for ring in self.rings_for(target) {
            lines.extend(ring.all());
        }
        for (ring, tag) in self.docker_rings_for(target) {
            match tag {
                None => lines.extend(ring.all()),
                Some(tag) => lines.extend(ring.all().into_iter().map(|mut e| {
                    e.text = format!("{tag} │ {}", e.text);
                    e
                })),
            }
        }
        lines.sort_by_key(|e| e.at);
        lines
    }

    /// What `l` and `s` act on with a tab in front: the connection under the
    /// cursor, or the whole program on the Dashboard, which watches everything
    /// and owns nothing.
    fn selection_target(&self) -> Result<LogTarget, String> {
        let entry = |what: &str| Err(format!("a group has no log of its own — pick {what}"));
        match self.tab {
            Tab::Dashboard => Ok(LogTarget::Program),
            Tab::Vpn => {
                let id = self.vpn.current_id();
                Ok(match self.vpn.current().selected_profile() {
                    Some(p) => LogTarget::Vpn(id, p.name.clone()),
                    None => LogTarget::vpn(id),
                })
            }
            Tab::Tunnels => match self.rows.get(self.selected) {
                Some(RowItem::Item(i)) => Ok(LogTarget::Tunnel(self.tunnels[*i].name.clone())),
                Some(RowItem::Group(_)) => entry("a tunnel"),
                None => Err("no tunnel is configured yet".into()),
            },
            Tab::Ssh => match self.selected_ssh_host() {
                Some(i) => Ok(LogTarget::Ssh(self.ssh_hosts[i].name.clone())),
                None if self.ssh_rows.is_empty() => Err("no ssh host is configured yet".into()),
                None => entry("a host"),
            },
            Tab::Docker => Ok(self.docker.selection_target()),
            Tab::Rdp => match self.selected_rdp_conn() {
                Some(i) => Ok(LogTarget::Rdp(self.rdp_conns[i].name.clone())),
                None if self.rdp_rows.is_empty() => {
                    Err("no rdp connection is configured yet".into())
                }
                None => entry("a connection"),
            },
        }
    }

    /// `l` on any tab.
    fn open_log(&mut self) {
        match self.selection_target() {
            Ok(target) => {
                self.log_pane = Some(LogPane::new(target));
                self.docker_follow(true);
            }
            Err(why) => self.flash(why, true),
        }
    }

    /// The pane is modal and means the same thing wherever it was opened, so
    /// its keys are handled here rather than by the tab underneath it.
    fn on_log_key(&mut self, key: KeyEvent) {
        let Some(pane) = &self.log_pane else {
            return;
        };
        let tiles = self.log_tiles(&pane.target);
        if !tiles.is_empty() {
            self.on_tiles_key(key, &tiles);
            return;
        }
        // A container opened out of its stack goes back there, rather than
        // closing the pane the user came through.
        // A script run goes back to the form it was started from.
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) && pane.back_to_form.is_some() {
            let subject = self.log_pane.take().and_then(|p| p.back_to_form);
            if let Some(subject) = subject {
                self.open_run_form(subject);
            }
            return;
        }
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) && pane.back.is_some() {
            self.log_pane = self.log_pane.take().and_then(|p| p.back).map(|b| *b);
            self.docker_follow(true);
            return;
        }
        let last = self.log_lines(&pane.target).len().saturating_sub(1);
        let scroll_by = |app: &mut Self, delta: isize| {
            if let Some(p) = &mut app.log_pane {
                p.scroll = p.scroll.saturating_add_signed(delta).min(last);
            }
        };
        match key.code {
            KeyCode::Enter => self.stop_run_in_pane(),
            KeyCode::Char('c') => self.clear_log(),
            KeyCode::Char('s') => self.export_log(),
            KeyCode::Up => scroll_by(self, 1),
            KeyCode::Down => scroll_by(self, -1),
            KeyCode::PageUp => scroll_by(self, 10),
            KeyCode::PageDown => scroll_by(self, -10),
            _ if closes_view(key) => self.log_pane = None,
            _ => {}
        }
    }

    /// The keys of a stack's tiled pane: the arrows choose a tile and scroll
    /// it, `Enter` opens that one container out on its own.
    fn on_tiles_key(&mut self, key: KeyEvent, tiles: &[docker::Container]) {
        let Some(LogTarget::Docker { engine, .. }) = self.log_pane.as_ref().map(|p| p.target.clone())
        else {
            return;
        };
        let engine = Engine::from_key(&engine);
        let n = tiles.len();
        let at = self.log_pane.as_ref().map_or(0, |p| p.tile.min(n - 1));
        let current = &tiles[at];
        let last = self.tile_lines(&engine, current).len().saturating_sub(1);
        let scroll = |app: &mut Self, delta: isize| {
            if let Some(p) = &mut app.log_pane {
                let s = p.tile_scroll.entry(current.name.clone()).or_default();
                *s = s.saturating_add_signed(delta).min(last);
            }
        };
        match key.code {
            KeyCode::Left => {
                if let Some(p) = &mut self.log_pane {
                    p.tile = (at + n - 1) % n;
                }
            }
            KeyCode::Right => {
                if let Some(p) = &mut self.log_pane {
                    p.tile = (at + 1) % n;
                }
            }
            KeyCode::Up => scroll(self, 1),
            KeyCode::Down => scroll(self, -1),
            KeyCode::PageUp => scroll(self, 10),
            KeyCode::PageDown => scroll(self, -10),
            KeyCode::Enter => {
                let stack = self.log_pane.take().map(Box::new);
                let mut pane = LogPane::new(current.target(&engine));
                pane.back = stack;
                self.log_pane = Some(pane);
                self.docker_follow(true);
            }
            KeyCode::Char('c') => self.clear_log(),
            KeyCode::Char('s') => self.export_log(),
            _ if closes_view(key) => self.log_pane = None,
            _ => {}
        }
    }

    /// The containers a pane shows as tiles: those of a stack, and none for
    /// anything else — a single container, an engine, or no docker at all.
    pub fn log_tiles(&self, target: &LogTarget) -> Vec<docker::Container> {
        match target {
            LogTarget::Docker {
                stack, container, ..
            } if !stack.is_empty() && container.is_empty() => self.docker_strip(target),
            _ => Vec::new(),
        }
    }

    /// One tile: what the container printed, and what was done to that
    /// container alone. What was done to the whole stack is drawn once,
    /// under the tiles, rather than repeated in every one of them.
    pub fn tile_lines(&self, engine: &Engine, c: &docker::Container) -> Vec<Entry> {
        let about = c.target(engine);
        let mut lines: Vec<Entry> = self
            .journal
            .all()
            .iter()
            .filter(|(t, _)| t.subject() == &about)
            .map(|(_, e)| e.clone())
            .collect();
        if let Some(log) = self.docker_logs.get(&about) {
            lines.extend(log.ring.all());
        }
        if let Some(ring) = self.docker_actions.get(&about) {
            lines.extend(ring.all());
        }
        for run in self.script_runs.iter().filter(|r| r.target.subject() == &about) {
            lines.extend(run.ring.all());
        }
        lines.sort_by_key(|e| e.at);
        lines
    }

    /// What a stack's tiled pane shows under the tiles: everything done to
    /// the stack and its engine, and nothing any one container said.
    pub fn stack_own_lines(&self, target: &LogTarget) -> Vec<Entry> {
        let container_level = |t: &LogTarget| {
            matches!(t.subject(), LogTarget::Docker { container, .. } if !container.is_empty())
        };
        let mut lines: Vec<Entry> = self
            .journal
            .all()
            .iter()
            .filter(|(t, _)| target.covers(t) && !container_level(t))
            .map(|(_, e)| e.clone())
            .collect();
        for (about, ring) in &self.docker_actions {
            if target.covers(about) && !container_level(about) {
                lines.extend(ring.all());
            }
        }
        lines.sort_by_key(|e| e.at);
        lines
    }

    /// `c` in the pane: throw away what is in it, on both sides of the merge.
    fn clear_log(&mut self) {
        let Some(target) = self.log_pane.as_ref().map(|p| p.target.clone()) else {
            return;
        };
        for ring in self.rings_for(&target) {
            ring.clear();
        }
        for (ring, _) in self.docker_rings_for(&target) {
            ring.clear();
        }
        self.journal.clear_for(&target);
        if let Some(pane) = &mut self.log_pane {
            pane.scroll = 0;
        }
    }

    /// `s`: write the report out and say where it went. It is deliberately far
    /// more than the pane shows — the whole configuration, every command line
    /// and everything controlcenter did — because the file is read somewhere
    /// else, by someone or something without the program in front of them.
    fn export_log(&mut self) {
        let target = match self.log_pane.as_ref().map(|p| p.target.clone()) {
            Some(t) => t,
            None => match self.selection_target() {
                Ok(t) => t,
                Err(why) => {
                    self.flash(why, true);
                    return;
                }
            },
        };
        // Every file of one export shares a name, so the report can link to
        // the logs written beside it.
        let stem = report::file_stem(&target, std::time::SystemTime::now());
        let written = report::build(self, &target, &stem);
        match report::write(&self.paths.reports_dir, &stem, &written) {
            Ok(path) => self.report(
                target,
                format!("report written to {}", path.display()),
                false,
            ),
            Err(e) => self.report(target, format!("report failed: {e}"), true),
        }
    }

    fn on_key(&mut self, key: KeyEvent) {
        // The help and keybind overlays only display: any key closes them, and
        // the key for the other one swaps straight over to it.
        if self.show_help || self.show_keys {
            match key.code {
                KeyCode::Char('?') => {
                    self.show_help = true;
                    self.show_keys = false;
                }
                KeyCode::Char('k') => {
                    self.show_help = false;
                    self.show_keys = true;
                }
                _ => {
                    self.show_help = false;
                    self.show_keys = false;
                }
            }
            return;
        }
        // The quit prompt is modal over everything: nothing else can matter
        // while the question is whether the program is still going to be here.
        if self.quit_prompt.is_some() {
            match key.code {
                KeyCode::Char('s') | KeyCode::Char('S') | KeyCode::Enter => {
                    self.quit_prompt = None;
                    self.stop_all_openvpn();
                    self.should_quit = true;
                }
                KeyCode::Char('k') | KeyCode::Char('K') => {
                    self.quit_prompt = None;
                    self.leave_openvpn_running();
                    self.should_quit = true;
                }
                _ => self.quit_prompt = None,
            }
            return;
        }
        // The panic prompt is modal over everything: it holds a global teardown.
        if self.panic.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.disconnect_everything()
                }
                _ => self.panic = None,
            }
            return;
        }
        // The conflict prompt is modal over everything: it holds a tunnel start.
        if self.conflict.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.resolve_conflict(true)
                }
                _ => self.resolve_conflict(false),
            }
            return;
        }
        // A login prompt holds a connect the same way: the client is waiting on
        // the browser, and nothing else on screen can answer for it.
        if self.sso_prompt.is_some() {
            self.on_sso_key(key);
            return;
        }
        // Holds nothing up, so it comes after the prompts that do.
        if self.update_prompt.is_some() {
            self.on_update_key(key);
            return;
        }
        // A refused port resumes nothing when it is dismissed — it explains a
        // start that has already failed — so it is answered after the prompts
        // that are still holding something up, which is also the order they are
        // drawn in. Modal all the same: the key that closes it must not also act
        // on the list underneath.
        if self.port_prompt.is_some() {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc | KeyCode::Enter => self.port_prompt = None,
                _ => {}
            }
            return;
        }
        // The pickers sit on top of the form that opened them.
        if self.browser.is_some() {
            self.on_browser_key(key);
            return;
        }
        if self.chooser.is_some() {
            self.on_chooser_key(key);
            return;
        }
        // The transfer browser is modal over the tab that opened it: its two
        // panes take text, so every letter belongs to them.
        if self.transfer.is_some() {
            self.on_transfer_key(key);
            return;
        }
        // The log pane is one popup for the whole program, so it is handled
        // before anything that belongs to a single tab.
        if self.log_pane.is_some() {
            self.on_log_key(key);
            return;
        }
        // Takes text, so every letter is the form's; only Esc closes it.
        if self.run_form.is_some() {
            self.on_run_form_key(key);
            return;
        }
        match self.form_mode.clone() {
            FormMode::Add | FormMode::Edit(_) => {
                self.on_form_key(key);
                return;
            }
            FormMode::DeleteConfirm(idx) => {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.delete_tunnel(idx);
                        self.form_mode = FormMode::None;
                    }
                    _ => self.form_mode = FormMode::None,
                }
                return;
            }
            FormMode::None => {}
        }
        if self.rdp_mode != RdpMode::None {
            self.on_rdp_modal_key(key);
            return;
        }
        if self.ssh_mode != SshMode::None {
            self.on_ssh_modal_key(key);
            return;
        }
        if self.vpn_mode != VpnMode::None {
            self.on_vpn_modal_key(key);
            return;
        }
        if let Some(confirm) = self.docker_confirm.take() {
            if matches!(
                key.code,
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter
            ) {
                self.docker_action(confirm.engine, confirm.target, confirm.what, confirm.args);
            }
            return;
        }

        // Nothing is open, so this is the base application: the keys that mean
        // the same thing everywhere are handled here, and only what is left
        // reaches the tab under the cursor.
        match key.code {
            // No popup left to close, so q closes the application itself —
            // once it has settled what happens to anything running as root.
            KeyCode::Char('q') => self.request_quit(),
            KeyCode::Esc => {}
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('k') => self.show_keys = true,
            // Exporting is the same act everywhere: write down what happened
            // to whatever is selected, in full.
            KeyCode::Char('s') => self.export_log(),
            KeyCode::Char('t') => {
                self.theme = theme::next(self.theme.name);
                self.app_config.ui.theme = self.theme.name.to_string();
                let _ = config::save_app_config(&self.paths.config_file, &self.app_config);
            }
            // The panic button, and the one key that works the same on any tab
            // because what it acts on is everything rather than a selection.
            KeyCode::Char('x') => self.arm_panic(),
            KeyCode::Char('1') => self.tab = Tab::Dashboard,
            KeyCode::Char('2') => self.tab = Tab::Vpn,
            KeyCode::Char('3') => self.tab = Tab::Tunnels,
            KeyCode::Char('4') => self.tab = Tab::Ssh,
            KeyCode::Char('5') => self.tab = Tab::Rdp,
            KeyCode::Char('6') => self.tab = Tab::Docker,
            KeyCode::Tab => self.tab = self.tab.next(),
            KeyCode::BackTab => self.tab = self.tab.prev(),
            _ => match self.tab {
                Tab::Dashboard => self.on_dashboard_key(key),
                Tab::Vpn => self.on_vpn_key(key),
                Tab::Tunnels => self.on_tunnels_key(key),
                Tab::Ssh => self.on_ssh_key(key),
                Tab::Rdp => self.on_rdp_key(key),
                Tab::Docker => self.on_docker_key(key),
            },
        }
    }

    // -----------------------------------------------------------------------
    // The panic button
    // -----------------------------------------------------------------------

    /// Everything `x` would take down.
    fn panic_summary(&self) -> PanicSummary {
        let vpn: Vec<String> = self
            .vpn
            .providers
            .iter()
            .flat_map(|st| {
                st.profiles
                    .iter()
                    .filter(|p| p.active)
                    .map(|p| {
                        let name = format!("{}:{}", st.id.slug(), p.name);
                        if p.is_stored() {
                            name
                        } else {
                            format!("{name} (not started here)")
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        PanicSummary {
            tunnels: self.active.len(),
            rdp: self
                .rdp_active
                .values()
                .filter(|a| a.status == RdpStatus::Running)
                .count(),
            ssh: self.ssh_windows.values().map(Vec::len).sum(),
            shells: self.shell_windows.len(),
            scripts: self.script_runs.iter().filter(|r| r.running()).count(),
            vpn,
        }
    }

    /// `x` on any tab: work out what is up, then ask before pulling the plug.
    fn arm_panic(&mut self) {
        let summary = self.panic_summary();
        if summary.is_empty() {
            self.flash("nothing is connected", false);
            return;
        }
        self.panic = Some(summary);
    }

    /// Take down everything, in the order that leaves nothing reaching for a
    /// link that has already gone: the connections that ride on a VPN first,
    /// the VPNs last.
    fn disconnect_everything(&mut self) {
        let summary = match self.panic.take() {
            Some(s) => s,
            None => return,
        };
        // A plan half-way through would otherwise carry on bringing things back
        // up behind the teardown, and auto-reconnect would do the same.
        self.activation = None;
        self.conflict = None;
        self.reconnect.clear();
        self.note(
            LogTarget::Program,
            format!("panic: taking down {}", summary.lines().join(", ")),
        );

        for name in self.active.keys().cloned().collect::<Vec<_>>() {
            self.stop_tunnel(&name);
        }
        for name in self.rdp_active.keys().cloned().collect::<Vec<_>>() {
            if let Some(mut a) = self.rdp_active.remove(&name) {
                a.stop();
            }
        }
        for sessions in self.ssh_windows.values_mut() {
            for session in sessions.iter_mut() {
                session.kill();
            }
        }
        self.ssh_windows.clear();
        for (_, session) in self.shell_windows.iter_mut() {
            session.kill();
        }
        self.shell_windows.clear();
        self.pending_runs.clear();
        for run in self.script_runs.iter().filter(|r| r.running()) {
            run.stop();
        }
        for id in ProviderId::ALL {
            // Before the client is told to go down, so a login cannot land after
            // it and put the tunnel back up.
            self.cancel_login(id, "the panic button");
            self.vpn_disconnect_all(id);
        }
        self.report(
            LogTarget::Program,
            format!("disconnected everything: {}", summary.lines().join(", ")),
            false,
        );
    }

    /// Take down whatever of this client is up. WireGuard and OpenVPN can hold
    /// several profiles at once, so each one gets its own call.
    ///
    /// Connections controlcenter is not holding go too. The panic button means
    /// "nothing is left up", and an orphan is exactly the thing most likely to
    /// still be there afterwards holding the link open.
    fn vpn_disconnect_all(&mut self, id: ProviderId) {
        let foreign: Vec<Foreign> = self
            .vpn
            .get(id)
            .foreign()
            .filter_map(|p| p.foreign.clone())
            .collect();
        for target in foreign {
            self.spawn_foreign_stop(id, target);
        }
        if !self.vpn.get(id).installed {
            return;
        }
        let active: Vec<String> = self
            .vpn
            .get(id)
            .stored()
            .filter(|p| p.active)
            .map(|p| p.name.clone())
            .collect();
        if active.is_empty() {
            return;
        }
        if id == ProviderId::Openvpn {
            for name in active {
                self.stop_openvpn(&name);
            }
            return;
        }
        for name in active {
            self.vpn_start(id, "disconnecting".into(), Some(&name), false);
        }
    }

    // -----------------------------------------------------------------------
    // Dashboard
    // -----------------------------------------------------------------------

    /// The dashboard only watches. The keys that need something selected say
    /// where to go instead of doing nothing, so the map stays honest.
    fn on_dashboard_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('r') => {
                for id in ProviderId::ALL {
                    self.vpn.get_mut(id).error = None;
                    self.refresh_provider(id);
                }
                self.refresh_scan();
                self.flash("refreshing every VPN client", false);
            }
            KeyCode::Char('c') => self.clear_finished_everywhere(),
            KeyCode::Up | KeyCode::Down
                if key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                self.flash(
                    "the dashboard only watches — reorder a list on its own tab",
                    false,
                )
            }
            // The dashboard watches everything, so its log is everything.
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('f') => self.flash(
                "files move over SSH — pick the host on the SSH tab",
                false,
            ),
            KeyCode::Char('!') => self.flash(
                "scripts run on an SSH host or in a container — pick one on the SSH or Docker tab",
                false,
            ),
            KeyCode::Enter
            | KeyCode::Char(' ')
            | KeyCode::Char('a')
            | KeyCode::Char('e')
            | KeyCode::Char('d')
            | KeyCode::Char('p') => self.flash(
                "the dashboard only watches — act on the VPN, Tunnels, SSH, RDP or Docker tab",
                false,
            ),
            _ => {}
        }
    }

    /// `c` on the dashboard: drop every entry that has already finished, on
    /// every tab at once.
    fn clear_finished_everywhere(&mut self) {
        let mut cleared = 0usize;
        for name in self
            .active
            .iter()
            .filter(|(_, a)| a.status == Status::Failed)
            .map(|(n, _)| n.clone())
            .collect::<Vec<_>>()
        {
            self.stop_tunnel(&name);
            cleared += 1;
        }
        for name in self
            .rdp_active
            .iter()
            .filter(|(_, a)| matches!(a.status, RdpStatus::Exited(_)))
            .map(|(n, _)| n.clone())
            .collect::<Vec<_>>()
        {
            self.rdp_active.remove(&name);
            cleared += 1;
        }
        for name in self
            .ovpn_active
            .iter()
            .filter(|(_, a)| matches!(a.status, OvpnStatus::Exited(_)))
            .map(|(n, _)| n.clone())
            .collect::<Vec<_>>()
        {
            self.ovpn_active.remove(&name);
            cleared += 1;
        }
        cleared += self.ssh_last.len();
        self.ssh_last.clear();
        for id in ProviderId::ALL {
            self.vpn.get_mut(id).error = None;
        }
        if cleared == 0 {
            self.flash("nothing finished to clear", false);
        } else {
            self.flash(format!("cleared {cleared} finished entries"), false);
        }
    }

    fn on_tunnels_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_tunnel(Move::Up)
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_tunnel(Move::Down)
            }
            KeyCode::Down if !self.rows.is_empty() => {
                self.selected = (self.selected + 1) % self.rows.len();
            }
            KeyCode::Up if !self.rows.is_empty() => {
                self.selected = (self.selected + self.rows.len() - 1) % self.rows.len();
            }
            KeyCode::PageUp => {
                self.selected = page_to(self.selected, self.rows.len(), Move::Up);
            }
            KeyCode::PageDown => {
                self.selected = page_to(self.selected, self.rows.len(), Move::Down);
            }
            KeyCode::Enter | KeyCode::Char(' ') => self.toggle_selected(),
            KeyCode::Char('a') => {
                let form = TunnelForm::empty(self.form_ctx());
                self.form = form;
                // Pre-fill the group when a group row or grouped tunnel is selected.
                match self.rows.get(self.selected) {
                    Some(RowItem::Group(g)) => self.form.group = g.clone(),
                    Some(RowItem::Item(i)) => {
                        self.form.group = self.tunnels[*i].group.clone()
                    }
                    None => {}
                }
                self.form_mode = FormMode::Add;
            }
            KeyCode::Char('e') => {
                if let Some(RowItem::Item(i)) = self.rows.get(self.selected) {
                    let form = TunnelForm::from_tunnel(&self.tunnels[*i], self.form_ctx());
                    self.form = form;
                    self.form_mode = FormMode::Edit(*i);
                }
            }
            KeyCode::Char('d') => {
                if let Some(RowItem::Item(i)) = self.rows.get(self.selected) {
                    self.form_mode = FormMode::DeleteConfirm(*i);
                }
            }
            KeyCode::Char('r') => self.restart_selected_tunnels(),
            KeyCode::Char('p') => self.flash(
                "tunnels authenticate with a key or an agent — no password is stored",
                false,
            ),
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('f') => self.flash(
                "a tunnel carries the connection, not the files — transfer on the SSH tab",
                false,
            ),
            KeyCode::Char('!') => self.flash(
                "a tunnel runs nothing itself — run a script on its host on the SSH tab",
                false,
            ),
            KeyCode::Char('c') => self.clear_finished_tunnels(),
            _ => {}
        }
    }

    /// Ctrl+↑/Ctrl+↓ on the Tunnels tab: move what is under the cursor one place
    /// and write the list out. The order of the file is the order of the list,
    /// so a reorder is a config change like any other.
    fn move_selected_tunnel(&mut self, dir: Move) {
        let Some(row) = self.rows.get(self.selected).cloned() else {
            return;
        };
        match reorder(&mut self.tunnels, |t| &t.group, &row, dir) {
            Some(moved) => {
                self.rebuild_rows();
                if let Some(at) = self.rows.iter().position(|r| *r == moved) {
                    self.selected = at;
                }
                self.save_tunnels();
            }
            None => self.flash(reorder_edge_note(&row, dir), false),
        }
    }

    /// `r` on the Tunnels tab: stop and start again what is under the cursor —
    /// every running member when it is a group header.
    fn restart_selected_tunnels(&mut self) {
        let targets: Vec<usize> = match self.rows.get(self.selected).cloned() {
            Some(RowItem::Item(i)) => vec![i],
            Some(RowItem::Group(g)) => self.group_members(&g),
            None => return,
        };
        let running: Vec<usize> = targets
            .into_iter()
            .filter(|i| self.active.contains_key(&self.tunnels[*i].name))
            .collect();
        if running.is_empty() {
            self.flash("nothing running to reconnect here", true);
            return;
        }
        for i in running.iter().copied() {
            let name = self.tunnels[i].name.clone();
            self.stop_tunnel(&name);
            self.start_tunnel(i);
        }
        self.flash(format!("restarted {} tunnel(s)", running.len()), false);
    }

    /// `c` on the Tunnels tab: drop the entries of tunnels that have failed, so
    /// what is left in the list is what is actually running.
    fn clear_finished_tunnels(&mut self) {
        let failed: Vec<String> = self
            .active
            .iter()
            .filter(|(_, a)| a.status == Status::Failed)
            .map(|(n, _)| n.clone())
            .collect();
        if failed.is_empty() {
            self.flash("no failed tunnels to clear", false);
            return;
        }
        for name in &failed {
            self.stop_tunnel(name);
        }
        self.flash(format!("cleared {} failed tunnel(s)", failed.len()), false);
    }

    /// `c` in the tunnel log view: throw away what ssh has said so far.
    // -----------------------------------------------------------------------
    // VPN
    // -----------------------------------------------------------------------

    /// What the provider modules need from the app to act.
    fn vpn_env(&self, id: ProviderId) -> VpnEnv<'_> {
        VpnEnv {
            cfg: &self.vpn_cfg,
            wireguard_dir: &self.paths.wireguard_dir,
            config_dir: &self.paths.config_dir,
            log: &self.vpn.get(id).log,
        }
    }

    /// How many profiles the provider under the cursor has.
    fn vpn_profile_count(&self) -> usize {
        self.vpn.current().profiles.len()
    }

    fn on_vpn_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_vpn_profile(Move::Up)
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_vpn_profile(Move::Down)
            }
            KeyCode::Left => self.vpn.focus = VpnPane::Clients,
            KeyCode::Right => self.vpn.focus = VpnPane::Profiles,
            KeyCode::Down => match self.vpn.focus {
                VpnPane::Clients => {
                    let n = self.vpn.providers.len();
                    self.vpn.client_idx = (self.vpn.client_idx + 1) % n;
                }
                VpnPane::Profiles => {
                    let n = self.vpn_profile_count();
                    if n > 0 {
                        let st = self.vpn.current_mut();
                        st.selected = (st.selected + 1) % n;
                    }
                }
            },
            KeyCode::Up => match self.vpn.focus {
                VpnPane::Clients => {
                    let n = self.vpn.providers.len();
                    self.vpn.client_idx = (self.vpn.client_idx + n - 1) % n;
                }
                VpnPane::Profiles => {
                    let n = self.vpn_profile_count();
                    if n > 0 {
                        let st = self.vpn.current_mut();
                        st.selected = (st.selected + n - 1) % n;
                    }
                }
            },
            KeyCode::PageUp => self.page_vpn(Move::Up),
            KeyCode::PageDown => self.page_vpn(Move::Down),
            KeyCode::Enter | KeyCode::Char(' ') => self.vpn_toggle_selected(),
            KeyCode::Char('a') => self.open_vpn_form(None),
            KeyCode::Char('e') => {
                let idx = self.vpn.current().selected;
                if self.selected_foreign().is_some() {
                    self.foreign_row_note("edit");
                } else if self.vpn_profile_count() > 0 {
                    self.open_vpn_form(Some(idx));
                }
            }
            KeyCode::Char('d') => {
                let provider = self.vpn.current_id();
                let idx = self.vpn.current().selected;
                if self.selected_foreign().is_some() {
                    self.foreign_row_note("delete");
                } else if !provider.manages_profiles() {
                    self.flash(managed_elsewhere(provider), true);
                } else if self.vpn_profile_count() > 0 {
                    self.vpn_mode = VpnMode::DeleteConfirm { provider, idx };
                }
            }
            KeyCode::Char('r') => {
                let id = self.vpn.current_id();
                self.vpn.get_mut(id).error = None;
                // A poll only lists organisations now and then; this is asking.
                if id == ProviderId::Pangolin {
                    vpn::pangolin::ask_orgs_again();
                }
                self.refresh_provider(id);
                self.refresh_scan();
                self.flash(format!("refreshing {}", id.slug()), false);
            }
            KeyCode::Char('p') => self.clear_vpn_password(),
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('f') => self.flash(
                "a VPN carries the connection, not the files — transfer on the SSH tab",
                false,
            ),
            KeyCode::Char('!') => self.flash(
                "a VPN carries the connection — scripts run on the SSH tab or in a container",
                false,
            ),
            KeyCode::Char('c') => self.clear_vpn_finished(),
            _ => {}
        }
    }

    /// `PgUp` `PgDn` in whichever pane has the cursor.
    fn page_vpn(&mut self, dir: Move) {
        match self.vpn.focus {
            VpnPane::Clients => {
                let n = self.vpn.providers.len();
                self.vpn.client_idx = page_to(self.vpn.client_idx, n, dir);
            }
            VpnPane::Profiles => {
                let n = self.vpn_profile_count();
                if n > 0 {
                    let st = self.vpn.current_mut();
                    st.selected = page_to(st.selected, n, dir);
                }
            }
        }
    }

    /// Ctrl+↑/Ctrl+↓ on the VPN tab: move the selected profile one place in
    /// `vpn.toml`. The profile list is seeded from that file on every poll and
    /// every live refresh lists the stored profiles in the order it holds
    /// them, so the file is the only place an order can be kept. Rows that are
    /// not stored profiles are not in it: a `◆` connection was found on the
    /// machine, and netbird's profiles live in netbird.
    fn move_selected_vpn_profile(&mut self, dir: Move) {
        if self.vpn.focus == VpnPane::Clients {
            self.flash(
                "the client list is fixed — a plan brings clients up in that order",
                false,
            );
            return;
        }
        if self.selected_foreign().is_some() {
            self.foreign_row_note("reorder");
            return;
        }
        let id = self.vpn.current_id();
        if !id.manages_profiles() {
            self.flash(managed_elsewhere(id), true);
            return;
        }
        let Some(name) = self
            .vpn
            .current()
            .selected_profile()
            .map(|p| p.name.clone())
        else {
            return;
        };
        let moved = match id {
            ProviderId::Wireguard => {
                move_named(&mut self.vpn_cfg.wireguard, |p| &p.name, &name, dir)
            }
            ProviderId::Openvpn => {
                move_named(&mut self.vpn_cfg.openvpn, |p| &p.name, &name, dir)
            }
            ProviderId::Tailscale => {
                move_named(&mut self.vpn_cfg.tailscale, |p| &p.name, &name, dir)
            }
            ProviderId::Netbird | ProviderId::Pangolin => None,
        };
        let Some(to) = moved else {
            self.flash(
                format!("'{name}' is already the {} profile", dir.edge()),
                false,
            );
            return;
        };
        self.save_vpn_cfg();
        self.refresh_provider(id);
        // Stored profiles keep the file's order and any ◆ row is appended
        // after them, so the profile's place in the file is its row.
        self.vpn.get_mut(id).selected = to;
    }

    /// `p` on the VPN tab: forget the password stored for the selected
    /// profile. Only OpenVPN keeps one — WireGuard's secret is a key, and
    /// neither NetBird nor Tailscale holds credentials here.
    fn clear_vpn_password(&mut self) {
        let id = self.vpn.current_id();
        if self.selected_foreign().is_some() {
            self.foreign_row_note("forget a password for");
            return;
        }
        if id != ProviderId::Openvpn {
            self.flash(format!("{} profiles store no password", id.slug()), false);
            return;
        }
        let Some(name) = self
            .vpn
            .current()
            .selected_profile()
            .map(|p| p.name.clone())
        else {
            return;
        };
        let Some(profile) = self.vpn_cfg.openvpn.iter_mut().find(|p| p.name == name) else {
            return;
        };
        if profile.password.is_empty() {
            self.flash(format!("no password stored for '{name}'"), false);
            return;
        }
        profile.password.clear();
        self.save_vpn_cfg();
        self.flash(format!("cleared stored password for '{name}'"), false);
    }

    /// `c` on the VPN tab: drop the client's last error and the entries of
    /// openvpn sessions that have already exited.
    fn clear_vpn_finished(&mut self) {
        let id = self.vpn.current_id();
        let mut cleared = self.vpn.get_mut(id).error.take().is_some();
        if id == ProviderId::Openvpn {
            let exited: Vec<String> = self
                .ovpn_active
                .iter()
                .filter(|(_, a)| matches!(a.status, OvpnStatus::Exited(_)))
                .map(|(n, _)| n.clone())
                .collect();
            for name in &exited {
                self.ovpn_active.remove(name);
            }
            cleared |= !exited.is_empty();
        }
        self.flash(
            if cleared {
                "cleared"
            } else {
                "nothing to clear"
            },
            false,
        );
    }

    /// Fill a provider's profile list straight from `vpn.toml`.
    ///
    /// These profiles are controlcenter's own, so they are listed whether or not
    /// the client is installed — the config can be written before the package is.
    /// A live refresh then overwrites the list with the same names plus their
    /// real active state.
    fn seed_profiles(&mut self, id: ProviderId) {
        let seeded: Vec<VpnProfile> = match id {
            ProviderId::Wireguard => self
                .vpn_cfg
                .wireguard
                .iter()
                .map(|w| VpnProfile {
                    name: w.name.clone(),
                    active: false,
                    detail: w.summary(),
                    foreign: None,
                    within: None,
                })
                .collect(),
            ProviderId::Openvpn => {
                self.sync_openvpn();
                return;
            }
            ProviderId::Tailscale => self
                .vpn_cfg
                .tailscale
                .iter()
                .map(|t| VpnProfile {
                    name: t.name.clone(),
                    active: false,
                    detail: String::new(),
                    foreign: None,
                    within: None,
                })
                .collect(),
            // Read from the client, not from vpn.toml; the background refresh
            // is the only thing that fills these lists.
            ProviderId::Netbird | ProviderId::Pangolin => {
                self.merge_foreign(id);
                return;
            }
        };
        // Carry the live state over: seeding runs on every poll, and dropping
        // the active flags until the background refresh lands would make the
        // profile list blink.
        let state = self.vpn.get_mut(id);
        state.profiles = seeded
            .into_iter()
            .map(|mut p| {
                if let Some(known) = state.profiles.iter().find(|k| k.name == p.name && k.is_stored()) {
                    p.active = known.active;
                }
                p
            })
            .collect();
        state.clamp_selection();
        self.merge_foreign(id);
    }

    fn refresh_provider(&mut self, id: ProviderId) {
        self.seed_profiles(id);
        if !self.vpn.get(id).installed {
            return;
        }
        self.vpn.get_mut(id).last_refresh = Instant::now();
        if id == ProviderId::Openvpn {
            return;
        }
        let tx = self.vpn_tx.clone();
        vpn::refresh(id, tx, self.vpn_env(id));
    }

    /// Enter on a profile: bring it up, or take it down if it already is.
    ///
    /// On a connection controlcenter is not holding there is only one thing it
    /// can mean. Bringing one "up" is not ours to do — it is already up, and it
    /// belongs to something else.
    fn vpn_toggle_selected(&mut self) {
        if let Some(target) = self.selected_foreign() {
            let id = self.vpn.current_id();
            self.stop_foreign(id, target);
            return;
        }
        let state = self.vpn.current();
        let already_up = state.selected_profile().map(|p| p.active).unwrap_or(false);
        if already_up {
            self.vpn_disconnect_selected();
        } else {
            self.vpn_connect_selected();
        }
    }

    /// Why a profile key does nothing on a row that is not a stored profile.
    /// Every key means the same thing on every tab, so the ones that cannot
    /// apply here say why rather than going quiet.
    fn foreign_row_note(&mut self, what: &str) {
        let name = self
            .vpn
            .current()
            .selected_profile()
            .map(|p| p.name.clone())
            .unwrap_or_default();
        self.flash(
            format!("'{name}' was not started here — there is no profile to {what}; Enter stops it"),
            false,
        );
    }

    fn vpn_connect_selected(&mut self) {
        let id = self.vpn.current_id();
        let profile = self
            .vpn
            .get(id)
            .selected_profile()
            .map(|p| p.name.clone());
        self.vpn_connect(id, profile);
    }

    /// Bring one named profile up, from the tab or from a login prompt asking to
    /// be tried again. Everything a connect has to settle first — the client
    /// being there, what a profile switch would cut — is settled here, so a
    /// retry goes through the same gates the first attempt did.
    fn vpn_connect(&mut self, id: ProviderId, profile: Option<String>) {
        if !self.vpn.get(id).installed {
            self.flash(format!("{} is not installed", id.slug()), true);
            return;
        }
        // Switching an exclusive client's profile here cuts whatever rides on
        // the one going down, exactly as it does inside a dependency plan, so
        // it asks with the same prompt rather than pulling the rug silently.
        let step = Step::Vpn(match &profile {
            Some(p) => format!("{}:{p}", id.slug()),
            None => id.slug().to_string(),
        });
        if let Some(prompt) = self.step_conflict(&step) {
            self.conflict = Some(prompt);
            return;
        }
        if id == ProviderId::Openvpn {
            match profile {
                Some(name) => self.start_openvpn(&name),
                None => self.flash("no openvpn profile selected", true),
            }
            return;
        }
        let desc = match &profile {
            Some(p) => format!("bringing up '{p}'"),
            None => "connecting".to_string(),
        };
        self.vpn_start(id, desc, profile.as_deref(), true);
    }

    fn vpn_disconnect_selected(&mut self) {
        let id = self.vpn.current_id();
        if !self.vpn.get(id).installed {
            return;
        }
        let profile = self
            .vpn
            .get(id)
            .selected_profile()
            .map(|p| p.name.clone());
        if id == ProviderId::Openvpn {
            match profile {
                Some(name) => self.stop_openvpn(&name),
                None => self.flash("no openvpn profile selected", true),
            }
            return;
        }
        self.vpn_start(id, "disconnecting".into(), profile.as_deref(), false);
    }

    /// Kick off a connect or disconnect and mark the provider busy. One action
    /// per provider at a time, so a slow login cannot be stacked on itself.
    fn vpn_start(&mut self, id: ProviderId, desc: String, profile: Option<&str>, up: bool) {
        // Asking for the client to go down while a login is waiting answers the
        // login: it is called off rather than left to bring the client up behind
        // the stop. This runs before the busy check, because the login is what is
        // keeping the client busy.
        if !up {
            self.cancel_login(id, "it was asked to disconnect");
        } else {
            self.vpn.get_mut(id).login_cancelled = false;
        }
        if let Some(busy) = &self.vpn.get(id).busy {
            // A client sitting on a browser login is not a client that is merely
            // busy: it is waiting for the person who just pressed the key, so
            // show them what it is waiting for rather than telling them to wait.
            if up && self.vpn.get(id).sso.is_some() {
                self.show_sso_prompt(id);
                return;
            }
            self.flash(format!("{} is busy ({busy})", id.slug()), true);
            return;
        }
        let profile = profile.map(str::to_string);
        let target = LogTarget::Vpn(id, profile.clone().unwrap_or_default());
        let tx = self.vpn_tx.clone();
        let result = {
            let env = self.vpn_env(id);
            if up {
                vpn::connect(id, tx, env, profile.as_deref())
            } else {
                vpn::disconnect(id, tx, env, profile.as_deref())
            }
        };
        match result {
            Ok(ran) => {
                let state = self.vpn.get_mut(id);
                state.error = None;
                state.busy = Some(desc.clone());
                for cmd in ran {
                    self.note(target.clone(), format!("ran: {cmd}"));
                }
                self.flash(format!("{}: {desc}…", id.slug()), false);
            }
            Err(e) => {
                self.vpn.get_mut(id).error = Some(e.clone());
                self.report(target, format!("{}: {e}", id.slug()), true);
            }
        }
    }

    // ----- browser logins ---------------------------------------------------

    /// How a profile is named in a line about it. A connect with no profile is
    /// the client being brought up on whatever it already had selected.
    fn profile_label(id: ProviderId, profile: &str) -> String {
        if profile.is_empty() {
            id.slug().to_string()
        } else {
            format!("{} profile '{profile}'", id.slug())
        }
    }

    /// A client has asked for a browser login, or has just failed for want of
    /// one. Both arrive as [`VpnMsg::LoginNeeded`], because from here they are
    /// the same fact — this profile has no session — at two different points.
    fn on_login_needed(
        &mut self,
        provider: ProviderId,
        profile: String,
        waiting: Option<Verification>,
        error: Option<String>,
    ) {
        let target = LogTarget::Vpn(provider, profile.clone());
        let label = Self::profile_label(provider, &profile);
        match waiting {
            Some(v) => {
                let note = match &v.code {
                    Some(code) => format!("{label}: waiting for a browser login — {} (code {code})", v.url),
                    None => format!("{label}: waiting for a browser login — {}", v.url),
                };
                self.note(target, note);
                self.vpn.get_mut(provider).login_cancelled = false;
                self.vpn.get_mut(provider).sso = Some(SsoLogin {
                    profile: profile.clone(),
                    url: v.url,
                    code: v.code,
                    pid: v.pid,
                    since: Instant::now(),
                });
                self.show_sso_prompt(provider);
            }
            None if self.vpn.get(provider).login_cancelled => {
                // Asked for and got: the login stopped because it was called off
                // here, so there is nothing to put in front of anyone.
                self.note(target, format!("{label} was left without a login"));
            }
            None => {
                // The attempt is over and there is no URL left to open, so all
                // there is to do is say what is missing and offer another go.
                self.vpn.get_mut(provider).sso = None;
                let missing = match provider {
                    ProviderId::Pangolin => "has no valid login",
                    _ => "has no SSO session",
                };
                self.report(target, format!("{label} {missing}"), true);
                self.sso_prompt = Some(SsoPrompt {
                    provider,
                    profile,
                    login: None,
                    error,
                });
            }
        }
    }

    /// Put the login a client is waiting on back in front of the user, after the
    /// popup was dismissed or a key asked for it again.
    fn show_sso_prompt(&mut self, id: ProviderId) {
        let Some(login) = self.vpn.get(id).sso.clone() else {
            return;
        };
        self.sso_prompt = Some(SsoPrompt {
            provider: id,
            profile: login.profile.clone(),
            login: Some(login),
            error: None,
        });
    }

    /// Drop the popup and whatever the client was waiting on, because the
    /// attempt it belonged to has finished one way or the other.
    fn clear_sso(&mut self, id: ProviderId) {
        self.vpn.get_mut(id).sso = None;
        if self.sso_prompt.as_ref().is_some_and(|p| p.provider == id) {
            self.sso_prompt = None;
        }
    }

    /// Give up on a login that is waiting on a browser, because something has
    /// asked for this client to be down or to be left alone.
    ///
    /// The waiting process is stopped rather than only forgotten. It is the one
    /// that would call the client up once the browser was finally answered, and a
    /// VPN that comes up minutes after a panic button — with nothing here holding
    /// it — is exactly the leak that button exists to prevent.
    fn cancel_login(&mut self, id: ProviderId, why: &str) {
        let Some(login) = self.vpn.get_mut(id).sso.take() else {
            return;
        };
        self.vpn.get_mut(id).login_cancelled = true;
        if self.sso_prompt.as_ref().is_some_and(|p| p.provider == id) {
            self.sso_prompt = None;
        }
        let target = LogTarget::Vpn(id, login.profile.clone());
        let Some(pid) = login.pid else {
            self.note(target, format!("gave up on the browser login: {why}"));
            return;
        };
        let argv = crate::platform::kill_argv(pid, false);
        let ran = report::command_line(&argv);
        let outcome = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .output();
        self.note(
            target,
            match outcome {
                Ok(out) if out.status.success() => {
                    format!("gave up on the browser login ({why}): {ran}")
                }
                Ok(out) => format!(
                    "gave up on the browser login ({why}): {ran} — {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => format!("gave up on the browser login ({why}): {ran} — {e}"),
            },
        );
    }

    fn on_sso_key(&mut self, key: KeyEvent) {
        let Some(prompt) = &self.sso_prompt else {
            return;
        };
        let (id, profile, waiting) = (
            prompt.provider,
            prompt.profile.clone(),
            prompt.login.clone(),
        );
        match key.code {
            KeyCode::Char('o') => match waiting {
                Some(login) => {
                    let target = LogTarget::Vpn(id, profile);
                    match crate::platform::open_url(&login.url) {
                        Ok(()) => self.note(target, format!("opened {} in a browser", login.url)),
                        Err(e) => self.report(target, e, true),
                    }
                }
                None => self.flash("there is no login URL to open — Enter asks for one", false),
            },
            // A login that is still waiting cannot be retried: netbird is sitting
            // on this one, and a second `up` would only be refused.
            KeyCode::Enter if waiting.is_some() => {
                self.flash("the login is still waiting on the browser — o opens it again", false)
            }
            // Pangolin's login cannot be driven from a thread the way netbird's
            // `up` can: it is a program of its own that asks questions, so the
            // terminal goes to it and the connect is asked for again after.
            KeyCode::Enter if id == ProviderId::Pangolin => {
                self.sso_prompt = None;
                self.handoffs.push_back(Handoff {
                    provider: id,
                    target: LogTarget::Vpn(id, profile.clone()),
                    args: vpn::pangolin::login_args(&profile),
                    then: AfterHandoff::Connect((!profile.is_empty()).then_some(profile)),
                });
            }
            KeyCode::Enter => {
                self.sso_prompt = None;
                self.vpn_connect(id, (!profile.is_empty()).then_some(profile));
            }
            // `c` clears what is finished everywhere else; here what it clears is
            // a login nobody is going to answer, which is also what frees the
            // client up for the next thing asked of it.
            KeyCode::Char('c') if waiting.is_some() => {
                self.cancel_login(id, "asked to give up on it");
                self.flash("gave up on the login", false);
            }
            KeyCode::Char('c') => {
                self.flash("nothing is waiting — Enter asks for the login again", false)
            }
            // Closing the popup says nothing about the login: the client is what
            // is waiting, and its URL stays in the log pane and in the status.
            KeyCode::Char('q') | KeyCode::Esc => self.sso_prompt = None,
            _ => {}
        }
    }

    fn on_update_key(&mut self, key: KeyEvent) {
        let Some(prompt) = &self.update_prompt else {
            return;
        };
        let id = prompt.provider;
        match key.code {
            KeyCode::Enter => {
                self.update_prompt = None;
                self.handoffs.push_back(Handoff {
                    provider: id,
                    target: LogTarget::vpn(id),
                    args: vpn::pangolin::update_args(),
                    then: AfterHandoff::Recheck,
                });
            }
            KeyCode::Char('q') | KeyCode::Esc => {
                self.update_prompt = None;
                self.note(LogTarget::vpn(id), "left the client as it is, for this session");
            }
            _ => {}
        }
    }

    /// Give the terminal to a client command and take it back afterwards.
    ///
    /// It waits for Enter before the TUI comes back, which an ssh session does
    /// not: what a login or an update prints at the end is its answer, and the
    /// alternate screen would cover it the instant the command exited.
    fn run_handoff(&mut self, terminal: &mut Tui, h: Handoff) -> Result<()> {
        let program = h.provider.binaries()[0];
        let mut argv = vec![program.to_string()];
        argv.extend(h.args.iter().cloned());
        let line = report::command_line(&argv);
        self.note(h.target.clone(), format!("handed the terminal to: {line}"));

        crate::suspend_terminal(terminal)?;
        println!("── controlcenter: {line} ──");
        let status = std::process::Command::new(crate::platform::program(program))
            .args(&h.args)
            .status();
        println!("── press Enter to return to controlcenter ──");
        let _ = std::io::stdin().read_line(&mut String::new());
        crate::resume_terminal(terminal)?;

        match status {
            Ok(st) if st.success() => {
                self.note(h.target, format!("{line}: done"));
                match h.then {
                    AfterHandoff::Connect(profile) => self.vpn_connect(h.provider, profile),
                    AfterHandoff::Recheck => {
                        vpn::check_version(h.provider, self.vpn_tx.clone());
                        self.refresh_provider(h.provider);
                    }
                }
            }
            Ok(st) => self.report(h.target, format!("{line} failed ({st})"), true),
            Err(e) => self.report(h.target, format!("{line}: {e}"), true),
        }
        Ok(())
    }

    // ----- OpenVPN sessions, owned here like RDP sessions -------------------

    fn start_openvpn(&mut self, name: &str) {
        if self
            .ovpn_active
            .get(name)
            .is_some_and(|s| !matches!(s.status, OvpnStatus::Exited(_)))
        {
            self.flash(format!("openvpn '{name}' is already up"), true);
            return;
        }
        let Some(profile) = self
            .vpn_cfg
            .openvpn
            .iter()
            .find(|o| o.name == name)
            .cloned()
        else {
            self.flash(format!("openvpn profile '{name}' no longer exists"), true);
            return;
        };
        let target = LogTarget::Vpn(ProviderId::Openvpn, name.to_string());
        match crate::vpn::openvpn::spawn(&profile, &self.paths.openvpn_dir, &self.paths.run_dir) {
            Ok(session) => {
                let cmd = report::command_line(&session.argv);
                self.ovpn_active.insert(name.to_string(), session);
                self.note(target, format!("starting as root: {cmd}"));
                self.flash(format!("openvpn: connecting '{name}'…"), false);
            }
            Err(e) => {
                self.vpn.get_mut(ProviderId::Openvpn).error = Some(e.clone());
                self.report(target, format!("openvpn '{name}': {e}"), true);
            }
        }
        self.sync_openvpn();
    }

    fn stop_openvpn(&mut self, name: &str) {
        let Some(mut session) = self.ovpn_active.remove(name) else {
            self.flash(format!("openvpn '{name}' is not running"), true);
            return;
        };
        let target = LogTarget::Vpn(ProviderId::Openvpn, name.to_string());
        match session.stop() {
            Some(e) => self.report(target, format!("openvpn '{name}': {e}"), true),
            None => self.report(target, format!("openvpn: '{name}' stopped"), false),
        }
        self.sync_openvpn();
    }

    /// `q` with nothing left to close.
    ///
    /// Quitting is not free: an OpenVPN session runs as root, and controlcenter
    /// is the only thing holding the pid that can stop it. Leaving one behind
    /// is what puts an orphan on the machine, so the sessions still up get a
    /// say in whether the program is allowed to walk away from them.
    fn request_quit(&mut self) {
        let mut live: Vec<String> = self
            .ovpn_active
            .iter()
            .filter(|(_, s)| !matches!(s.status, OvpnStatus::Exited(_)))
            .map(|(n, s)| format!("{n} — {}", s.status.label()))
            .collect();
        if live.is_empty() {
            self.should_quit = true;
            return;
        }
        live.sort();
        match self.app_config.vpn.on_exit.trim().to_ascii_lowercase().as_str() {
            "stop" => {
                self.stop_all_openvpn();
                self.should_quit = true;
            }
            "keep" => {
                self.leave_openvpn_running();
                self.should_quit = true;
            }
            _ => self.quit_prompt = Some(QuitPrompt { sessions: live }),
        }
    }

    /// Take down every OpenVPN session controlcenter is holding.
    fn stop_all_openvpn(&mut self) {
        let names: Vec<String> = self.ovpn_active.keys().cloned().collect();
        for name in names {
            self.stop_openvpn(&name);
        }
    }

    /// Quit with the sessions left up, and write down that this is what
    /// happened — the next run will find them as orphans, and the log is where
    /// it says where they came from.
    fn leave_openvpn_running(&mut self) {
        let names: Vec<String> = self
            .ovpn_active
            .iter()
            .filter(|(_, s)| !matches!(s.status, OvpnStatus::Exited(_)))
            .map(|(n, _)| n.clone())
            .collect();
        for name in &names {
            let pid = self.ovpn_active[name].root_pid();
            self.note(
                LogTarget::Vpn(ProviderId::Openvpn, name.clone()),
                match pid {
                    Some(pid) => format!(
                        "left running as root on exit (pid {pid}); stop it with `{}`",
                        crate::platform::kill_argv(pid, false).join(" ")
                    ),
                    None => "left running as root on exit".to_string(),
                },
            );
        }
        self.note(
            LogTarget::Program,
            format!("quit with {} openvpn session(s) left running", names.len()),
        );
    }

    /// OpenVPN has no daemon to poll: its state is the sessions being held, so
    /// its [`ProviderState`] is filled in from them rather than over the channel.
    fn sync_openvpn(&mut self) {
        let sessions = &self.ovpn_active;
        let profiles: Vec<VpnProfile> = self
            .vpn_cfg
            .openvpn
            .iter()
            .map(|o| VpnProfile {
                active: sessions.get(&o.name).is_some_and(ActiveOvpn::is_up),
                name: o.name.clone(),
                detail: sessions
                    .get(&o.name)
                    .map(|s| s.status.label())
                    .unwrap_or_else(|| o.summary(&self.paths.openvpn_dir)),
                foreign: None,
                within: None,
            })
            .collect();

        let live = self
            .vpn_cfg
            .openvpn
            .iter()
            .find(|o| sessions.get(&o.name).is_some_and(ActiveOvpn::is_up));

        let mut status = VpnStatus::default();
        if let Some(o) = live {
            let session = &sessions[&o.name];
            status.connected = true;
            status.active_profile = Some(o.name.clone());
            status.fields.push(("Profile".into(), o.name.clone()));
            status.fields.push(("Config".into(), o.config_path.clone()));
            status.fields.push((
                "Up for".into(),
                ui::fmt_duration(session.started_at.elapsed()),
            ));
            if let Some(line) = session.last_line() {
                status.fields.push(("Last".into(), ui::truncate_pub(&line, 60)));
            }
        } else if let Some((name, session)) = sessions.iter().find(|(_, s)| {
            matches!(s.status, OvpnStatus::Connecting)
        }) {
            status.fields.push(("Profile".into(), name.clone()));
            status.fields.push(("State".into(), session.status.label()));
            if let Some(line) = session.last_line() {
                status.fields.push(("Last".into(), ui::truncate_pub(&line, 60)));
            }
        }

        // A session that openvpn itself said will not work says why.
        let fault = sessions.values().find_map(ActiveOvpn::fault);

        let state = self.vpn.get_mut(ProviderId::Openvpn);
        state.profiles = profiles;
        state.clamp_selection();
        // Keep an error from a failed spawn visible until something else happens.
        let error = fault.or_else(|| state.error.take());
        state.status = status;
        state.error = error;
        state.last_refresh = Instant::now();
        self.merge_foreign(ProviderId::Openvpn);
    }

    /// The files that came with the selected OpenVPN profile, so the panel can
    /// show what the profile actually consists of rather than just a path.
    pub fn openvpn_import_listing(&self) -> Option<(String, Vec<String>)> {
        let selected = self.vpn.get(ProviderId::Openvpn).selected_profile()?;
        if !selected.is_stored() {
            return None;
        }
        let profile = self
            .vpn_cfg
            .openvpn
            .iter()
            .find(|o| o.name == selected.name)?;
        if !profile.import {
            return None;
        }
        let mut names: Vec<String> = std::fs::read_dir(profile.dir(&self.paths.openvpn_dir))
            .ok()?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Some((profile.name.clone(), names))
    }

    // -----------------------------------------------------------------------
    // Connections controlcenter is not holding
    //
    // A session can outlive the program that started it — a crash, a kill, an
    // exit while openvpn was up — and an orphan holding the server's slot is
    // exactly what a profile that connects and drops every few minutes looks
    // like from the inside. So the tab shows what is on the machine, not only
    // what is in `ovpn_active`: [`crate::vpn::scan`] sweeps it, and everything
    // below is that sweep minus what this process owns.
    // -----------------------------------------------------------------------

    /// Sweep the machine on a background thread. One at a time: a sweep reads
    /// `/proc` and runs `ip` four times, and stacking those achieves nothing.
    fn refresh_scan(&mut self) {
        // A sweep that never reported back must not stop every later one. It
        // cannot fail — `scan` returns its errors rather than panicking — but a
        // flag that can only be cleared by a message is a flag worth a deadline.
        if self.scan_pending && self.scan_at.elapsed() < Duration::from_secs(SCAN_SECS * 6) {
            return;
        }
        self.scan_pending = true;
        self.scan_at = Instant::now();
        scan::spawn(self.vpn_tx.clone());
    }

    /// Ask for a sweep on the next tick rather than in the middle of whatever
    /// is happening now — used after an action that should change the picture.
    fn scan_soon(&mut self) {
        self.scan_at = Instant::now() - Duration::from_secs(SCAN_SECS);
    }

    /// The client a tunnel device belongs to, where that can be told.
    ///
    /// A device is not labelled with its owner, so the only honest way to
    /// attribute one is by what the clients themselves say: NetBird reports the
    /// address it was given, Tailscale reports its own, and a WireGuard profile
    /// names the interface it creates. A device that matches none of those is
    /// left unattributed rather than guessed at.
    pub fn claimant(&self, link: &scan::Link) -> Option<ProviderId> {
        if self
            .vpn_cfg
            .wireguard
            .iter()
            .any(|w| w.interface() == link.name)
        {
            return Some(ProviderId::Wireguard);
        }
        // A session controlcenter is holding says in its own log which device
        // it got, and an openvpn that was told which one to use says so on its
        // command line. Those are the only direct links between the two halves
        // of the sweep there are.
        if self
            .ovpn_active
            .values()
            .any(|s| s.device().as_deref() == Some(link.name.as_str()))
        {
            return Some(ProviderId::Openvpn);
        }
        if self
            .scan
            .processes_of(ProviderId::Openvpn)
            .any(|p| p.dev() == Some(link.name.as_str()))
        {
            return Some(ProviderId::Openvpn);
        }
        // Otherwise the only evidence is what the clients report about
        // themselves: NetBird and Tailscale each name the address they were
        // given. Only the fields that are *about* an address are compared —
        // a client's last log line can easily quote the same address a leaked
        // device is still holding, and matching that would hide exactly the
        // device this is here to find.
        let bare = |a: &str| a.split('/').next().unwrap_or(a).to_string();
        let addrs: Vec<String> = link.addrs.iter().map(|a| bare(a)).collect();
        // "NetBird IP", "Tailscale IP", "Address", "Interface" — and not a
        // key that merely happens to contain those two letters.
        let addressy = |k: &str| {
            let k = k.to_ascii_lowercase();
            k == "ip" || k.ends_with(" ip") || k.contains("address") || k.contains("interface")
        };
        self.vpn
            .providers
            .iter()
            .find(|state| {
                state.status.connected
                    && state.status.fields.iter().any(|(k, v)| {
                        addressy(k)
                            && (v == &link.name || addrs.iter().any(|a| v.contains(a.as_str())))
                    })
            })
            .map(|state| state.id)
    }

    /// Every tunnel device the sweep found, with whatever client accounts for
    /// it. The status pane shows these as evidence: a device nothing accounts
    /// for is a tunnel that is up and that nothing here can name.
    pub fn tunnel_devices(&self) -> Vec<(scan::Link, Option<ProviderId>)> {
        self.scan
            .tunnels()
            .map(|l| (l.clone(), self.claimant(l)))
            .collect()
    }

    /// The connections this client has on the machine that controlcenter is not
    /// holding a session for.
    ///
    /// OpenVPN is the one that leaks, because its connection is a root process
    /// that outlives us; a process is ours if we are holding a session that is
    /// writing its pid file, which keeps a session that has not written the
    /// file yet from being reported as its own orphan.
    fn foreign_for(&self, id: ProviderId) -> Vec<Foreign> {
        let mut out = Vec::new();
        match id {
            ProviderId::Openvpn => {
                let live: Vec<&ActiveOvpn> = self
                    .ovpn_active
                    .values()
                    .filter(|s| !matches!(s.status, OvpnStatus::Exited(_)))
                    .collect();
                for p in self.scan.processes_of(ProviderId::Openvpn) {
                    let held = live.iter().any(|s| {
                        s.root_pid() == Some(p.pid)
                            || p.pid_file()
                                .is_some_and(|f| std::path::Path::new(f) == s.pid_file())
                    });
                    if !held {
                        out.push(Foreign::Process(p.clone()));
                    }
                }
                // What the process scan cannot see: the devices of sessions
                // that are already gone. See [`scan::leaked_ovpn_devices`].
                let ours: Vec<String> = live.iter().filter_map(|s| s.device()).collect();
                let unaccounted = !out.is_empty();
                out.extend(
                    scan::leaked_ovpn_devices(&self.scan, &ours, unaccounted)
                        .into_iter()
                        .map(Foreign::Interface),
                );
            }
            ProviderId::Wireguard => {
                for link in self.scan.tunnels() {
                    if link.kind == LinkKind::Wireguard && self.claimant(link).is_none() {
                        out.push(Foreign::Interface(link.clone()));
                    }
                }
            }
            // NetBird, Tailscale and Pangolin each answer for the machine
            // rather than for this process — their own status reports whatever
            // client is up, whoever started it — so there is nothing here they
            // could be holding without knowing it.
            ProviderId::Netbird | ProviderId::Tailscale | ProviderId::Pangolin => {}
        }
        out
    }

    /// Put the foreign rows at the end of a client's profile list. Called
    /// wherever that list is rebuilt, and idempotent, so the two can happen in
    /// either order.
    fn merge_foreign(&mut self, id: ProviderId) {
        let run_dir = self.paths.run_dir.clone();
        let rows: Vec<VpnProfile> = self
            .foreign_for(id)
            .into_iter()
            .map(|f| VpnProfile {
                name: f.name(),
                // It is up: that is the entire point of reporting it.
                active: true,
                detail: f.detail(&run_dir),
                foreign: Some(f),
                within: None,
            })
            .collect();
        let state = self.vpn.get_mut(id);
        state.profiles.retain(|p| p.is_stored());
        state.profiles.extend(rows);
        state.clamp_selection();
    }

    /// How many connections controlcenter is not holding, across every client.
    pub fn foreign_count(&self) -> usize {
        self.vpn
            .providers
            .iter()
            .map(|state| state.foreign().count())
            .sum()
    }

    /// The row under the cursor, when it is a connection controlcenter is not
    /// holding.
    fn selected_foreign(&self) -> Option<Foreign> {
        self.vpn.current().selected_profile()?.foreign.clone()
    }

    /// Take down something controlcenter did not start.
    ///
    /// Runs on a thread like every other VPN action, and reports back through
    /// the same channel. A second attempt on the same process sends `SIGKILL`:
    /// the first one has already been ignored, and an openvpn that will not
    /// leave keeps the server's slot for as long as it stays.
    fn stop_foreign(&mut self, id: ProviderId, target: Foreign) {
        if let Some(busy) = &self.vpn.get(id).busy {
            self.flash(format!("{} is busy ({busy})", id.slug()), true);
            return;
        }
        self.spawn_foreign_stop(id, target);
    }

    /// The same without the busy guard, for the panic button: "take everything
    /// down" cannot stop at the first client that is already doing something.
    fn spawn_foreign_stop(&mut self, id: ProviderId, target: Foreign) {
        // A process that has already been asked once and is still here gets
        // the signal it cannot ignore.
        let force = match &target {
            Foreign::Process(p) => {
                let again = self.termed.contains(&p.pid);
                self.termed.insert(p.pid);
                again
            }
            Foreign::Interface(_) => false,
        };
        let argv = target.stop_argv(force);
        let name = target.name();
        let desc = if force {
            format!("killing '{name}' — it ignored SIGTERM")
        } else {
            format!("stopping '{name}', which was not started here")
        };
        let log_target = LogTarget::Vpn(id, name);
        self.note(
            log_target,
            format!("as root: {}", report::command_line(&argv)),
        );
        self.vpn.get_mut(id).busy = Some(desc.clone());
        self.flash(format!("{}: {desc}…", id.slug()), false);
        let tx = self.vpn_tx.clone();
        std::thread::spawn(move || {
            let error = privileged::run(&argv).err();
            let _ = tx.send(VpnMsg::ActionDone {
                provider: id,
                desc,
                error,
            });
        });
    }

    // ----- profile forms ----------------------------------------------------

    fn open_vpn_form(&mut self, edit: Option<usize>) {
        let provider = self.vpn.current_id();
        if !provider.manages_profiles() {
            self.flash(managed_elsewhere(provider), true);
            return;
        }
        self.vpn_form = match (provider, edit) {
            (ProviderId::Wireguard, Some(i)) => match self.vpn_cfg.wireguard.get(i) {
                Some(w) => VpnForm::from_wireguard(w),
                None => return,
            },
            (ProviderId::Openvpn, Some(i)) => match self.vpn_cfg.openvpn.get(i) {
                Some(o) => VpnForm::from_openvpn(o),
                None => return,
            },
            (ProviderId::Tailscale, Some(i)) => match self.vpn_cfg.tailscale.get(i) {
                Some(t) => VpnForm::from_tailscale(t),
                None => return,
            },
            (p, None) => VpnForm::empty(p),
            _ => return,
        };
        self.vpn_mode = VpnMode::Form { provider, edit };
    }

    fn on_vpn_modal_key(&mut self, key: KeyEvent) {
        match self.vpn_mode.clone() {
            VpnMode::None => {}
            VpnMode::DeleteConfirm { provider, idx } => {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.delete_vpn_profile(provider, idx)
                    }
                    _ => {}
                }
                self.vpn_mode = VpnMode::None;
            }
            VpnMode::SecretWarning { provider, edit } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.vpn_form.secret_ack = true;
                    self.vpn_mode = VpnMode::Form { provider, edit };
                    self.submit_vpn_form();
                }
                _ => self.vpn_mode = VpnMode::Form { provider, edit },
            },
            VpnMode::Form { .. } => match key.code {
                KeyCode::Esc => self.vpn_mode = VpnMode::None,
                KeyCode::Enter => self.submit_vpn_form(),
                KeyCode::Tab | KeyCode::Down => self.vpn_form.next_field(),
                KeyCode::BackTab | KeyCode::Up => self.vpn_form.prev_field(),
                KeyCode::Left | KeyCode::Right => self.vpn_form.toggle(),
                KeyCode::Backspace => {
                    if let Some(t) = self.vpn_form.active_text_mut() {
                        t.pop();
                    }
                }
                KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.open_field_picker()
                }
                KeyCode::Char(c) => self.on_vpn_form_char(c),
                _ => {}
            },
        }
    }

    fn on_vpn_form_char(&mut self, c: char) {
        // `g` on the private-key field generates a keypair instead of typing a g.
        if self.vpn_form.provider == ProviderId::Wireguard
            && self.vpn_form.field().is_some_and(|f| f.id == "private_key")
            && c == 'g'
        {
            match wireguard::generate_keypair() {
                Ok((private, public)) => {
                    self.vpn_form.set("private_key", private);
                    self.vpn_form.secret_ack = false;
                    self.flash(format!("generated a key — its public half is {public}"), false);
                }
                Err(e) => self.vpn_form.error = Some(e),
            }
            return;
        }
        if let Some(t) = self.vpn_form.active_text_mut() {
            t.push(c);
        }
    }

    fn submit_vpn_form(&mut self) {
        let VpnMode::Form { provider, edit } = self.vpn_mode.clone() else {
            return;
        };
        // Saving a key or a password in the clear is asked about once per edit.
        if self.vpn_form.stores_secret() && !self.vpn_form.secret_ack {
            self.vpn_mode = VpnMode::SecretWarning { provider, edit };
            return;
        }
        let result = match provider {
            ProviderId::Wireguard => self
                .vpn_form
                .to_wireguard()
                .and_then(|w| self.store_wireguard(w, edit)),
            ProviderId::Openvpn => self
                .vpn_form
                .to_openvpn()
                .and_then(|o| self.store_openvpn(o, edit)),
            ProviderId::Tailscale => self
                .vpn_form
                .to_tailscale()
                .and_then(|t| self.store_tailscale(t, edit)),
            ProviderId::Netbird | ProviderId::Pangolin => Err(managed_elsewhere(provider).into()),
        };
        match result {
            Ok(name) => {
                self.vpn_mode = VpnMode::None;
                self.save_vpn_cfg();
                self.refresh_provider(provider);
                self.flash(format!("{}: saved '{name}'", provider.slug()), false);
            }
            Err(e) => self.vpn_form.error = Some(e),
        }
    }

    /// A profile name is its identity everywhere else — in `requires_vpn`, and
    /// for WireGuard in the interface it creates — so it has to stay unique.
    fn name_taken(existing: &[String], name: &str, edit: Option<usize>) -> bool {
        existing
            .iter()
            .enumerate()
            .any(|(i, n)| n == name && Some(i) != edit)
    }

    fn store_wireguard(&mut self, w: WireguardProfile, edit: Option<usize>) -> Result<String, String> {
        let names: Vec<String> = self.vpn_cfg.wireguard.iter().map(|p| p.name.clone()).collect();
        if Self::name_taken(&names, &w.name, edit) {
            return Err(format!("a wireguard profile named '{}' already exists", w.name));
        }
        let name = w.name.clone();
        match edit {
            Some(i) => {
                let old = self.vpn_cfg.wireguard[i].clone();
                // A rename leaves a stale config behind under the old name.
                if old.name != w.name {
                    wireguard::remove_conf(&old, &self.paths.wireguard_dir);
                    self.rename_vpn_requirement(ProviderId::Wireguard, &old.name, &w.name);
                }
                self.vpn_cfg.wireguard[i] = w.clone();
            }
            None => self.vpn_cfg.wireguard.push(w.clone()),
        }
        if !w.external() {
            wireguard::write_conf(&w, &self.paths.wireguard_dir)?;
        }
        Ok(name)
    }

    fn store_openvpn(&mut self, o: OpenvpnProfile, edit: Option<usize>) -> Result<String, String> {
        let names: Vec<String> = self.vpn_cfg.openvpn.iter().map(|p| p.name.clone()).collect();
        if Self::name_taken(&names, &o.name, edit) {
            return Err(format!("an openvpn profile named '{}' already exists", o.name));
        }
        let name = o.name.clone();
        if let Some(i) = edit {
            let old = self.vpn_cfg.openvpn[i].clone();
            if old.name != o.name {
                self.rename_vpn_requirement(ProviderId::Openvpn, &old.name, &o.name);
                if let Some(session) = self.ovpn_active.remove(&old.name) {
                    self.ovpn_active.insert(o.name.clone(), session);
                }
            }
            // A rename or a switch to running the file in place leaves the old
            // import behind; drop it rather than orphaning certificates.
            if old.name != o.name || (old.import && !o.import) {
                openvpn::remove_import(&old, &self.paths.openvpn_dir);
            }
        }
        let note = self.import_openvpn(&o)?;
        match edit {
            Some(i) => self.vpn_cfg.openvpn[i] = o,
            None => self.vpn_cfg.openvpn.push(o),
        }
        if let Some(note) = note {
            self.flash(note, false);
        }
        Ok(name)
    }

    /// Copy a profile's `.ovpn` and every certificate it names into
    /// controlcenter's own directory. Returns what to tell the user about it.
    ///
    /// A source that has since been moved or deleted is not an error as long as
    /// the profile was imported once already — that is the whole point of having
    /// imported it.
    fn import_openvpn(&mut self, o: &OpenvpnProfile) -> Result<Option<String>, String> {
        if !o.import {
            return match std::path::Path::new(&o.config_path).is_file() {
                true => Ok(None),
                false => Err(format!("{} does not exist", o.config_path)),
            };
        }
        let source = std::path::Path::new(&o.config_path);
        let dir = o.dir(&self.paths.openvpn_dir);
        if !source.is_file() {
            return if o.runtime_config(&self.paths.openvpn_dir).is_file() {
                Ok(Some(format!(
                    "'{}' kept its imported copy — {} is gone",
                    o.name, o.config_path
                )))
            } else {
                Err(format!("{} does not exist", o.config_path))
            };
        }
        let plan = openvpn::import_into(source, &dir, OpenvpnProfile::CONFIG_NAME)?;
        let missing = plan.missing();
        if !missing.is_empty() {
            let names: Vec<&str> = missing.iter().map(|f| f.original.as_str()).collect();
            return Err(format!(
                "the config needs {} which {} not next to it",
                names.join(", "),
                if names.len() == 1 { "is" } else { "are" }
            ));
        }
        Ok(Some(match plan.found() {
            0 => format!("imported '{}' (everything is inline)", o.name),
            n => format!("imported '{}' with {n} file(s)", o.name),
        }))
    }

    fn store_tailscale(&mut self, t: TailscaleProfile, edit: Option<usize>) -> Result<String, String> {
        let names: Vec<String> = self.vpn_cfg.tailscale.iter().map(|p| p.name.clone()).collect();
        if Self::name_taken(&names, &t.name, edit) {
            return Err(format!("a tailscale profile named '{}' already exists", t.name));
        }
        let name = t.name.clone();
        match edit {
            Some(i) => {
                let old = self.vpn_cfg.tailscale[i].name.clone();
                if old != t.name {
                    self.rename_vpn_requirement(ProviderId::Tailscale, &old, &t.name);
                }
                self.vpn_cfg.tailscale[i] = t;
            }
            None => self.vpn_cfg.tailscale.push(t),
        }
        Ok(name)
    }

    /// Follow a renamed profile through everything that requires it, the way
    /// renaming a tunnel already updates what depends on it.
    fn rename_vpn_requirement(&mut self, provider: ProviderId, from: &str, to: &str) {
        let old = format!("{}:{from}", provider.slug());
        let new = format!("{}:{to}", provider.slug());
        let mut touched = false;
        for t in &mut self.tunnels {
            if canonical_vpn_requirement(&t.requires_vpn) == old {
                t.requires_vpn = new.clone();
                touched = true;
            }
        }
        for h in &mut self.ssh_hosts {
            if canonical_vpn_requirement(&h.requires_vpn) == old {
                h.requires_vpn = new.clone();
                touched = true;
            }
        }
        for c in &mut self.rdp_conns {
            if canonical_vpn_requirement(&c.requires_vpn) == old {
                c.requires_vpn = new.clone();
                touched = true;
            }
        }
        if touched {
            self.save_tunnels();
            self.save_ssh_hosts();
            self.save_rdp_conns();
        }
    }

    fn delete_vpn_profile(&mut self, provider: ProviderId, idx: usize) {
        let name = match provider {
            ProviderId::Wireguard => {
                if idx >= self.vpn_cfg.wireguard.len() {
                    return;
                }
                let w = self.vpn_cfg.wireguard.remove(idx);
                wireguard::remove_conf(&w, &self.paths.wireguard_dir);
                w.name
            }
            ProviderId::Openvpn => {
                if idx >= self.vpn_cfg.openvpn.len() {
                    return;
                }
                let o = self.vpn_cfg.openvpn.remove(idx);
                if let Some(mut session) = self.ovpn_active.remove(&o.name) {
                    session.stop();
                }
                openvpn::remove_import(&o, &self.paths.openvpn_dir);
                o.name
            }
            ProviderId::Tailscale => {
                if idx >= self.vpn_cfg.tailscale.len() {
                    return;
                }
                self.vpn_cfg.tailscale.remove(idx).name
            }
            ProviderId::Netbird | ProviderId::Pangolin => return,
        };
        self.save_vpn_cfg();
        self.refresh_provider(provider);
        // A dangling requirement is left visible and marked missing, the same
        // way a deleted tunnel is.
        self.flash(format!("{}: deleted '{name}'", provider.slug()), false);
    }

    fn save_vpn_cfg(&mut self) {
        if let Err(e) = config::save_vpn(&self.paths.vpn_file, &self.vpn_cfg) {
            self.flash(format!("could not save vpn.toml: {e}"), true);
        }
    }

    // -----------------------------------------------------------------------
    // RDP
    // -----------------------------------------------------------------------

    fn on_rdp_key(&mut self, key: KeyEvent) {
        let count = self.rdp_rows.len();
        match key.code {
            KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_rdp_conn(Move::Up)
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_rdp_conn(Move::Down)
            }
            KeyCode::Down if count > 0 => {
                self.rdp_selected = (self.rdp_selected + 1) % count;
            }
            KeyCode::Up if count > 0 => {
                self.rdp_selected = (self.rdp_selected + count - 1) % count;
            }
            KeyCode::PageUp => {
                self.rdp_selected = page_to(self.rdp_selected, count, Move::Up);
            }
            KeyCode::PageDown => {
                self.rdp_selected = page_to(self.rdp_selected, count, Move::Down);
            }
            KeyCode::Enter | KeyCode::Char(' ') => self.toggle_selected_rdp(),
            KeyCode::Char('a') => {
                let mut form = RdpForm::empty(self.form_ctx());
                // Pre-fill the group when a group row or grouped connection is selected.
                match self.rdp_rows.get(self.rdp_selected) {
                    Some(RowItem::Group(g)) => form.group = g.clone(),
                    Some(RowItem::Item(i)) => form.group = self.rdp_conns[*i].group.clone(),
                    None => {}
                }
                self.rdp_form = form;
                self.rdp_mode = RdpMode::Add;
            }
            KeyCode::Char('e') => {
                if let Some(i) = self.selected_rdp_conn() {
                    let form = RdpForm::from_connection(&self.rdp_conns[i], self.form_ctx());
                    self.rdp_form = form;
                    self.rdp_mode = RdpMode::Edit(i);
                }
            }
            KeyCode::Char('d') => {
                if let Some(i) = self.selected_rdp_conn() {
                    self.rdp_mode = RdpMode::DeleteConfirm(i);
                }
            }
            KeyCode::Char('r') => self.reconnect_selected_rdp(),
            KeyCode::Char('p') => self.flash(
                "the RDP password is asked for on connect and never stored",
                false,
            ),
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('f') => self.flash(
                "an RDP session carries its own drives — transfer on the SSH tab",
                false,
            ),
            KeyCode::Char('!') => self.flash(
                "scripts run over SSH — pick the host on the SSH tab",
                false,
            ),
            KeyCode::Char('c') => {
                // Clear a finished session entry (keeps running ones).
                if let Some(i) = self.selected_rdp_conn() {
                    let name = self.rdp_conns[i].name.clone();
                    if matches!(
                        self.rdp_active.get(&name).map(|a| a.status),
                        Some(RdpStatus::Exited(_))
                    ) {
                        self.rdp_active.remove(&name);
                    }
                }
            }
            _ => {}
        }
    }

    /// Ctrl+↑/Ctrl+↓ on the RDP tab: move what is under the cursor one place and
    /// write `rdp.toml` out.
    fn move_selected_rdp_conn(&mut self, dir: Move) {
        let Some(row) = self.rdp_rows.get(self.rdp_selected).cloned() else {
            return;
        };
        match reorder(&mut self.rdp_conns, |c| &c.group, &row, dir) {
            Some(moved) => {
                self.rebuild_rdp_rows();
                if let Some(at) = self.rdp_rows.iter().position(|r| *r == moved) {
                    self.rdp_selected = at;
                }
                self.save_rdp_conns();
            }
            None => self.flash(reorder_edge_note(&row, dir), false),
        }
    }

    /// `r` on the RDP tab: drop the running session and connect again — which
    /// asks for the password a second time, because xfreerdp is handed it on
    /// stdin at start and nothing keeps a copy.
    fn reconnect_selected_rdp(&mut self) {
        let targets: Vec<usize> = match self.rdp_rows.get(self.rdp_selected).cloned() {
            Some(RowItem::Item(i)) => vec![i],
            Some(RowItem::Group(g)) => self.rdp_group_members(&g),
            None => return,
        };
        let running: Vec<usize> = targets
            .into_iter()
            .filter(|i| self.rdp_running(&self.rdp_conns[*i].name))
            .collect();
        if running.is_empty() {
            self.flash("nothing running to reconnect here", true);
            return;
        }
        for i in running.iter().copied() {
            let name = self.rdp_conns[i].name.clone();
            if let Some(mut a) = self.rdp_active.remove(&name) {
                a.stop();
            }
        }
        self.rdp_mode = RdpMode::Password {
            pending: running,
            collected: Vec::new(),
            input: String::new(),
        };
    }

    fn on_rdp_modal_key(&mut self, key: KeyEvent) {
        match self.rdp_mode.clone() {
            RdpMode::None => {}
            RdpMode::Add | RdpMode::Edit(_) => match key.code {
                KeyCode::Esc => self.rdp_mode = RdpMode::None,
                KeyCode::Enter => self.submit_rdp_form(),
                KeyCode::Tab | KeyCode::Down => self.rdp_form.next_field(),
                KeyCode::BackTab | KeyCode::Up => self.rdp_form.prev_field(),
                KeyCode::Left | KeyCode::Right if self.rdp_form.field().is_picker() => {
                    self.cycle_rdp_picker(key.code == KeyCode::Right);
                }
                KeyCode::Backspace => {
                    if let Some(text) = self.rdp_form.active_text_mut() {
                        text.pop();
                    }
                }
                KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.open_field_picker()
                }
                KeyCode::Char(c) => match self.rdp_form.active_text_mut() {
                    Some(text) => text.push(c),
                    None => self.cycle_rdp_picker(true),
                },
                _ => {}
            },
            RdpMode::DeleteConfirm(idx) => {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.delete_rdp(idx);
                    }
                    _ => {}
                }
                self.rdp_mode = RdpMode::None;
            }
            RdpMode::Password {
                mut pending,
                mut collected,
                mut input,
            } => match key.code {
                // Esc drops the whole group, not just the one being asked about.
                KeyCode::Esc => self.rdp_mode = RdpMode::None,
                KeyCode::Enter => {
                    if pending.is_empty() {
                        self.rdp_mode = RdpMode::None;
                        return;
                    }
                    let idx = pending.remove(0);
                    if let Some(c) = self.rdp_conns.get(idx) {
                        collected.push(Step::Rdp {
                            name: c.name.clone(),
                            password: input.clone(),
                        });
                    }
                    if pending.is_empty() {
                        self.rdp_mode = RdpMode::None;
                        if !collected.is_empty() {
                            self.activate(collected);
                        }
                    } else {
                        // On to the next member of the group.
                        self.rdp_mode = RdpMode::Password {
                            pending,
                            collected,
                            input: String::new(),
                        };
                    }
                }
                KeyCode::Backspace => {
                    input.pop();
                    self.rdp_mode = RdpMode::Password {
                        pending,
                        collected,
                        input,
                    };
                }
                KeyCode::Char(c) => {
                    input.push(c);
                    self.rdp_mode = RdpMode::Password {
                        pending,
                        collected,
                        input,
                    };
                }
                _ => {}
            },
        }
    }

    fn cycle_rdp_picker(&mut self, forward: bool) {
        let picker = match self.rdp_form.field() {
            RdpField::RequiresVpn => &mut self.rdp_form.vpn,
            RdpField::DependsOn => &mut self.rdp_form.dep,
            _ => return,
        };
        if forward {
            picker.next()
        } else {
            picker.prev()
        }
    }

    /// Enter on the RDP tab: connect or disconnect the selected connection,
    /// or the whole group under a group header.
    fn toggle_selected_rdp(&mut self) {
        let targets: Vec<usize> = match self.rdp_rows.get(self.rdp_selected).cloned() {
            Some(RowItem::Item(i)) => vec![i],
            Some(RowItem::Group(g)) => self.rdp_group_members(&g),
            None => return,
        };
        if targets.is_empty() {
            return;
        }
        // Anything already up is stopped; otherwise everything idle is started.
        let running: Vec<usize> = targets
            .iter()
            .copied()
            .filter(|i| self.rdp_running(&self.rdp_conns[*i].name))
            .collect();
        if !running.is_empty() && running.len() == targets.len() {
            for i in running {
                let name = self.rdp_conns[i].name.clone();
                if let Some(mut a) = self.rdp_active.remove(&name) {
                    a.stop();
                }
                self.flash(format!("disconnected '{name}'"), false);
            }
            return;
        }
        if !self.rdp_installed {
            let client = self.rdp_client;
            self.flash(
                format!("{} not found on PATH — {}", client.program(), client.install_hint()),
                true,
            );
            return;
        }
        // Members that are already up stay up; the rest are asked for a
        // password in turn and then started together.
        let pending: Vec<usize> = targets
            .into_iter()
            .filter(|i| !self.rdp_running(&self.rdp_conns[*i].name))
            .collect();
        if pending.is_empty() {
            return;
        }
        self.rdp_mode = RdpMode::Password {
            pending,
            collected: Vec::new(),
            input: String::new(),
        };
    }

    /// `c` in the RDP log view: throw away what the session has said so far.
    fn spawn_rdp(&mut self, name: &str, password: &str) {
        let Some(conn) = self.rdp_conns.iter().find(|c| c.name == name).cloned() else {
            self.flash(format!("rdp connection '{name}' is gone"), true);
            return;
        };
        // Replace a finished session entry with the fresh one.
        if let Some(mut old) = self.rdp_active.remove(&conn.name) {
            old.stop();
        }
        let target = LogTarget::Rdp(conn.name.clone());
        match rdp::spawn(&conn, password, self.rdp_client, &self.paths.run_dir) {
            Ok(active) => {
                let cmd = report::command_line(&active.argv);
                self.rdp_active.insert(conn.name.clone(), active);
                self.note(target, format!("starting: {cmd}"));
                self.flash(format!("connecting to '{}'", conn.name), false);
            }
            Err(e) => self.report(target, format!("'{}': {e:#}", conn.name), true),
        }
    }

    fn submit_rdp_form(&mut self) {
        let conn = match self.rdp_form.to_connection() {
            Ok(c) => c,
            Err(e) => {
                self.rdp_form.error = Some(e);
                return;
            }
        };
        let editing = match &self.rdp_mode {
            RdpMode::Edit(i) => Some(*i),
            _ => None,
        };
        let duplicate = self
            .rdp_conns
            .iter()
            .enumerate()
            .any(|(i, c)| c.name == conn.name && Some(i) != editing);
        if duplicate {
            self.rdp_form.error =
                Some(format!("a connection named '{}' already exists", conn.name));
            return;
        }
        match editing {
            Some(i) => {
                let old_name = self.rdp_conns[i].name.clone();
                if let Some(mut a) = self.rdp_active.remove(&old_name) {
                    a.stop();
                    self.flash("session closed — press Enter to reconnect with new settings", false);
                }
                self.rdp_conns[i] = conn;
            }
            None => self.rdp_conns.push(conn),
        }
        let idx = editing.unwrap_or(self.rdp_conns.len() - 1);
        self.rdp_mode = RdpMode::None;
        self.rebuild_rdp_rows();
        // Grouping it moved its row; follow it.
        if let Some(row) = self.rdp_rows.iter().position(|r| r == &RowItem::Item(idx)) {
            self.rdp_selected = row;
        }
        if let Err(e) = config::save_rdp(&self.paths.rdp_file, &self.rdp_conns) {
            self.flash(format!("save failed: {e}"), true);
        }
    }

    fn delete_rdp(&mut self, idx: usize) {
        if idx >= self.rdp_conns.len() {
            return;
        }
        let name = self.rdp_conns[idx].name.clone();
        if let Some(mut a) = self.rdp_active.remove(&name) {
            a.stop();
        }
        self.rdp_conns.remove(idx);
        self.rebuild_rdp_rows();
        if let Err(e) = config::save_rdp(&self.paths.rdp_file, &self.rdp_conns) {
            self.flash(format!("save failed: {e}"), true);
        } else {
            self.flash(format!("deleted '{name}'"), false);
        }
    }

    // -----------------------------------------------------------------------
    // SSH hosts
    // -----------------------------------------------------------------------

    fn on_ssh_key(&mut self, key: KeyEvent) {
        let count = self.ssh_rows.len();
        match key.code {
            KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_ssh_host(Move::Up)
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.move_selected_ssh_host(Move::Down)
            }
            KeyCode::Down if count > 0 => {
                self.ssh_selected = (self.ssh_selected + 1) % count;
            }
            KeyCode::Up if count > 0 => {
                self.ssh_selected = (self.ssh_selected + count - 1) % count;
            }
            KeyCode::PageUp => {
                self.ssh_selected = page_to(self.ssh_selected, count, Move::Up);
            }
            KeyCode::PageDown => {
                self.ssh_selected = page_to(self.ssh_selected, count, Move::Down);
            }
            KeyCode::Enter | KeyCode::Char(' ') => self.open_selected_ssh(),
            KeyCode::Char('a') => {
                let mut form = SshForm::empty(self.form_ctx());
                // Pre-fill the group when a group row or grouped host is selected.
                match self.ssh_rows.get(self.ssh_selected) {
                    Some(RowItem::Group(g)) => form.group = g.clone(),
                    Some(RowItem::Item(i)) => form.group = self.ssh_hosts[*i].group.clone(),
                    None => {}
                }
                self.ssh_form = form;
                self.ssh_mode = SshMode::Add;
            }
            KeyCode::Char('e') => {
                if let Some(i) = self.selected_ssh_host() {
                    let form = SshForm::from_host(&self.ssh_hosts[i], self.form_ctx());
                    self.ssh_form = form;
                    self.ssh_mode = SshMode::Edit(i);
                }
            }
            KeyCode::Char('d') => {
                if let Some(i) = self.selected_ssh_host() {
                    self.ssh_mode = SshMode::DeleteConfirm(i);
                }
            }
            // A session is a window of its own, so reconnecting is opening
            // another one — the same thing Enter does.
            KeyCode::Char('r') => self.open_selected_ssh(),
            KeyCode::Char('p') => self.clear_stored_password(),
            KeyCode::Char('f') => self.open_selected_transfer(),
            KeyCode::Char('!') => self.open_selected_run(),
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('c') => self.clear_finished_ssh(),
            _ => {}
        }
    }

    /// Ctrl+↑/Ctrl+↓ on the SSH tab: move what is under the cursor one place and
    /// write `ssh.toml` out.
    fn move_selected_ssh_host(&mut self, dir: Move) {
        let Some(row) = self.ssh_rows.get(self.ssh_selected).cloned() else {
            return;
        };
        match reorder(&mut self.ssh_hosts, |h| &h.group, &row, dir) {
            Some(moved) => {
                self.rebuild_ssh_rows();
                if let Some(at) = self.ssh_rows.iter().position(|r| *r == moved) {
                    self.ssh_selected = at;
                }
                self.save_ssh_hosts();
            }
            None => self.flash(reorder_edge_note(&row, dir), false),
        }
    }

    /// `c` on the SSH tab: forget how the selected host's last session ended.
    fn clear_finished_ssh(&mut self) {
        let Some(i) = self.selected_ssh_host() else {
            return;
        };
        let name = self.ssh_hosts[i].name.clone();
        let target = LogTarget::Ssh(name.clone());
        let runs = self.script_runs.len();
        self.script_runs
            .retain(|r| r.running() || !target.covers(&r.target));
        let runs = runs - self.script_runs.len();
        if self.ssh_last.remove(&name).is_some() || runs > 0 {
            self.flash(format!("cleared what finished on '{name}'"), false);
        } else {
            self.flash("nothing finished to clear", false);
        }
    }

    /// Enter on the SSH tab: open a session for the selected host, or one for
    /// every member of the group under a group header. A group goes into a
    /// single plan, so a VPN or tunnel they share is brought up once.
    fn open_selected_ssh(&mut self) {
        let steps: Vec<Step> = match self.ssh_rows.get(self.ssh_selected).cloned() {
            Some(RowItem::Item(i)) => vec![Step::Ssh(self.ssh_hosts[i].name.clone())],
            Some(RowItem::Group(g)) => self
                .ssh_group_members(&g)
                .into_iter()
                .map(|i| Step::Ssh(self.ssh_hosts[i].name.clone()))
                .collect(),
            None => return,
        };
        if !steps.is_empty() {
            self.activate(steps);
        }
    }

    fn on_ssh_modal_key(&mut self, key: KeyEvent) {
        match self.ssh_mode.clone() {
            SshMode::None => {}
            SshMode::Add | SshMode::Edit(_) => match key.code {
                KeyCode::Esc => self.ssh_mode = SshMode::None,
                KeyCode::Enter => self.submit_ssh_form(),
                KeyCode::Tab | KeyCode::Down => self.ssh_form.next_field(),
                KeyCode::BackTab | KeyCode::Up => self.ssh_form.prev_field(),
                KeyCode::Left | KeyCode::Right if self.ssh_form.field().is_picker() => {
                    self.cycle_ssh_picker(key.code == KeyCode::Right);
                }
                KeyCode::Backspace => {
                    if let Some(text) = self.ssh_form.active_text_mut() {
                        text.pop();
                    }
                }
                KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.open_field_picker()
                }
                KeyCode::Char(c) => match self.ssh_form.active_text_mut() {
                    Some(text) => text.push(c),
                    None => self.cycle_ssh_picker(true),
                },
                _ => {}
            },
            SshMode::DeleteConfirm(idx) => {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        self.delete_ssh(idx)
                    }
                    _ => {}
                }
                self.ssh_mode = SshMode::None;
            }
            SshMode::PasswordWarning => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.ssh_form.password_ack = true;
                    self.ssh_mode = self.ssh_return_mode.clone();
                    self.submit_ssh_form();
                }
                _ => {
                    // Back to the form so the password can be cleared.
                    self.ssh_mode = self.ssh_return_mode.clone();
                }
            },
        }
    }

    fn cycle_ssh_picker(&mut self, forward: bool) {
        match self.ssh_form.field() {
            SshField::SkipHostKey => {
                self.ssh_form.skip_host_key_check = !self.ssh_form.skip_host_key_check
            }
            SshField::Docker => self.ssh_form.docker = !self.ssh_form.docker,
            SshField::RequiresVpn => {
                if forward {
                    self.ssh_form.vpn.next()
                } else {
                    self.ssh_form.vpn.prev()
                }
            }
            SshField::DependsOn => {
                if forward {
                    self.ssh_form.dep.next()
                } else {
                    self.ssh_form.dep.prev()
                }
            }
            _ => {}
        }
    }

    fn submit_ssh_form(&mut self) {
        let host = match self.ssh_form.to_host() {
            Ok(h) => h,
            Err(e) => {
                self.ssh_form.error = Some(e);
                return;
            }
        };
        let editing = match &self.ssh_mode {
            SshMode::Edit(i) => Some(*i),
            _ => None,
        };
        let duplicate = self
            .ssh_hosts
            .iter()
            .enumerate()
            .any(|(i, h)| h.name == host.name && Some(i) != editing);
        if duplicate {
            self.ssh_form.error = Some(format!("a host named '{}' already exists", host.name));
            return;
        }
        // A host that needs a tunnel which rides this very host can never come
        // up. Caught here rather than at activation, because by then the
        // config is already saved.
        let mut candidate = self.ssh_hosts.clone();
        match editing {
            Some(i) => candidate[i] = host.clone(),
            None => candidate.push(host.clone()),
        }
        let riding: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| t.ssh_entry() == Some(host.name.as_str()))
            .map(|t| t.name.clone())
            .collect();
        for name in riding {
            if let Some(cycle) = tunnel_cycle(&self.tunnels, &candidate, &name) {
                self.ssh_form.error = Some(format!("that makes a dependency cycle: {cycle}"));
                return;
            }
        }
        // Storing a password writes it to disk in the clear; make the user say so.
        if !host.password.is_empty() && !self.ssh_form.password_ack {
            self.ssh_return_mode = self.ssh_mode.clone();
            self.ssh_mode = SshMode::PasswordWarning;
            return;
        }
        let idx = match editing {
            Some(i) => {
                let old_name = self.ssh_hosts[i].name.clone();
                let new_name = host.name.clone();
                self.ssh_hosts[i] = host;
                if old_name != new_name {
                    self.rename_ssh_dependency(&old_name, &new_name);
                }
                i
            }
            None => {
                self.ssh_hosts.push(host);
                self.ssh_hosts.len() - 1
            }
        };
        self.ssh_mode = SshMode::None;
        self.rebuild_ssh_rows();
        // Grouping it moved its row; follow it rather than leave the cursor
        // sitting on whatever took its place.
        if let Some(row) = self.ssh_rows.iter().position(|r| r == &RowItem::Item(idx)) {
            self.ssh_selected = row;
        }
        self.save_ssh_hosts();
    }

    fn delete_ssh(&mut self, idx: usize) {
        if idx >= self.ssh_hosts.len() {
            return;
        }
        let name = self.ssh_hosts[idx].name.clone();
        let orphaned = self.ssh_riders_of(&name);
        self.ssh_last.remove(&name);
        self.ssh_hosts.remove(idx);
        self.rebuild_ssh_rows();
        self.save_ssh_hosts();
        if orphaned.is_empty() {
            self.flash(format!("deleted '{name}'"), false);
        } else {
            self.flash(
                format!(
                    "deleted '{name}' — {} now run(s) through a missing ssh host",
                    orphaned.join(", ")
                ),
                true,
            );
        }
    }

    /// Drop a stored cleartext password without opening the form.
    fn clear_stored_password(&mut self) {
        let Some(idx) = self.selected_ssh_host() else {
            return;
        };
        let Some(h) = self.ssh_hosts.get_mut(idx) else {
            return;
        };
        if h.password.is_empty() {
            self.flash("no password stored for this host", false);
            return;
        }
        h.password.clear();
        let name = h.name.clone();
        self.save_ssh_hosts();
        self.flash(format!("cleared stored password for '{name}'"), false);
    }

    fn save_ssh_hosts(&mut self) {
        if let Err(e) = config::save_ssh(&self.paths.ssh_file, &self.ssh_hosts) {
            self.flash(format!("save failed: {e}"), true);
        }
    }

    fn save_tunnels(&mut self) {
        if let Err(e) = config::save_tunnels(&self.paths.tunnels_file, &self.tunnels) {
            self.flash(format!("save failed: {e}"), true);
        }
    }

    fn save_rdp_conns(&mut self) {
        if let Err(e) = config::save_rdp(&self.paths.rdp_file, &self.rdp_conns) {
            self.flash(format!("save failed: {e}"), true);
        }
    }

    /// Open a session: in a window of its own, so the TUI stays usable, or —
    /// when there is no terminal emulator to open one with — by handing this
    /// terminal to ssh until the session ends.
    fn run_ssh_session(&mut self, terminal: &mut Tui, name: &str) -> Result<()> {
        let Some(host) = self.ssh_hosts.iter().find(|h| h.name == name).cloned() else {
            return Ok(());
        };
        let target = LogTarget::Ssh(host.name.clone());
        if !host.password.is_empty() && !self.ssh_password_helper.usable() {
            self.report(
                target.clone(),
                format!(
                    "'{}' has a stored password but nothing here can carry it — ssh will ask",
                    host.name
                ),
                false,
            );
        }
        // The session's own output goes to its window or to this terminal, so
        // the command line is the one thing about it worth keeping here.
        self.note(
            target.clone(),
            format!(
                "opening in {}: {}",
                self.ssh_launcher.label(),
                ssh::command_preview(&host, &self.ssh_password_helper)
            ),
        );

        match self.ssh_launcher.clone() {
            ssh::Launch::Window(term) => {
                match ssh::spawn_windowed(&host, &term, &self.ssh_password_helper) {
                    Ok(session) => {
                        self.ssh_windows
                            .entry(host.name.clone())
                            .or_default()
                            .push(session);
                        self.ssh_last.remove(&host.name);
                        let msg = format!("'{}' opened in a new {} window", host.name, term.name());
                        self.report(target, msg, false);
                    }
                    Err(e) => self.report(target, format!("'{}': {e:#}", host.name), true),
                }
                return Ok(());
            }
            ssh::Launch::Inline => {}
        }

        crate::suspend_terminal(terminal)?;
        println!(
            "── controlcenter: {} ──",
            ssh::command_preview(&host, &self.ssh_password_helper)
        );
        let result = ssh::run_interactive(&host, &self.ssh_password_helper);
        crate::resume_terminal(terminal)?;

        match result {
            Ok(outcome) => {
                let msg = format!(
                    "'{}' session {} after {}",
                    host.name,
                    outcome.label(),
                    ui::fmt_duration(outcome.duration)
                );
                self.ssh_last.insert(host.name.clone(), outcome);
                self.report(target, msg, outcome.failed());
            }
            Err(e) => self.report(target, format!("'{}': {e:#}", host.name), true),
        }
        Ok(())
    }

    /// How many windows are currently open for a host.
    pub fn ssh_windows_open(&self, name: &str) -> usize {
        self.ssh_windows.get(name).map(Vec::len).unwrap_or(0)
    }

    /// Reap the windows that were closed since the last tick.
    fn poll_ssh_windows(&mut self) {
        let mut finished: Vec<(String, SessionOutcome)> = Vec::new();
        for (name, sessions) in self.ssh_windows.iter_mut() {
            sessions.retain_mut(|s| match s.poll() {
                Some(outcome) => {
                    finished.push((name.clone(), outcome));
                    false
                }
                None => true,
            });
        }
        self.ssh_windows.retain(|_, v| !v.is_empty());
        for (name, outcome) in finished {
            self.journal.note(
                LogTarget::Ssh(name.clone()),
                format!(
                    "session {} after {}",
                    outcome.label(),
                    ui::fmt_duration(outcome.duration)
                ),
            );
            self.ssh_last.insert(name, outcome);
        }
    }

    // -----------------------------------------------------------------------
    // Transfers
    //
    // One popup, two panes, one sftp session behind the right-hand one. The
    // pane with the focus is the source and the other is the destination, so
    // Enter is the only key a copy needs.
    // -----------------------------------------------------------------------

    /// `f` on the SSH tab. A transfer goes through the same plan a session
    /// does — the host is only reachable once whatever it needs is up.
    fn open_selected_transfer(&mut self) {
        match self.ssh_rows.get(self.ssh_selected) {
            Some(RowItem::Item(i)) => {
                let name = self.ssh_hosts[*i].name.clone();
                self.activate(vec![Step::Transfer(name)]);
            }
            Some(RowItem::Group(_)) => self.flash(
                "a transfer is one host at a time — pick a host",
                false,
            ),
            None => self.flash("no ssh host is configured yet", true),
        }
    }

    /// Start the session and put the browser on screen. Both panes are drawn
    /// straight away: the local one is already usable, and the remote one says
    /// it is connecting until sftp answers for itself.
    fn open_transfer(&mut self, name: &str) {
        let Some(host) = self.ssh_hosts.iter().find(|h| h.name == name).cloned() else {
            return;
        };
        let target = LogTarget::Ssh(host.name.clone());
        self.sftp_gen += 1;
        let gen = self.sftp_gen;
        let log = Arc::clone(
            self.sftp_logs
                .entry(host.name.clone())
                .or_insert_with(|| Arc::new(Ring::new("sftp"))),
        );
        let session = match sftp::Session::open(
            &host,
            &self.ssh_password_helper,
            gen,
            log,
            self.sftp_tx.clone(),
        ) {
            Ok(s) => s,
            Err(e) => {
                self.report(target, format!("'{}': {e:#}", host.name), true);
                return;
            }
        };
        self.note(
            target,
            format!("ran: {}", report::command_line(&session.argv)),
        );
        let local = FileBrowser::open(&self.transfer_local.clone());
        self.transfer = Some(TransferView {
            host: host.name.clone(),
            focus: Pane::Local,
            local,
            // Empty until the session says where the login landed, unless the
            // host has an answer of its own.
            remote: RemoteBrowser::new(host.remote_dir.trim()),
            link: Link::Connecting,
            session: Some(session),
            in_flight: None,
            confirm: None,
            opened: Instant::now(),
        });
    }

    /// Esc: put the browser away and end the session with it. A copy still
    /// running is cut off — that is what closing it during one means — and
    /// what was cut is written down.
    fn close_transfer(&mut self) {
        let Some(view) = self.transfer.take() else {
            return;
        };
        if let Some(session) = &view.session {
            session.close();
        }
        // Where it was left, not what was typed into it: a half-typed name
        // would come back as a filter on the next transfer.
        self.transfer_local = format!(
            "{}{}",
            view.local.dir.display(),
            std::path::MAIN_SEPARATOR
        );
        let target = LogTarget::Ssh(view.host.clone());
        match view.in_flight {
            Some(f) => self.report(
                target,
                format!("transfer browser closed — '{}' was cut off", f.what),
                true,
            ),
            None => self.note(target, "transfer browser closed"),
        }
    }

    /// Take whatever the session has said since the last look. Called from the
    /// main loop rather than from the tick, so a listing appears as soon as it
    /// arrives.
    fn drain_sftp(&mut self) {
        while let Ok(msg) = self.sftp_rx.try_recv() {
            // Anything from a session that has been closed, or from one whose
            // browser has been replaced, is not news any more.
            let live = self
                .transfer
                .as_ref()
                .and_then(|v| v.session.as_ref())
                .map(|s| s.gen)
                == Some(msg.gen);
            if !live {
                continue;
            }
            let host = self
                .transfer
                .as_ref()
                .map(|v| v.host.clone())
                .unwrap_or_default();
            let target = LogTarget::Ssh(host);
            match msg.kind {
                MsgKind::Ready { cwd } => {
                    if let Some(view) = &mut self.transfer {
                        view.link = Link::Up;
                        view.remote.start_at(&cwd);
                    }
                    self.note(target, format!("sftp session up, in {cwd}"));
                    self.pump_remote();
                }
                MsgKind::Listed {
                    dir,
                    listing,
                    error,
                } => {
                    // `ls` on a file lists the file: what was walked into was
                    // never a directory, so back out and say so rather than
                    // showing a folder with one thing in it.
                    if listing.single_file(&dir) {
                        if let Some(view) = &mut self.transfer {
                            view.remote.cancel(&dir);
                        }
                        self.flash(
                            format!("'{}' is a file — Enter on it copies it", sftp::base_name(&dir)),
                            false,
                        );
                        continue;
                    }
                    if let Some(why) = &error {
                        self.note(target, format!("listing {dir}: {why}"));
                    }
                    if let Some(view) = &mut self.transfer {
                        view.remote.apply(&dir, listing, error);
                    }
                    self.pump_remote();
                }
                MsgKind::Transferred { error, took } => {
                    let done = self.transfer.as_mut().and_then(|v| v.in_flight.take());
                    let Some(f) = done else { continue };
                    match error {
                        Some(why) => self.report(target, format!("{}: {why}", f.what), true),
                        None => {
                            self.report(
                                target,
                                format!(
                                    "copied {} ({}) in {}",
                                    f.what,
                                    ui::human_bytes(f.size),
                                    ui::fmt_duration(took)
                                ),
                                false,
                            );
                            // What landed is not in the listing that was drawn
                            // before it existed.
                            self.relist(f.to);
                        }
                    }
                }
                MsgKind::Closed { error } => {
                    if let Some(view) = &mut self.transfer {
                        view.link = Link::Down(error.clone());
                        view.session = None;
                        view.in_flight = None;
                    }
                    self.report(target, error, true);
                }
            }
        }
    }

    /// Once per pass of the main loop while the browser is open: how far a
    /// download has got, and whether a session that never answered is worth
    /// waiting for any longer.
    fn poll_transfer(&mut self) {
        if let Some(view) = &mut self.transfer {
            if let Some(f) = &mut view.in_flight {
                if let Some(path) = &f.watch {
                    if let Ok(md) = std::fs::metadata(path) {
                        f.done = md.len();
                    }
                }
            }
        }
        let stuck = match &self.transfer {
            Some(view) => {
                matches!(view.link, Link::Connecting)
                    && view.opened.elapsed() > SFTP_CONNECT_TIMEOUT
            }
            None => false,
        };
        if !stuck {
            return;
        }
        let host = self.transfer.as_ref().map(|v| v.host.clone()).unwrap_or_default();
        let why = "sftp did not answer — the host is not reachable from here".to_string();
        if let Some(view) = &mut self.transfer {
            if let Some(session) = view.session.take() {
                session.close();
            }
            view.link = Link::Down(why.clone());
        }
        self.report(LogTarget::Ssh(host), why, true);
    }

    /// Ask for whatever the remote pane is now pointing at. Called after
    /// anything that can move it, so the listing follows the typed path just
    /// as the local browser's does.
    fn pump_remote(&mut self) {
        let Some(view) = &mut self.transfer else {
            return;
        };
        if !matches!(view.link, Link::Up) {
            return;
        }
        let want = view.remote.needs();
        if let (Some(dir), Some(session)) = (want, view.session.as_ref()) {
            session.list(&dir);
        }
    }

    /// Read a pane's directory again, after something was written into it.
    fn relist(&mut self, pane: Pane) {
        match pane {
            Pane::Local => {
                if let Some(view) = &mut self.transfer {
                    view.local.refresh();
                }
            }
            Pane::Remote => {
                if let Some(view) = &mut self.transfer {
                    view.remote.mark_stale();
                }
                self.pump_remote();
            }
        }
    }

    fn on_transfer_key(&mut self, key: KeyEvent) {
        // The overwrite question is modal over the browser under it.
        if self.transfer.as_ref().is_some_and(|v| v.confirm.is_some()) {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    let copy = self.transfer.as_mut().and_then(|v| v.confirm.take());
                    if let Some(copy) = copy {
                        self.begin_copy(copy);
                    }
                }
                _ => {
                    if let Some(view) = &mut self.transfer {
                        view.confirm = None;
                    }
                }
            }
            return;
        }
        match key.code {
            // Both panes take text, so `q` is a letter here and Esc is the
            // only way out — the same rule every form in the program follows.
            KeyCode::Esc => {
                self.close_transfer();
                return;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                if let Some(view) = &mut self.transfer {
                    view.focus = view.focus.other();
                }
            }
            KeyCode::Enter => self.transfer_enter(),
            KeyCode::Up => self.move_transfer(-1),
            KeyCode::Down => self.move_transfer(1),
            KeyCode::PageUp => self.move_transfer(-10),
            KeyCode::PageDown => self.move_transfer(10),
            KeyCode::Left => {
                if let Some(view) = &mut self.transfer {
                    match view.focus {
                        Pane::Local => view.local.ascend(),
                        Pane::Remote => view.remote.ascend(),
                    }
                }
            }
            KeyCode::Right => {
                if let Some(view) = &mut self.transfer {
                    match view.focus {
                        Pane::Local => view.local.descend(),
                        Pane::Remote => view.remote.descend(),
                    }
                }
            }
            KeyCode::Backspace => {
                if let Some(view) = &mut self.transfer {
                    match view.focus {
                        Pane::Local => view.local.backspace(),
                        Pane::Remote => view.remote.backspace(),
                    }
                }
            }
            KeyCode::Char(c) => {
                if let Some(view) = &mut self.transfer {
                    match view.focus {
                        Pane::Local => view.local.push(c),
                        Pane::Remote => view.remote.push(c),
                    }
                }
            }
            _ => {}
        }
        self.pump_remote();
    }

    fn move_transfer(&mut self, by: isize) {
        let Some(view) = &mut self.transfer else {
            return;
        };
        for _ in 0..by.unsigned_abs() {
            match (view.focus, by > 0) {
                (Pane::Local, true) => view.local.down(),
                (Pane::Local, false) => view.local.up(),
                (Pane::Remote, true) => view.remote.down(),
                (Pane::Remote, false) => view.remote.up(),
            }
        }
    }

    /// Enter in the browser: walk into a folder, or copy what is selected to
    /// the directory the other pane is showing.
    ///
    /// Worked out first and acted on afterwards, because deciding needs the
    /// view and saying so needs the rest of the application.
    fn transfer_enter(&mut self) {
        let outcome = self.plan_copy();
        match outcome {
            CopyPlan::Nothing => {}
            CopyPlan::Descended => self.pump_remote(),
            CopyPlan::Refused(why, bad) => self.flash(why, bad),
            CopyPlan::Ask(copy) => {
                if let Some(view) = &mut self.transfer {
                    view.confirm = Some(copy);
                }
            }
            CopyPlan::Go(copy) => self.begin_copy(copy),
        }
    }

    /// What Enter in the browser amounts to, decided with the view in hand.
    fn plan_copy(&mut self) -> CopyPlan {
        let Some(view) = &mut self.transfer else {
            return CopyPlan::Nothing;
        };
        let to = view.focus.other();
        let connected = matches!(view.link, Link::Up);
        if view.in_flight.is_some() {
            return CopyPlan::Refused("one copy at a time — this one is still running".into(), false);
        }
        let copy = match view.focus {
            Pane::Local => {
                if !connected {
                    return CopyPlan::Refused("the remote side is not connected".into(), true);
                }
                // A folder is walked into; anything else — and a path typed
                // into a listing that matched nothing — is what to send.
                let Some(path) = view.local.accept() else {
                    return CopyPlan::Nothing;
                };
                let name = std::path::Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.clone());
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                PendingCopy {
                    to,
                    dst: sftp::join_remote(&view.remote.dir, &name),
                    src: path,
                    name,
                    size,
                }
            }
            Pane::Remote => {
                if !connected {
                    return CopyPlan::Refused("the remote side is not connected".into(), true);
                }
                let Some(entry) = view.remote.selected_entry().cloned() else {
                    return CopyPlan::Refused("nothing to copy".into(), false);
                };
                if entry.is_dir() {
                    view.remote.descend();
                    return CopyPlan::Descended;
                }
                // A symlink is copied rather than walked into: `→` is the key
                // that tries to walk into one, and what it points at decides
                // whether that works.
                let src = sftp::join_remote(&view.remote.dir, &entry.name);
                PendingCopy {
                    to,
                    dst: view
                        .local
                        .dir
                        .join(&entry.name)
                        .to_string_lossy()
                        .into_owned(),
                    src,
                    name: entry.name,
                    size: entry.size,
                }
            }
        };
        // What is already there is what the listings say is there: neither
        // side is asked again for something it has only just told us.
        let clash = match to {
            Pane::Local => std::path::Path::new(&copy.dst).exists(),
            Pane::Remote => view.remote.all.iter().any(|e| e.name == copy.name),
        };
        if clash {
            CopyPlan::Ask(copy)
        } else {
            CopyPlan::Go(copy)
        }
    }

    /// Send the copy and start watching it.
    fn begin_copy(&mut self, copy: PendingCopy) {
        let what = copy.what();
        let sent = match &mut self.transfer {
            Some(view) => match view.session.as_ref() {
                Some(session) => {
                    match copy.to {
                        Pane::Remote => session.put(&copy.src, &copy.dst),
                        Pane::Local => session.get(&copy.src, &copy.dst),
                    }
                    view.in_flight = Some(InFlight {
                        what: what.clone(),
                        to: copy.to,
                        size: copy.size,
                        // Only a download is a file of ours to watch grow.
                        watch: matches!(copy.to, Pane::Local)
                            .then(|| PathBuf::from(&copy.dst)),
                        done: 0,
                        started: Instant::now(),
                    });
                    Some(view.host.clone())
                }
                None => None,
            },
            None => None,
        };
        match sent {
            Some(host) => self.note(LogTarget::Ssh(host), format!("copying {what}")),
            None => self.flash("the remote side is not connected", true),
        }
    }

    // -----------------------------------------------------------------------
    // Pickers
    // -----------------------------------------------------------------------

    /// `Ctrl+O` opens a picker for the field under the cursor: the file
    /// browser where the field holds a path, the list picker where it holds
    /// one of a list — and a line saying so where it holds neither, so the key
    /// means the same thing everywhere rather than being dead on most fields.
    fn open_field_picker(&mut self) {
        if let Some(current) = self.active_path_value() {
            self.browser = Some(FileBrowser::open(&current));
            return;
        }
        let Some((target, title)) = self.active_chooser_field() else {
            self.flash(
                "Ctrl+O opens a picker — this field has no list behind it",
                false,
            );
            return;
        };
        let choices = self.choices_for(target);
        if choices.is_empty() {
            self.flash(
                format!("nothing to pick: no {} is configured yet", target.subject()),
                false,
            );
            return;
        }
        let current = self.chooser_value(target);
        self.chooser = Some((target, Chooser::open(title, choices, &current)));
    }

    /// Which list the field under the cursor picks from, and what the popup
    /// calls it.
    fn active_chooser_field(&self) -> Option<(ChooserTarget, &'static str)> {
        if matches!(self.form_mode, FormMode::Add | FormMode::Edit(_)) {
            return match self.form.field() {
                FormField::SshHost => Some((ChooserTarget::TunnelSshHost, "ssh host")),
                FormField::RequiresVpn => Some((ChooserTarget::TunnelVpn, "requires VPN")),
                FormField::DependsOn => Some((ChooserTarget::TunnelDep, "requires tunnel")),
                _ => None,
            };
        }
        if matches!(self.ssh_mode, SshMode::Add | SshMode::Edit(_)) {
            return match self.ssh_form.field() {
                SshField::RequiresVpn => Some((ChooserTarget::SshVpn, "requires VPN")),
                SshField::DependsOn => Some((ChooserTarget::SshDep, "requires tunnel")),
                _ => None,
            };
        }
        if matches!(self.rdp_mode, RdpMode::Add | RdpMode::Edit(_)) {
            return match self.rdp_form.field() {
                RdpField::RequiresVpn => Some((ChooserTarget::RdpVpn, "requires VPN")),
                RdpField::DependsOn => Some((ChooserTarget::RdpDep, "requires tunnel")),
                _ => None,
            };
        }
        if let Some(form) = &self.run_form {
            return (form.field() == RunField::Script).then_some((ChooserTarget::Script, "script"));
        }
        None
    }

    fn choices_for(&self, target: ChooserTarget) -> Vec<Choice> {
        match target {
            ChooserTarget::TunnelSshHost => self.ssh_host_choices(),
            ChooserTarget::TunnelVpn => self.form.vpn.choices(),
            ChooserTarget::TunnelDep => self.form.dep.choices(),
            ChooserTarget::SshVpn => self.ssh_form.vpn.choices(),
            ChooserTarget::SshDep => self.ssh_form.dep.choices(),
            ChooserTarget::RdpVpn => self.rdp_form.vpn.choices(),
            ChooserTarget::RdpDep => self.rdp_form.dep.choices(),
            ChooserTarget::Script => scripts::choices(
                &scripts::catalog(
                    &self.paths.scripts_dir,
                    &self.paths.repos_dir,
                    &self.app_config.scripts.repos,
                ),
                &self.app_config.scripts.repos,
            ),
        }
    }

    fn chooser_value(&self, target: ChooserTarget) -> String {
        match target {
            ChooserTarget::TunnelSshHost => self.form.ssh_host.clone(),
            ChooserTarget::TunnelVpn => self.form.vpn.value(),
            ChooserTarget::TunnelDep => self.form.dep.value(),
            ChooserTarget::SshVpn => self.ssh_form.vpn.value(),
            ChooserTarget::SshDep => self.ssh_form.dep.value(),
            ChooserTarget::RdpVpn => self.rdp_form.vpn.value(),
            ChooserTarget::RdpDep => self.rdp_form.dep.value(),
            ChooserTarget::Script => self
                .run_form
                .as_ref()
                .and_then(|f| f.script.as_ref())
                .map(|s| s.id.clone())
                .unwrap_or_default(),
        }
    }

    /// The SSH tab's hosts, as a tunnel's "SSH host" field stores them. The
    /// field still takes anything ssh resolves itself, so this only ever
    /// writes into it — nothing here rejects what was typed.
    fn ssh_host_choices(&self) -> Vec<Choice> {
        self.ssh_hosts
            .iter()
            .map(|h| Choice::in_folder(ssh_entry_ref(&h.name), &h.name, &h.group))
            .collect()
    }

    fn on_chooser_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.chooser = None;
            return;
        }
        let picked = {
            let Some((_, c)) = self.chooser.as_mut() else {
                return;
            };
            match key.code {
                KeyCode::Down | KeyCode::Tab => {
                    c.down();
                    None
                }
                KeyCode::Up | KeyCode::BackTab => {
                    c.up();
                    None
                }
                // Left and right walk the tree; there is no cursor to move.
                KeyCode::Right => {
                    c.descend();
                    None
                }
                KeyCode::Left => {
                    c.ascend();
                    None
                }
                KeyCode::Backspace => {
                    c.backspace();
                    None
                }
                KeyCode::Enter => c.accept(),
                // Ctrl+O opened this; don't type an o with it.
                KeyCode::Char(_) if key.modifiers.contains(KeyModifiers::CONTROL) => None,
                KeyCode::Char(ch) => {
                    c.push(ch);
                    None
                }
                _ => None,
            }
        };
        let Some(value) = picked else {
            return;
        };
        if let Some((target, _)) = self.chooser.take() {
            match target {
                ChooserTarget::TunnelSshHost => self.form.ssh_host = value,
                ChooserTarget::TunnelVpn => self.form.vpn.set(&value),
                ChooserTarget::TunnelDep => self.form.dep.set(&value),
                ChooserTarget::SshVpn => self.ssh_form.vpn.set(&value),
                ChooserTarget::SshDep => self.ssh_form.dep.set(&value),
                ChooserTarget::RdpVpn => self.rdp_form.vpn.set(&value),
                ChooserTarget::RdpDep => self.rdp_form.dep.set(&value),
                ChooserTarget::Script => self.pick_script(&value),
            }
        }
    }

    /// The value of the path field under the cursor, if the field takes a path.
    fn active_path_value(&self) -> Option<String> {
        if matches!(self.ssh_mode, SshMode::Add | SshMode::Edit(_)) {
            return (self.ssh_form.field() == SshField::KeyPath)
                .then(|| self.ssh_form.key_path.clone());
        }
        if matches!(self.vpn_mode, VpnMode::Form { .. }) {
            let spec = self.vpn_form.field()?;
            return (spec.id == "config_path")
                .then(|| self.vpn_form.str_value("config_path").to_string());
        }
        None
    }

    fn on_browser_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.browser = None;
            return;
        }
        let picked = {
            let Some(b) = self.browser.as_mut() else {
                return;
            };
            match key.code {
                KeyCode::Down | KeyCode::Tab => {
                    b.down();
                    None
                }
                KeyCode::Up | KeyCode::BackTab => {
                    b.up();
                    None
                }
                // Left and right walk the tree; there is no cursor to move.
                KeyCode::Right => {
                    b.descend();
                    None
                }
                KeyCode::Left => {
                    b.ascend();
                    None
                }
                KeyCode::Backspace => {
                    b.backspace();
                    None
                }
                KeyCode::Enter => b.accept(),
                // Ctrl+O opened this; don't type an o with it.
                KeyCode::Char(_) if key.modifiers.contains(KeyModifiers::CONTROL) => None,
                KeyCode::Char(c) => {
                    b.push(c);
                    None
                }
                _ => None,
            }
        };
        if let Some(path) = picked {
            self.browser = None;
            if let Some(text) = self.active_form_text_mut() {
                *text = path;
            }
        }
    }

    /// The text field of whichever form the picker was opened from.
    fn active_form_text_mut(&mut self) -> Option<&mut String> {
        if matches!(self.ssh_mode, SshMode::Add | SshMode::Edit(_)) {
            return self.ssh_form.active_text_mut();
        }
        if matches!(self.vpn_mode, VpnMode::Form { .. }) {
            return self.vpn_form.active_text_mut();
        }
        None
    }

    // -----------------------------------------------------------------------
    // Scripts and container shells
    //
    // `!` opens one form for both. A script is fed to its interpreter on stdin
    // over the host's ssh or a container's `docker exec -i`, and its output
    // fills a ring the log pane shows; a shell gets a terminal, the same way
    // an ssh session does. See `scripts.rs` for why stdin.
    // -----------------------------------------------------------------------

    /// `!` on the SSH tab.
    fn open_selected_run(&mut self) {
        match self.ssh_rows.get(self.ssh_selected) {
            Some(RowItem::Item(i)) => {
                let name = self.ssh_hosts[*i].name.clone();
                self.open_run_form(RunSubject::Host(name));
            }
            Some(RowItem::Group(_)) => {
                self.flash("a script runs on one host at a time — pick a host", false)
            }
            None => self.flash("no ssh host is configured yet", true),
        }
    }

    /// `!` on the Docker tab: only a container has anything to run in.
    fn open_container_run(&mut self) {
        let engine = self.docker.current_row().engine().clone();
        let Some(c) = self.docker.selected_container().cloned() else {
            let why = match self.docker.current_row() {
                DockerRow::Engine(Engine::Ssh(n)) => {
                    format!("to run on '{n}' itself, use ! on the SSH tab — → picks a container here")
                }
                DockerRow::Stack(..) => "a script runs in one container — → picks one".to_string(),
                DockerRow::Engine(Engine::Local) => {
                    "a script runs in a container — open the engine and pick one".to_string()
                }
            };
            self.flash(why, false);
            return;
        };
        self.open_run_form(RunSubject::Container {
            engine,
            name: c.name.clone(),
            project: c.project.clone(),
        });
    }

    /// Open the form as it was last submitted for this subject, and go
    /// straight to the library when there is no script to show yet.
    fn open_run_form(&mut self, subject: RunSubject) {
        let mut form = self
            .run_memory
            .get(&subject.target())
            .cloned()
            .unwrap_or_else(|| RunForm::new(subject));
        form.error = None;
        form.field = 0;
        // Read again: the file may have changed, or a sync moved it.
        if let Some(id) = form.script.as_ref().map(|s| s.id.clone()) {
            form.script = self.load_script(&id).ok();
        }
        // Straight to the library, every time: the last script is selected in
        // it, so running it again is still only Enter twice.
        let pick = !form.shell;
        if pick {
            form.focus(RunField::Script);
        }
        self.run_form = Some(form);
        self.sync_repos();
        if pick {
            self.open_field_picker();
        }
    }

    fn load_script(&self, id: &str) -> Result<scripts::Script, String> {
        scripts::load(
            id,
            &self.paths.scripts_dir,
            &self.paths.repos_dir,
            &self.app_config.scripts.repos,
        )
    }

    /// What the chooser handed back, into the form.
    fn pick_script(&mut self, id: &str) {
        let loaded = self.load_script(id);
        if let Some(form) = &mut self.run_form {
            match loaded {
                Ok(s) => {
                    form.script = Some(s);
                    form.error = None;
                    form.focus(RunField::Args);
                }
                Err(e) => form.error = Some(e),
            }
        }
    }

    /// Bring every repository that has not been looked at for a while up to
    /// date, on threads. Only ever from `!`: a configured repository costs
    /// nothing until a script is about to be picked.
    fn sync_repos(&mut self) {
        for repo in self.app_config.scripts.repos.clone() {
            let st = self.repo_sync.entry(repo.name.clone()).or_default();
            if st.busy || st.at.is_some_and(|t| t.elapsed() < REPO_SYNC_EVERY) {
                continue;
            }
            st.busy = true;
            st.at = Some(Instant::now());
            self.note(
                LogTarget::Program,
                format!(
                    "scripts: bringing '{}' up to date from {}",
                    repo.name,
                    scripts::display_url(&repo.url)
                ),
            );
            let dir = scripts::repo_dir(&self.paths.repos_dir, &repo);
            scripts::spawn_sync(repo, dir, Arc::clone(&self.git_log), self.script_tx.clone());
        }
    }

    fn on_run_form_key(&mut self, key: KeyEvent) {
        let Some(form) = self.run_form.as_mut() else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.run_form = None,
            KeyCode::Enter => self.submit_run_form(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Left | KeyCode::Right if form.field() == RunField::Mode => form.toggle_mode(),
            KeyCode::Left | KeyCode::Right if form.field() == RunField::Script => {
                self.open_field_picker()
            }
            KeyCode::Backspace => {
                if let Some(text) = form.active_text_mut() {
                    text.pop();
                }
            }
            KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.open_field_picker()
            }
            KeyCode::Char(c) => match form.field() {
                RunField::Mode => form.toggle_mode(),
                // Typing on the script field is searching the whole library,
                // not the folder the current script happens to be in.
                RunField::Script => {
                    self.open_field_picker();
                    if let Some((_, chooser)) = &mut self.chooser {
                        chooser.to_top();
                        chooser.push(c);
                    }
                }
                _ => {
                    if let Some(text) = form.active_text_mut() {
                        text.push(c);
                    }
                }
            },
            _ => {}
        }
    }

    /// The command lines the form would run, built by the functions that run
    /// them — so what the form shows before Enter is exactly what Enter does.
    fn plan_run(&self, form: &RunForm) -> Result<RunPlan, String> {
        let helper = &self.ssh_password_helper;
        match &form.subject {
            RunSubject::Host(name) => {
                let host = self
                    .ssh_hosts
                    .iter()
                    .find(|h| &h.name == name)
                    .ok_or_else(|| format!("ssh host '{name}' is gone"))?;
                let script = form.script.clone().ok_or("pick a script first")?;
                let words = scripts::remote_words(&script.body, &scripts::split_args(&form.args)?);
                let argv = ssh::remote_argv(host, helper, &scripts::remote_line(&words), false);
                Ok(RunPlan::Script(scripts::Launch {
                    on: form.subject.target(),
                    script,
                    argv,
                    password: host.password.clone(),
                    user: String::new(),
                }))
            }
            RunSubject::Container { engine, name, .. } => {
                let host = self.docker_host(engine);
                if matches!(engine, Engine::Ssh(_)) && host.is_none() {
                    return Err(format!("ssh host '{}' is gone", engine.label()));
                }
                if form.user.trim().contains(char::is_whitespace) {
                    return Err("a user is one word: a name or uid, and :group or :gid".into());
                }
                let password = host.map(|h| h.password.clone()).unwrap_or_default();
                if form.shell {
                    let command = if form.shell_cmd.trim().is_empty() {
                        vec!["sh".to_string(), "-c".to_string(), AUTO_SHELL.to_string()]
                    } else {
                        scripts::split_args(&form.shell_cmd)?
                    };
                    let args = docker::exec_args(name, &form.user, true, &command);
                    return Ok(RunPlan::Shell(ShellLaunch {
                        target: form.subject.target(),
                        argv: docker::interactive_command_line(engine, host, helper, &args),
                        password,
                    }));
                }
                let script = form.script.clone().ok_or("pick a script first")?;
                let words = scripts::remote_words(&script.body, &scripts::split_args(&form.args)?);
                let args = docker::exec_args(name, &form.user, false, &words);
                Ok(RunPlan::Script(scripts::Launch {
                    on: form.subject.target(),
                    script,
                    argv: self.docker_argv(engine, &args),
                    password,
                    user: form.user.trim().to_string(),
                }))
            }
        }
    }

    /// The form's command line as the preview shows it, or why there is none.
    pub fn run_preview(&self, form: &RunForm) -> Result<String, String> {
        let argv = match self.plan_run(form)? {
            RunPlan::Script(l) => l.argv,
            RunPlan::Shell(s) => s.argv,
        };
        Ok(report::redact(&report::command_line(&argv)))
    }

    fn submit_run_form(&mut self) {
        let Some(form) = self.run_form.clone() else {
            return;
        };
        if !form.shell && form.script.is_none() {
            if let Some(f) = &mut self.run_form {
                f.focus(RunField::Script);
            }
            self.open_field_picker();
            return;
        }
        let refuse = |app: &mut Self, why: String| {
            if let Some(f) = &mut app.run_form {
                f.error = Some(why);
            }
        };
        if let RunSubject::Container { engine, name, .. } = &form.subject {
            if let Some(why) = self.docker_unreachable(engine) {
                return refuse(self, why);
            }
            let state = self
                .docker
                .get(engine)
                .and_then(|st| st.containers.iter().find(|c| &c.name == name))
                .map(|c| c.state.clone());
            match state.as_deref() {
                Some("running") => {}
                Some(other) => {
                    return refuse(
                        self,
                        format!("'{name}' is {other} — docker exec needs it running"),
                    )
                }
                None => return refuse(self, format!("'{name}' is no longer listed")),
            }
        }
        let plan = match self.plan_run(&form) {
            Ok(p) => p,
            Err(e) => return refuse(self, e),
        };
        self.run_memory.insert(form.subject.target(), form.clone());
        self.run_form = None;
        match (plan, &form.subject) {
            (RunPlan::Shell(shell), _) => self.shell_launch.push_back(shell),
            // A host is reached through its chain, like a login or a transfer.
            (RunPlan::Script(launch), RunSubject::Host(name)) => {
                self.pending_runs.retain(|(h, _)| h != name);
                self.pending_runs.push((name.clone(), launch));
                self.activate(vec![Step::Script(name.clone())]);
            }
            // A container is reached through its engine, which is up — the
            // container was listed through it a moment ago.
            (RunPlan::Script(launch), RunSubject::Container { .. }) => self.start_run(launch),
        }
    }

    fn start_run(&mut self, launch: scripts::Launch) {
        self.script_next += 1;
        let id = self.script_next;
        let name = launch.script.name().to_string();
        let target = LogTarget::script(launch.on.clone(), &name, id);
        let subject = self
            .run_memory
            .get(&launch.on)
            .map(|form| form.subject.clone());
        self.note(
            target.clone(),
            format!(
                "running {name} from {}: {}",
                launch.script.origin(),
                report::command_line(&launch.argv)
            ),
        );
        match scripts::start(id, launch, &self.ssh_password_helper, self.script_tx.clone()) {
            Ok(run) => {
                self.script_runs.push(run);
                // Only finished runs are dropped, and the oldest first.
                while self.script_runs.len() > RUNS_KEPT {
                    match self.script_runs.iter().position(|r| !r.running()) {
                        Some(i) => {
                            self.script_runs.remove(i);
                        }
                        None => break,
                    }
                }
                let mut pane = LogPane::new(target);
                pane.back_to_form = subject;
                self.log_pane = Some(pane);
            }
            Err(e) => self.report(target, format!("{name}: {e}"), true),
        }
    }

    fn drain_scripts(&mut self) {
        while let Ok(msg) = self.script_rx.try_recv() {
            match msg {
                ScriptMsg::Finished { id, result } => {
                    let Some(run) = self.script_runs.iter_mut().find(|r| r.id == id) else {
                        continue;
                    };
                    run.finish(result);
                    let Some(outcome) = run.outcome.clone() else {
                        continue;
                    };
                    let msg = format!(
                        "{} {} after {}",
                        run.script,
                        outcome.label(),
                        ui::fmt_duration(outcome.duration)
                    );
                    let target = run.target.clone();
                    self.report(target, msg, outcome.failed());
                }
                ScriptMsg::Synced { repo, result } => {
                    let st = self.repo_sync.entry(repo.clone()).or_default();
                    st.busy = false;
                    match result {
                        Ok(()) => {
                            st.error = None;
                            let at = self
                                .app_config
                                .scripts
                                .repos
                                .iter()
                                .find(|r| r.name == repo)
                                .and_then(|r| {
                                    scripts::head_commit(&scripts::repo_dir(&self.paths.repos_dir, r))
                                })
                                .unwrap_or_else(|| "?".into());
                            self.note(LogTarget::Program, format!("scripts: '{repo}' is at {at}"));
                            self.refresh_script_chooser();
                        }
                        Err(e) => {
                            st.error = Some(e.clone());
                            self.journal
                                .fail(LogTarget::Program, format!("scripts: syncing '{repo}': {e}"));
                        }
                    }
                }
            }
        }
    }

    /// A sync that lands while the library is open puts what it fetched in
    /// front of the user, with what they had typed still typed.
    fn refresh_script_chooser(&mut self) {
        let Some((ChooserTarget::Script, old)) = &self.chooser else {
            return;
        };
        let filter = old.filter.clone();
        let mut fresh = Chooser::open(
            "script",
            self.choices_for(ChooserTarget::Script),
            &self.chooser_value(ChooserTarget::Script),
        );
        for c in filter.chars() {
            fresh.push(c);
        }
        self.chooser = Some((ChooserTarget::Script, fresh));
    }

    pub fn script_run(&self, target: &LogTarget) -> Option<&scripts::Run> {
        let LogTarget::Script { run, .. } = target else {
            return None;
        };
        self.script_runs.iter().find(|r| r.id == *run)
    }

    /// `Enter` in a running script's pane.
    fn stop_run_in_pane(&mut self) {
        let Some(target) = self.log_pane.as_ref().map(|p| p.target.clone()) else {
            return;
        };
        match self.script_run(&target) {
            Some(run) if run.running() => {
                run.stop();
                self.report(target, "stopping the script", false);
            }
            _ => {}
        }
    }

    /// Give a container shell a terminal: a window of its own, or this one —
    /// the same choice, made the same way, as for an ssh session.
    fn run_shell(&mut self, terminal: &mut Tui, launch: ShellLaunch) -> Result<()> {
        let line = report::command_line(&launch.argv);
        let target = launch.target.clone();
        self.note(
            target.clone(),
            format!("shell in {}: {line}", self.ssh_launcher.label()),
        );
        let helper = self.ssh_password_helper.clone();
        if let ssh::Launch::Window(term) = self.ssh_launcher.clone() {
            match ssh::spawn_window(&launch.argv, &launch.password, &term, &helper) {
                Ok(session) => {
                    self.shell_windows.push((target.clone(), session));
                    self.report(target, format!("shell opened in a new {} window", term.name()), false);
                }
                Err(e) => self.report(target, format!("shell: {e:#}"), true),
            }
            return Ok(());
        }
        crate::suspend_terminal(terminal)?;
        println!("── controlcenter: {} ──", report::redact(&line));
        let result = ssh::run_attached(&launch.argv, &launch.password, &helper);
        crate::resume_terminal(terminal)?;
        match result {
            Ok(outcome) => self.report(
                target,
                format!(
                    "shell {} after {}",
                    outcome.label(),
                    ui::fmt_duration(outcome.duration)
                ),
                outcome.failed(),
            ),
            Err(e) => self.report(target, format!("shell: {e:#}"), true),
        }
        Ok(())
    }

    fn poll_shell_windows(&mut self) {
        let mut finished = Vec::new();
        self.shell_windows.retain_mut(|(target, s)| match s.poll() {
            Some(outcome) => {
                finished.push((target.clone(), outcome));
                false
            }
            None => true,
        });
        for (target, outcome) in finished {
            self.journal.note(
                target,
                format!(
                    "shell {} after {}",
                    outcome.label(),
                    ui::fmt_duration(outcome.duration)
                ),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Dependency plans
    // -----------------------------------------------------------------------

    /// A read-only view of everything the plan builder needs.
    fn catalog(&self) -> Catalog<'_> {
        Catalog {
            tunnels: &self.tunnels,
            ssh_hosts: &self.ssh_hosts,
            rdp_conns: &self.rdp_conns,
        }
    }

    /// The chain a connection would run through, for the details panels.
    pub fn chain_of(&self, step: Step) -> Result<Vec<String>, String> {
        Ok(self.plan_for(step)?.iter().map(Step::short).collect())
    }

    /// The steps a connection would be brought up through, itself last. What
    /// the details panels show as a chain, and what a report scopes itself to.
    pub fn plan_for(&self, step: Step) -> Result<Vec<Step>, String> {
        self.catalog().build_plan(vec![step])
    }

    /// Start a plan for the given targets, or report why it cannot be built.
    fn activate(&mut self, targets: Vec<Step>) {
        if let Some(act) = &self.activation {
            self.flash(
                format!("busy: {} ({})", act.target, act.progress()),
                true,
            );
            return;
        }
        let target = match targets.as_slice() {
            [one] => one.describe(),
            many => format!("{} connections", many.len()),
        };
        let steps = match self.catalog().build_plan(targets) {
            Ok(s) => s,
            Err(e) => {
                self.report(LogTarget::Program, format!("{target}: {e}"), true);
                return;
            }
        };
        self.note(
            LogTarget::Program,
            format!(
                "activating {target}: {}",
                steps.iter().map(Step::short).collect::<Vec<_>>().join(" → ")
            ),
        );
        self.activation = Some(Activation {
            total: steps.len(),
            steps: steps.into(),
            waiting: None,
            target,
            done: 0,
            started: Vec::new(),
            approved: None,
        });
        self.advance_activation();
    }

    // -----------------------------------------------------------------------
    // Running a plan
    // -----------------------------------------------------------------------

    /// The profile a provider currently has up.
    pub fn active_vpn_profile(&self, provider: ProviderId) -> Option<String> {
        self.vpn.get(provider).active_profile().map(str::to_string)
    }

    /// Whether a VPN already satisfies the requirement.
    pub fn vpn_satisfied(&self, want: &str) -> bool {
        let Some(req) = parse_vpn_requirement(want) else {
            return true;
        };
        let Some(provider) = req.provider else {
            // Any VPN at all will do.
            return self.vpn.providers.iter().any(|p| p.status.connected);
        };
        let state = self.vpn.get(provider);
        if !state.status.connected {
            return false;
        }
        match &req.profile {
            None => true,
            Some(name) => {
                // WireGuard and OpenVPN can hold several at once, so the profile
                // list is the truth there, not a single "active" field.
                state
                    .stored()
                    .any(|p| p.active && profile_covers(provider, name, &p.name))
                    || state
                        .active_profile()
                        .is_some_and(|up| profile_covers(provider, name, up))
            }
        }
    }

    /// Which provider a bare `*` requirement should bring up. NetBird first,
    /// because that is what `*` meant when it was the only provider; otherwise
    /// the only unambiguous choice there is.
    fn provider_for_any_vpn(&self) -> Result<(ProviderId, Option<String>), String> {
        if self.vpn.get(ProviderId::Netbird).installed {
            return Ok((ProviderId::Netbird, None));
        }
        let candidates: Vec<&ProviderState> = self
            .vpn
            .providers
            .iter()
            .filter(|p| p.installed && p.sole_profile().is_some())
            .collect();
        match candidates.as_slice() {
            [only] => Ok((only.id, only.sole_profile())),
            [] => Err("no VPN client is installed".into()),
            _ => Err("several VPNs could satisfy '*' — name one, e.g. wireguard:home".into()),
        }
    }

    fn step_state(&self, step: &Step) -> StepState {
        match step {
            Step::Vpn(req) => {
                if self.vpn_satisfied(req) {
                    return StepState::Ready;
                }
                match parse_vpn_requirement(req).and_then(|r| r.provider) {
                    Some(id) => {
                        let state = self.vpn.get(id);
                        if !state.installed {
                            StepState::Failed(format!("{} is not installed", id.slug()))
                        } else if let Some(e) = &state.error {
                            StepState::Failed(e.clone())
                        } else {
                            StepState::Waiting
                        }
                    }
                    None if !self.vpn.any_installed() => {
                        StepState::Failed("no VPN client is installed".into())
                    }
                    None => StepState::Waiting,
                }
            }
            Step::Tunnel(name) => match self.active.get(name) {
                Some(a) => match a.status {
                    Status::Up => StepState::Ready,
                    Status::Connecting => StepState::Waiting,
                    Status::Failed => StepState::Failed(
                        a.error.clone().unwrap_or_else(|| "tunnel failed".into()),
                    ),
                },
                None => StepState::Waiting,
            },
            // Terminal steps are never waited on.
            Step::Ssh(_)
            | Step::Transfer(_)
            | Step::Docker(_)
            | Step::Script(_)
            | Step::Rdp { .. } => StepState::Ready,
        }
    }

    /// How long a step may take before the plan gives up. `netbird up` can sit
    /// through a login, so it gets much longer than an ssh forward — and longer
    /// again while the login is genuinely in front of somebody, because what the
    /// step is waiting for then is a person and not a client.
    fn step_timeout(&self, step: &Step) -> Duration {
        match step {
            Step::Vpn(_) if self.awaiting_login(step) => VPN_LOGIN_TIMEOUT,
            Step::Vpn(_) => VPN_TIMEOUT,
            _ => DEPENDENCY_TIMEOUT,
        }
    }

    /// Whether the client this step needs is sitting on a browser login.
    fn awaiting_login(&self, step: &Step) -> bool {
        let Step::Vpn(req) = step else {
            return false;
        };
        match parse_vpn_requirement(req).and_then(|p| p.provider) {
            Some(id) => self.vpn.get(id).sso.is_some(),
            // "any VPN" is whichever one the plan picked, and only one client
            // can be waiting on a login at a time in practice.
            None => self.vpn.providers.iter().any(|p| p.sso.is_some()),
        }
    }

    /// Begin a step.
    fn start_step(&mut self, step: &Step) -> StartOutcome {
        match step {
            Step::Vpn(req) => {
                let parsed = parse_vpn_requirement(req);
                let Some(parsed) = parsed else {
                    return StartOutcome::Failed("empty VPN requirement".into());
                };
                let (id, profile) = match parsed.provider {
                    Some(id) => (id, parsed.profile.clone()),
                    // "any VPN": choose one rather than guess between several.
                    None => match self.provider_for_any_vpn() {
                        Ok(choice) => choice,
                        Err(e) => return StartOutcome::Failed(e),
                    },
                };
                if !self.vpn.get(id).installed {
                    return StartOutcome::Failed(format!("{} is not installed", id.slug()));
                }
                if id == ProviderId::Openvpn {
                    let Some(name) = profile else {
                        return StartOutcome::Failed(
                            "openvpn needs a named profile, e.g. openvpn:work".into(),
                        );
                    };
                    self.start_openvpn(&name);
                    return match self.ovpn_active.contains_key(&name) {
                        true => StartOutcome::Started,
                        false => StartOutcome::Failed(format!("openvpn '{name}' would not start")),
                    };
                }
                if self.vpn.get(id).busy.is_some() {
                    // Another action on this provider is still running.
                    return StartOutcome::Retry;
                }
                // wg-quick and tailscale need to be told which profile; netbird
                // can just be brought up on whatever it already has selected.
                let profile = match (profile, id) {
                    (Some(p), _) => Some(p),
                    (None, ProviderId::Netbird) => None,
                    (None, _) => match self.vpn.get(id).sole_profile() {
                        Some(only) => Some(only),
                        None => {
                            return StartOutcome::Failed(format!(
                                "{} needs a named profile, e.g. {}:<name>",
                                id.slug(),
                                id.slug()
                            ))
                        }
                    },
                };
                let desc = match &profile {
                    Some(p) => format!("bringing up '{p}'"),
                    None => "connecting".to_string(),
                };
                let tx = self.vpn_tx.clone();
                let result = {
                    let env = self.vpn_env(id);
                    vpn::connect(id, tx, env, profile.as_deref())
                };
                let target = LogTarget::Vpn(id, profile.unwrap_or_default());
                match result {
                    Ok(ran) => {
                        let state = self.vpn.get_mut(id);
                        state.error = None;
                        state.busy = Some(desc);
                        for cmd in ran {
                            self.note(target.clone(), format!("ran: {cmd}"));
                        }
                        StartOutcome::Started
                    }
                    Err(e) => StartOutcome::Failed(e),
                }
            }
            Step::Tunnel(name) => {
                let Some(idx) = self.tunnels.iter().position(|t| t.name == *name) else {
                    return StartOutcome::Failed(format!("tunnel '{name}' no longer exists"));
                };
                // A dead tunnel is replaced rather than waited on.
                if matches!(
                    self.active.get(name).map(|a| a.status),
                    Some(Status::Failed)
                ) {
                    self.stop_tunnel(name);
                }
                self.start_tunnel(idx);
                if !self.active.contains_key(name) {
                    // start_tunnel already flashed the reason (usually a bind error).
                    return StartOutcome::Failed(format!("tunnel '{name}' could not be started"));
                }
                if let Some(act) = &mut self.activation {
                    act.started.push(name.clone());
                }
                StartOutcome::Started
            }
            Step::Ssh(name) => {
                if self.ssh_hosts.iter().any(|h| &h.name == name) {
                    self.ssh_launch.push_back(name.clone());
                    StartOutcome::Started
                } else {
                    StartOutcome::Failed(format!("ssh host '{name}' is gone"))
                }
            }
            Step::Transfer(name) => {
                if self.ssh_hosts.iter().any(|h| &h.name == name) {
                    self.open_transfer(&name.clone());
                    StartOutcome::Started
                } else {
                    StartOutcome::Failed(format!("ssh host '{name}' is gone"))
                }
            }
            Step::Docker(name) => {
                let engine = Engine::Ssh(name.clone());
                match self.docker.get_mut(&engine) {
                    Some(st) => {
                        st.blocked = None;
                        st.polled_at = None;
                        StartOutcome::Started
                    }
                    None => StartOutcome::Failed(format!(
                        "ssh host '{name}' is gone, or no longer runs docker"
                    )),
                }
            }
            Step::Script(name) => {
                let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_runs)
                    .into_iter()
                    .partition(|(host, _)| host == name);
                self.pending_runs = rest;
                if mine.is_empty() {
                    return StartOutcome::Failed(format!("nothing is waiting to run on '{name}'"));
                }
                for (_, launch) in mine {
                    self.start_run(launch);
                }
                StartOutcome::Started
            }
            Step::Rdp { name, password } => {
                self.spawn_rdp(&name.clone(), &password.clone());
                StartOutcome::Started
            }
        }
    }

    /// Whatever is already running that this step cannot coexist with.
    fn step_conflict(&self, step: &Step) -> Option<ConflictPrompt> {
        match step {
            Step::Vpn(req) => {
                // Only providers that can hold one profile at a time conflict.
                // WireGuard interfaces and OpenVPN sessions coexist happily.
                let parsed = parse_vpn_requirement(req)?;
                let id = parsed.provider.filter(|p| p.exclusive())?;
                let wanted = parsed.profile?;
                let current = self.active_vpn_profile(id)?;
                if profile_covers(id, &wanted, &current) {
                    return None;
                }
                // Switching profiles cuts anything that asked for the old one.
                let old = format!("{}:{current}", id.slug());
                let (stop_tunnels, stop_rdp) = self.catalog().riders_cut_by(
                    &old,
                    req,
                    &|name| self.active.contains_key(name),
                    &|name| self.rdp_running(name),
                );
                // Nothing rides on the profile going down, so the switch is
                // simply what was asked for: do it rather than ask again.
                if stop_tunnels.is_empty() && stop_rdp.is_empty() {
                    return None;
                }
                Some(ConflictPrompt {
                    step: step.clone(),
                    resource: format!("the active {} profile", id.slug()),
                    stop_tunnels,
                    stop_rdp,
                    note: Some(format!(
                        "{} profile '{current}' → '{wanted}'",
                        id.slug()
                    )),
                })
            }
            Step::Tunnel(name) => {
                let idx = self.tunnels.iter().position(|t| &t.name == name)?;
                let (conflicting, binding) = self.conflicting_active(idx);
                if conflicting.is_empty() {
                    return None;
                }
                Some(ConflictPrompt {
                    step: step.clone(),
                    resource: binding,
                    stop_tunnels: conflicting,
                    stop_rdp: Vec::new(),
                    note: None,
                })
            }
            Step::Rdp { name, .. } => {
                let conn = self.rdp_conns.iter().find(|c| &c.name == name)?;
                let target = conn.target_summary();
                // A second session to the same machine normally throws the
                // first one off, so make that the user's choice.
                let stop_rdp: Vec<String> = self
                    .rdp_conns
                    .iter()
                    .filter(|c| {
                        &c.name != name && c.target_summary() == target && self.rdp_running(&c.name)
                    })
                    .map(|c| c.name.clone())
                    .collect();
                if stop_rdp.is_empty() {
                    return None;
                }
                Some(ConflictPrompt {
                    step: step.clone(),
                    resource: target,
                    stop_tunnels: Vec::new(),
                    stop_rdp,
                    note: None,
                })
            }
            Step::Ssh(_) | Step::Transfer(_) | Step::Docker(_) | Step::Script(_) => None,
        }
    }

    pub fn rdp_running(&self, name: &str) -> bool {
        matches!(
            self.rdp_active.get(name).map(|a| a.status),
            Some(RdpStatus::Running)
        )
    }

    /// Active tunnels that bind the same endpoint as tunnel `idx`.
    pub fn conflicting_active(&self, idx: usize) -> (Vec<String>, String) {
        let Some(t) = self.tunnels.get(idx) else {
            return (Vec::new(), String::new());
        };
        let mut names = Vec::new();
        let mut binding = String::new();
        for (i, other) in self.tunnels.iter().enumerate() {
            if i == idx || !self.active.contains_key(&other.name) {
                continue;
            }
            if let Some(b) = tunnel_conflict(t, other) {
                binding = b;
                names.push(other.name.clone());
            }
        }
        (names, binding)
    }

    /// Drive the plan as far as it will go without blocking.
    fn advance_activation(&mut self) {
        /// News about one step of a plan. A plan for a single connection is
        /// named after that connection, so saying both would say it twice.
        fn plan_msg(act: &Activation, step: &Step, what: &str) -> String {
            if act.target == step.describe() {
                format!("{} {what}", step.describe())
            } else {
                format!("{}: {} {what}", act.target, step.describe())
            }
        }

        if self.conflict.is_some() {
            return;
        }
        let Some(mut act) = self.activation.take() else {
            return;
        };
        loop {
            // Waiting on a step that has already been started.
            if let Some((step, since)) = act.waiting.clone() {
                match self.step_state(&step) {
                    StepState::Ready => {
                        act.waiting = None;
                        act.done += 1;
                    }
                    StepState::Waiting if since.elapsed() < self.step_timeout(&step) => {
                        self.activation = Some(act);
                        return;
                    }
                    StepState::Waiting => {
                        let msg = plan_msg(&act, &step, "timed out");
                        self.report(step.log_target(), msg, true);
                        return;
                    }
                    StepState::Failed(why) => {
                        let msg = plan_msg(&act, &step, &format!("failed — {why}"));
                        self.report(step.log_target(), msg, true);
                        return;
                    }
                }
                continue;
            }

            let Some(step) = act.steps.front().cloned() else {
                let msg = format!("{} started", act.target);
                self.report(LogTarget::Program, msg, false);
                return;
            };

            if !step.is_terminal() && self.step_state(&step) == StepState::Ready {
                act.steps.pop_front();
                act.approved = None;
                act.done += 1;
                continue;
            }

            // A conflict the user has already accepted is not asked about
            // again: what blocked the step is gone, even if the resource it
            // held has not come free yet.
            let approved = act.approved.as_ref() == Some(&step);
            if let Some(prompt) = self.step_conflict(&step).filter(|_| !approved) {
                // Two steps of one plan fighting each other is a broken config;
                // say so and move on instead of asking to undo our own work.
                let self_inflicted = prompt
                    .stop_tunnels
                    .iter()
                    .all(|n| act.started.contains(n))
                    && prompt.stop_rdp.is_empty()
                    && !prompt.stop_tunnels.is_empty();
                if self_inflicted {
                    let msg = format!(
                        "skipped {}: {} already held by {}",
                        step.describe(),
                        prompt.resource,
                        prompt.stop_tunnels.join(", ")
                    );
                    self.report(step.log_target(), msg, true);
                    act.steps.pop_front();
                    act.approved = None;
                    act.done += 1;
                    continue;
                }
                self.activation = Some(act);
                self.conflict = Some(prompt);
                return;
            }

            self.activation = Some(act);
            let outcome = self.start_step(&step);
            act = self.activation.take().expect("start_step keeps the plan");
            match outcome {
                StartOutcome::Started => {
                    act.steps.pop_front();
                    act.approved = None;
                    if step.is_terminal() {
                        act.done += 1;
                    } else {
                        act.waiting = Some((step, Instant::now()));
                    }
                }
                StartOutcome::Retry => {
                    // Leave the step at the front for the next tick.
                    self.activation = Some(act);
                    return;
                }
                StartOutcome::Failed(why) => {
                    let msg = format!("{}: {why}", act.target);
                    self.report(step.log_target(), msg, true);
                    return;
                }
            }
        }
    }

    /// Accept or refuse the conflict prompt. Accepting clears what is in the
    /// way and then goes on with the step itself: a plan carries on where a
    /// plan raised it, and the step is started on its own where a tab did.
    fn resolve_conflict(&mut self, accept: bool) {
        let Some(c) = self.conflict.take() else {
            return;
        };
        if !accept {
            self.activation = None;
            let blocking = c.blocking();
            let detail = if blocking.is_empty() {
                String::new()
            } else {
                format!(" — {} stays", blocking.join(", "))
            };
            self.report(
                c.step.log_target(),
                format!("{} cancelled{detail}", c.step.describe()),
                true,
            );
            return;
        }
        let mut evicted = c.blocking();
        for name in &c.stop_tunnels {
            self.stop_tunnel(name);
        }
        for name in &c.stop_rdp {
            if let Some(mut a) = self.rdp_active.remove(name) {
                a.stop();
            }
        }
        if let Some(note) = &c.note {
            evicted.push(note.clone());
        }
        if !evicted.is_empty() {
            let msg = format!("for {}: {}", c.step.describe(), evicted.join(", "));
            self.report(c.step.log_target(), msg, false);
        }
        let Some(act) = self.activation.as_mut() else {
            // Raised straight from a tab, so there is no plan to resume.
            match self.start_step(&c.step) {
                StartOutcome::Started => {}
                StartOutcome::Retry => {
                    let msg = format!("{} is not ready yet — try again", c.step.describe());
                    self.report(c.step.log_target(), msg, true);
                }
                StartOutcome::Failed(why) => {
                    let msg = format!("{}: {why}", c.step.describe());
                    self.report(c.step.log_target(), msg, true)
                }
            }
            return;
        };
        act.approved = Some(c.step);
        self.advance_activation();
    }

    /// Everything that depends on a tunnel, for the Tunnels details panel.
    pub fn dependents_of(&self, tunnel_name: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| t.depends_on == tunnel_name)
            .map(|t| format!("tun {}", t.name))
            .collect();
        names.extend(
            self.ssh_hosts
                .iter()
                .filter(|h| h.depends_on == tunnel_name)
                .map(|h| format!("ssh {}", h.name)),
        );
        names.extend(
            self.rdp_conns
                .iter()
                .filter(|c| c.depends_on == tunnel_name)
                .map(|c| format!("rdp {}", c.name)),
        );
        names
    }

    /// Everything that asks for exactly this VPN requirement, for the VPN tab.
    /// `want` is compared in canonical form, so a legacy bare profile name and
    /// `netbird:<name>` count as the same requirement.
    pub fn vpn_dependents_of(&self, want: &str) -> Vec<String> {
        let want = canonical_vpn_requirement(want);
        let matches = |req: &str| canonical_vpn_requirement(req) == want;
        let mut names: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| self.tunnel_requirements(t).iter().any(|r| matches(&r.vpn)))
            .map(|t| format!("tun {}", t.name))
            .collect();
        names.extend(
            self.ssh_hosts
                .iter()
                .filter(|h| matches(&h.requires_vpn))
                .map(|h| format!("ssh {}", h.name)),
        );
        names.extend(
            self.rdp_conns
                .iter()
                .filter(|c| matches(&c.requires_vpn))
                .map(|c| format!("rdp {}", c.name)),
        );
        names
    }

    /// Everything that asks for any profile of `provider`, or for any VPN at all.
    pub fn vpn_dependents_of_provider(&self, provider: ProviderId) -> Vec<String> {
        let wants = |req: &str| {
            parse_vpn_requirement(req)
                .map(|r| r.provider.is_none() || r.provider == Some(provider))
                .unwrap_or(false)
        };
        let mut names: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| self.tunnel_requirements(t).iter().any(|r| wants(&r.vpn)))
            .map(|t| format!("tun {}", t.name))
            .collect();
        names.extend(
            self.ssh_hosts
                .iter()
                .filter(|h| wants(&h.requires_vpn))
                .map(|h| format!("ssh {}", h.name)),
        );
        names.extend(
            self.rdp_conns
                .iter()
                .filter(|c| wants(&c.requires_vpn))
                .map(|c| format!("rdp {}", c.name)),
        );
        names
    }

    /// Whether a dependency names a tunnel that still exists.
    pub fn dependency_missing(&self, dep: &str) -> bool {
        !dep.is_empty() && !self.tunnels.iter().any(|t| t.name == dep)
    }

    /// The SSH host a tunnel rides, when it names one that is configured.
    pub fn ssh_entry_for(&self, t: &Tunnel) -> Option<&SshHost> {
        ssh_entry_of(&self.ssh_hosts, t)
    }

    /// Everything a tunnel needs before it can start: its own requirements,
    /// and those of the SSH host it rides — the host has to be reachable
    /// before a tunnel over it can be. The same two sets
    /// [`Catalog::requires_of`] builds a plan from, for the rows that have to
    /// show whether they hold.
    pub fn tunnel_requirements(&self, t: &Tunnel) -> Vec<Requires> {
        let mut out = vec![t.requires()];
        if let Some(host) = self.ssh_entry_for(t) {
            out.push(host.requires());
        }
        out
    }

    /// Whether a requirement's tunnel is up. An empty one is nothing to wait for.
    pub fn tunnel_requirement_met(&self, dep: &str) -> bool {
        dep.is_empty() || matches!(self.active.get(dep).map(|a| a.status), Some(Status::Up))
    }

    /// Whether a tunnel names an SSH host that has since been deleted.
    pub fn ssh_entry_missing(&self, t: &Tunnel) -> bool {
        t.ssh_entry().is_some() && self.ssh_entry_for(t).is_none()
    }

    // -----------------------------------------------------------------------
    // Tunnel form / lifecycle (unchanged)
    // -----------------------------------------------------------------------

    fn on_form_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.form_mode = FormMode::None,
            KeyCode::Enter => self.submit_form(),
            KeyCode::Tab | KeyCode::Down => self.form.next_field(),
            KeyCode::BackTab | KeyCode::Up => self.form.prev_field(),
            KeyCode::Left => self.cycle_tunnel_picker(false),
            KeyCode::Right => self.cycle_tunnel_picker(true),
            KeyCode::Backspace => {
                if let Some(text) = self.form.active_text_mut() {
                    text.pop();
                }
            }
            KeyCode::Char('o') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.open_field_picker()
            }
            KeyCode::Char(c) => match self.form.active_text_mut() {
                Some(text) => text.push(c),
                None => self.cycle_tunnel_picker(true),
            },
            _ => {}
        }
    }

    fn cycle_tunnel_picker(&mut self, forward: bool) {
        match self.form.field() {
            FormField::Forward => {
                self.form.forward = if forward {
                    self.form.forward.next()
                } else {
                    self.form.forward.prev()
                }
            }
            FormField::AutoReconnect => self.form.auto_reconnect = !self.form.auto_reconnect,
            FormField::RequiresVpn => {
                if forward {
                    self.form.vpn.next()
                } else {
                    self.form.vpn.prev()
                }
            }
            FormField::DependsOn => {
                if forward {
                    self.form.dep.next()
                } else {
                    self.form.dep.prev()
                }
            }
            _ => {}
        }
    }

    fn submit_form(&mut self) {
        let tunnel = match self.form.to_tunnel() {
            Ok(t) => t,
            Err(e) => {
                self.form.error = Some(e);
                return;
            }
        };
        let editing = match &self.form_mode {
            FormMode::Edit(i) => Some(*i),
            _ => None,
        };
        let duplicate = self
            .tunnels
            .iter()
            .enumerate()
            .any(|(i, t)| t.name == tunnel.name && Some(i) != editing);
        if duplicate {
            self.form.error = Some(format!("a tunnel named '{}' already exists", tunnel.name));
            return;
        }
        // Catch a → b → a before it is saved; the picker already rules out a → a.
        let mut candidate = self.tunnels.clone();
        match editing {
            Some(i) => candidate[i] = tunnel.clone(),
            None => candidate.push(tunnel.clone()),
        }
        if let Some(cycle) = tunnel_cycle(&candidate, &self.ssh_hosts, &tunnel.name) {
            self.form.error = Some(format!("that makes a dependency cycle: {cycle}"));
            return;
        }
        match editing {
            Some(i) => {
                let old_name = self.tunnels[i].name.clone();
                // Editing an active tunnel: stop it; the user restarts with the new settings.
                if self.active.contains_key(&old_name) {
                    self.stop_tunnel(&old_name);
                    self.flash("tunnel stopped — press Enter to start with new settings", false);
                }
                let new_name = tunnel.name.clone();
                self.tunnels[i] = tunnel;
                if old_name != new_name {
                    self.rename_dependency(&old_name, &new_name);
                }
            }
            None => self.tunnels.push(tunnel),
        }
        self.form_mode = FormMode::None;
        self.rebuild_rows();
        if let Err(e) = config::save_tunnels(&self.paths.tunnels_file, &self.tunnels) {
            self.flash(format!("save failed: {e}"), true);
        }
    }

    /// Keep dependencies pointing at a renamed tunnel.
    fn rename_dependency(&mut self, old: &str, new: &str) {
        let mut tunnels_touched = false;
        for t in self.tunnels.iter_mut().filter(|t| t.depends_on == old) {
            t.depends_on = new.to_string();
            tunnels_touched = true;
        }
        if tunnels_touched {
            if let Err(e) = config::save_tunnels(&self.paths.tunnels_file, &self.tunnels) {
                self.flash(format!("save failed: {e}"), true);
            }
        }
        let mut ssh_touched = false;
        for h in self.ssh_hosts.iter_mut().filter(|h| h.depends_on == old) {
            h.depends_on = new.to_string();
            ssh_touched = true;
        }
        let mut rdp_touched = false;
        for c in self.rdp_conns.iter_mut().filter(|c| c.depends_on == old) {
            c.depends_on = new.to_string();
            rdp_touched = true;
        }
        if ssh_touched {
            self.save_ssh_hosts();
        }
        if rdp_touched {
            if let Err(e) = config::save_rdp(&self.paths.rdp_file, &self.rdp_conns) {
                self.flash(format!("save failed: {e}"), true);
            }
        }
    }

    /// Keep the tunnels that ride a renamed SSH host pointing at it.
    fn rename_ssh_dependency(&mut self, old: &str, new: &str) {
        let reference = ssh_entry_ref(new);
        let mut touched = false;
        for t in self.tunnels.iter_mut() {
            if t.ssh_entry() == Some(old) {
                t.ssh_host = reference.clone();
                touched = true;
            }
        }
        if touched {
            self.save_tunnels();
        }
    }

    /// The tunnels that run through an SSH host, for its details panel and for
    /// the warning when it is deleted.
    pub fn ssh_riders_of(&self, name: &str) -> Vec<String> {
        self.tunnels
            .iter()
            .filter(|t| t.ssh_entry() == Some(name))
            .map(|t| format!("tun {}", t.name))
            .collect()
    }

    fn delete_tunnel(&mut self, idx: usize) {
        if idx >= self.tunnels.len() {
            return;
        }
        let name = self.tunnels[idx].name.clone();
        if self.active.contains_key(&name) {
            self.stop_tunnel(&name);
        }
        let orphaned = self.dependents_of(&name);
        self.tunnels.remove(idx);
        self.rebuild_rows();
        if let Err(e) = config::save_tunnels(&self.paths.tunnels_file, &self.tunnels) {
            self.flash(format!("save failed: {e}"), true);
        } else if orphaned.is_empty() {
            self.flash(format!("deleted '{name}'"), false);
        } else {
            self.flash(
                format!("deleted '{name}' — {} now depend(s) on a missing tunnel", orphaned.join(", ")),
                true,
            );
        }
    }

    fn toggle_selected(&mut self) {
        match self.rows.get(self.selected).cloned() {
            Some(RowItem::Item(i)) => {
                let name = self.tunnels[i].name.clone();
                if self.active.contains_key(&name) {
                    self.stop_tunnel(&name);
                } else {
                    self.activate(vec![Step::Tunnel(name)]);
                }
            }
            Some(RowItem::Group(g)) => {
                let members = self.group_members(&g);
                let any_inactive = members
                    .iter()
                    .any(|i| !self.active.contains_key(&self.tunnels[*i].name));
                if any_inactive {
                    // One plan for the whole group: shared dependencies are
                    // brought up once, and members that fight each other are
                    // reported instead of prompting for every one of them.
                    let targets: Vec<Step> = members
                        .iter()
                        .map(|i| Step::Tunnel(self.tunnels[*i].name.clone()))
                        .collect();
                    self.activate(targets);
                } else {
                    for i in members {
                        let name = self.tunnels[i].name.clone();
                        self.stop_tunnel(&name);
                    }
                }
            }
            None => {}
        }
    }

    fn start_tunnel(&mut self, idx: usize) {
        let t = self.tunnels[idx].clone();
        let target = LogTarget::Tunnel(t.name.clone());
        // A tunnel that names an SSH host it cannot find would otherwise be
        // started against whatever ssh_config makes of the bare name.
        if let Some(name) = t.ssh_entry() {
            if self.ssh_entry_for(&t).is_none() {
                let msg = format!("'{}': ssh host '{name}' is not configured", t.name);
                self.report(target, msg, true);
                return;
            }
        }
        let via = self.ssh_entry_for(&t).cloned();
        match tunnel::spawn(&t, via.as_ref(), &self.ssh_password_helper) {
            Ok(active) => {
                let cmd = report::command_line(&active.argv);
                self.reconnect.remove(&t.name);
                self.active.insert(t.name.clone(), active);
                self.note(target, format!("starting: {cmd}"));
            }
            Err(e) => {
                let refused = e.downcast_ref::<tunnel::PortRefused>().copied();
                self.report(target.clone(), format!("'{}': {e:#}", t.name), true);
                // The fix goes in the log as well as in the popup: the popup is
                // dismissed, the report exported afterwards still has to say
                // what the failure was and what would have answered it.
                if let Some(refused) = refused {
                    let advice = crate::platform::port_refused_advice(refused.port);
                    for line in &advice {
                        self.note(target.clone(), line.text().to_string());
                    }
                    self.port_prompt = Some(PortPrompt {
                        tunnel: t.name.clone(),
                        port: refused.port,
                        advice,
                    });
                }
            }
        }
    }

    fn stop_tunnel(&mut self, name: &str) {
        self.reconnect.remove(name);
        if let Some(mut t) = self.active.remove(name) {
            t.stop();
            self.note(LogTarget::Tunnel(name.to_string()), "stopped");
        }
    }

    // -----------------------------------------------------------------------
    // Docker
    //
    // Engines are this machine and every SSH host marked `docker`; what is on
    // them is listed by `docker ps` and grouped into stacks by compose's own
    // labels. Every command runs on a thread and reports through `docker_tx`.
    // -----------------------------------------------------------------------

    /// This machine first, then the SSH hosts that run docker, in `ssh.toml`
    /// order.
    fn sync_docker_engines(&mut self) {
        let wanted: Vec<Engine> = std::iter::once(Engine::Local)
            .chain(
                self.ssh_hosts
                    .iter()
                    .filter(|h| h.docker)
                    .map(|h| Engine::Ssh(h.name.clone())),
            )
            .collect();
        self.docker.sync(wanted);
    }

    fn docker_host(&self, engine: &Engine) -> Option<&SshHost> {
        match engine {
            Engine::Local => None,
            Engine::Ssh(n) => self.ssh_hosts.iter().find(|h| &h.name == n),
        }
    }

    /// The argv for `docker <args>` on an engine.
    pub fn docker_argv(&self, engine: &Engine, args: &[String]) -> Vec<String> {
        docker::command_line(
            engine,
            self.docker_host(engine),
            &self.ssh_password_helper,
            args,
        )
    }

    /// Why an engine cannot be reached right now, if it cannot: this machine's
    /// has no docker, or a remote one's chain is not up. A poll never brings a
    /// chain up — that is `Enter` on the engine, which runs it as a plan.
    pub fn docker_unreachable(&self, engine: &Engine) -> Option<String> {
        match engine {
            Engine::Local if !self.docker_installed => {
                Some("docker was not found on PATH".into())
            }
            Engine::Local => None,
            Engine::Ssh(name) => {
                if self.docker_host(engine).is_none() {
                    return Some(format!("ssh host '{name}' is gone"));
                }
                let plan = match self.plan_for(Step::Docker(name.clone())) {
                    Ok(p) => p,
                    Err(e) => return Some(e),
                };
                plan.iter()
                    .filter(|s| !s.is_terminal())
                    .find(|s| self.step_state(s) != StepState::Ready)
                    .map(|s| format!("needs {} — Enter brings it up", s.describe()))
            }
        }
    }

    fn docker_poll(&mut self, engine: &Engine) {
        let blocked = self.docker_unreachable(engine);
        let argv = self.docker_argv(engine, &docker::list_args());
        let host = self.docker_host(engine).cloned();
        let Some(st) = self.docker.get_mut(engine) else {
            return;
        };
        st.polled_at = Some(Instant::now());
        st.blocked = blocked;
        if st.blocked.is_some() || st.pending {
            return;
        }
        st.pending = true;
        docker::spawn_list(
            engine.clone(),
            argv,
            host,
            self.ssh_password_helper.clone(),
            self.docker_tx.clone(),
        );
    }

    fn on_docker_tick(&mut self) {
        self.sync_docker_engines();
        self.drain_docker();
        // Listed while someone is looking: the tab, or a pane whose state
        // strip is drawn from the listing.
        let looking = self.tab == Tab::Docker
            || matches!(
                self.log_pane.as_ref().map(|p| &p.target),
                Some(LogTarget::Docker { .. })
            );
        if looking {
            let due: Vec<Engine> = self
                .docker
                .engines
                .iter()
                .filter(|e| !e.pending && e.polled_at.is_none_or(|t| t.elapsed() >= DOCKER_REFRESH))
                .map(|e| e.engine.clone())
                .collect();
            for engine in due {
                self.docker_poll(&engine);
            }
        }
        self.docker_follow(false);
    }

    fn drain_docker(&mut self) {
        while let Ok(msg) = self.docker_rx.try_recv() {
            match msg {
                DockerMsg::Listed { engine, result } => {
                    let Some(st) = self.docker.get_mut(&engine) else {
                        continue;
                    };
                    st.pending = false;
                    match result {
                        Ok(containers) => {
                            let recovered = st.error.take();
                            st.containers = containers;
                            st.listed = true;
                            if recovered.is_some() {
                                self.note(engine.target(), "listing again");
                            }
                        }
                        Err(e) => {
                            // Written down when it changes, not every five seconds.
                            if st.error.as_ref() != Some(&e) {
                                st.error = Some(e.clone());
                                self.journal.fail(engine.target(), format!("listing: {e}"));
                            }
                        }
                    }
                }
                DockerMsg::Done {
                    target,
                    what,
                    result,
                } => {
                    self.docker_busy.remove(&target);
                    match result {
                        Ok(()) => self.report(target.clone(), format!("{} — done", what), false),
                        Err(e) => self.report(target.clone(), format!("{what} failed: {e}"), true),
                    }
                    if let LogTarget::Docker { engine, .. } = &target {
                        if let Some(st) = self.docker.get_mut(&Engine::from_key(engine)) {
                            st.polled_at = None;
                        }
                    }
                }
            }
        }
    }

    /// Run `docker <args>` on an engine as an action about `target`.
    fn docker_action(&mut self, engine: Engine, target: LogTarget, what: String, args: Vec<String>) {
        if let Some(busy) = self.docker_busy.get(&target) {
            self.flash(format!("still {busy}"), true);
            return;
        }
        if let Some(why) = self.docker_unreachable(&engine) {
            self.flash(why, true);
            return;
        }
        let argv = self.docker_argv(&engine, &args);
        self.note(target.clone(), format!("{what}: {}", report::command_line(&argv)));
        let ring = Arc::clone(
            self.docker_actions
                .entry(target.clone())
                .or_insert_with(|| Arc::new(Ring::new("docker"))),
        );
        self.docker_busy.insert(target.clone(), what.clone());
        self.flash(format!("{what}…"), false);
        docker::spawn_action(
            target,
            what,
            argv,
            self.docker_host(&engine).cloned(),
            self.ssh_password_helper.clone(),
            ring,
            self.docker_tx.clone(),
        );
    }

    /// Keep a `docker logs --follow` running for every container the open
    /// pane shows, and none for any other. `fresh` is a pane that has just
    /// been opened, which reads a stopped container's log once more.
    fn docker_follow(&mut self, fresh: bool) {
        let wanted: Vec<(Engine, LogTarget, bool)> = match self.log_pane.as_ref().map(|p| &p.target) {
            Some(LogTarget::Docker {
                engine,
                stack,
                container,
            }) if !stack.is_empty() || !container.is_empty() => {
                let e = Engine::from_key(engine);
                self.docker
                    .get(&e)
                    .map(|st| {
                        st.containers
                            .iter()
                            .filter(|c| {
                                &c.project == stack && (container.is_empty() || &c.name == container)
                            })
                            .map(|c| (e.clone(), c.target(&e), c.is_running()))
                            .collect()
                    })
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        };
        for (about, log) in self.docker_logs.iter_mut() {
            if !wanted.iter().any(|(_, t, _)| t == about) {
                log.stop();
            }
        }
        for (engine, about, running) in wanted {
            if self.docker_unreachable(&engine).is_some() {
                continue;
            }
            let LogTarget::Docker { container, .. } = &about else {
                continue;
            };
            let since = self.docker_logs.get(&about).and_then(ContainerLog::since);
            let argv = self.docker_argv(&engine, &docker::logs_args(container, since));
            let host = self.docker_host(&engine).cloned();
            let helper = self.ssh_password_helper.clone();
            let log = self.docker_logs.entry(about.clone()).or_default();
            if log.following() {
                continue;
            }
            // A running container whose follow ended has been restarted, or
            // the connection dropped: pick it up again, but not in a loop.
            let again = match log.started {
                None => true,
                Some(_) if fresh => true,
                Some(at) => running && at.elapsed() >= DOCKER_REFRESH,
            };
            if !again {
                continue;
            }
            let first = log.started.is_none();
            let result = log.follow(&argv, host.as_ref(), &helper);
            match result {
                Ok(()) if first => {
                    self.note(about, format!("following: {}", report::command_line(&argv)))
                }
                Ok(()) => {}
                Err(e) => self.journal.fail(about, e),
            }
        }
    }

    fn on_docker_key(&mut self, key: KeyEvent) {
        self.sync_docker_engines();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Up | KeyCode::Down if ctrl => self.flash(
                "docker decides what is on an engine — stacks are listed by name",
                false,
            ),
            // The stack list is a tree of engines: the arrows open and fold
            // it, and → off a stack crosses into its containers.
            KeyCode::Left => match self.docker.focus {
                DockerPane::Containers => self.docker.focus = DockerPane::Stacks,
                DockerPane::Stacks => self.docker.collapse(),
            },
            KeyCode::Right => match self.docker.current_row() {
                _ if self.docker.focus == DockerPane::Containers => {}
                DockerRow::Engine(_) => self.docker.expand(),
                DockerRow::Stack(..) if self.docker.stack_containers().is_empty() => {
                    self.flash("this stack has no containers left", false)
                }
                DockerRow::Stack(..) => self.docker.focus = DockerPane::Containers,
            },
            KeyCode::Up => self.move_docker(Move::Up, false),
            KeyCode::Down => self.move_docker(Move::Down, false),
            KeyCode::PageUp => self.move_docker(Move::Up, true),
            KeyCode::PageDown => self.move_docker(Move::Down, true),
            KeyCode::Enter | KeyCode::Char(' ') => self.docker_toggle(),
            KeyCode::Char('r') => self.docker_restart(),
            KeyCode::Char('d') => self.docker_delete(),
            KeyCode::Char('a') => self.flash(
                "a stack comes from `docker compose up` in its directory; another engine \
                 is an SSH host with Docker set to yes",
                false,
            ),
            KeyCode::Char('e') => match self.docker.current_row() {
                DockerRow::Engine(Engine::Ssh(n)) => {
                    self.flash(format!("'{n}' is an SSH host — edit it on the SSH tab"), false)
                }
                _ => self.flash(
                    "a stack is its compose file — edit that, then r restarts it",
                    false,
                ),
            },
            KeyCode::Char('p') => self.flash(
                "docker keeps no password here — a remote engine uses its SSH host's",
                false,
            ),
            KeyCode::Char('f') => self.flash(
                "files move over SSH — pick the host on the SSH tab",
                false,
            ),
            KeyCode::Char('!') => self.open_container_run(),
            KeyCode::Char('l') => self.open_log(),
            KeyCode::Char('c') => {
                let target = self.docker.selection_target();
                let engine = self.docker.current_row().engine().clone();
                if let Some(st) = self.docker.get_mut(&engine) {
                    st.error = None;
                }
                self.docker_actions.retain(|t, _| !target.covers(t));
                self.script_runs
                    .retain(|r| r.running() || !target.covers(&r.target));
                self.flash("cleared", false);
            }
            _ => {}
        }
    }

    fn move_docker(&mut self, dir: Move, page: bool) {
        let step = |at: usize, len: usize| {
            if page {
                page_to(at, len, dir)
            } else {
                match dir {
                    Move::Up => (at + len - 1) % len,
                    Move::Down => (at + 1) % len,
                }
            }
        };
        match self.docker.focus {
            DockerPane::Stacks => {
                let len = self.docker.rows().len();
                if len > 0 {
                    let at = step(self.docker.row_index(), len);
                    self.docker.select_row(at);
                }
            }
            DockerPane::Containers => {
                let len = self.docker.stack_containers().len();
                if len > 0 {
                    let at = step(self.docker.container_index(), len);
                    self.docker.select_container(at);
                }
            }
        }
    }

    /// `Enter`: bring up what is down, take down what is up.
    fn docker_toggle(&mut self) {
        let row = self.docker.current_row();
        let engine = row.engine().clone();
        if let Some(c) = self.docker.selected_container().cloned() {
            let (what, verb) = match c.state.as_str() {
                "paused" => ("unpausing", "unpause"),
                _ if c.is_running() => ("stopping", "stop"),
                _ => ("starting", "start"),
            };
            self.docker_action(
                engine.clone(),
                c.target(&engine),
                format!("{what} {}", c.name),
                docker::container_args(verb, &c.name),
            );
            return;
        }
        match row {
            DockerRow::Engine(Engine::Ssh(name)) if self.docker_unreachable(&engine).is_some() => {
                self.activate(vec![Step::Docker(name)])
            }
            DockerRow::Engine(_) => {
                if let Some(why) = self.docker_unreachable(&engine) {
                    self.flash(why, true);
                } else {
                    self.docker_poll(&engine);
                    self.flash(format!("listing docker on {}", engine.label()), false);
                }
            }
            DockerRow::Stack(_, s) if s.is_empty() => self.flash(
                "these belong to no stack — → picks one of them",
                false,
            ),
            DockerRow::Stack(_, s) => {
                let running = self
                    .docker
                    .stack_containers()
                    .iter()
                    .any(|c| c.is_running());
                let (what, verb) = if running {
                    ("stopping", "stop")
                } else {
                    ("starting", "start")
                };
                self.docker_action(
                    engine.clone(),
                    LogTarget::docker(engine.key(), &s, ""),
                    format!("{what} stack {s}"),
                    docker::compose_args(&s, verb),
                );
            }
        }
    }

    /// `r`: restart the container or the stack, or list the engine again.
    fn docker_restart(&mut self) {
        let row = self.docker.current_row();
        let engine = row.engine().clone();
        if let Some(c) = self.docker.selected_container().cloned() {
            self.docker_action(
                engine.clone(),
                c.target(&engine),
                format!("restarting {}", c.name),
                docker::container_args("restart", &c.name),
            );
            return;
        }
        match row {
            DockerRow::Engine(_) => {
                if let Some(st) = self.docker.get_mut(&engine) {
                    st.error = None;
                }
                self.docker_poll(&engine);
                self.flash(format!("listing docker on {}", engine.label()), false);
            }
            DockerRow::Stack(_, s) if s.is_empty() => {
                self.flash("these belong to no stack — → picks one of them", false)
            }
            DockerRow::Stack(_, s) => self.docker_action(
                engine.clone(),
                LogTarget::docker(engine.key(), &s, ""),
                format!("restarting stack {s}"),
                docker::compose_args(&s, "restart"),
            ),
        }
    }

    /// `d`: `docker compose down` on a stack, `docker rm` on a stopped
    /// container — both asked about first, because neither comes back with
    /// `Enter`.
    fn docker_delete(&mut self) {
        let row = self.docker.current_row();
        let engine = row.engine().clone();
        if let Some(c) = self.docker.selected_container().cloned() {
            if c.is_running() {
                self.flash(format!("{} is running — Enter stops it first", c.name), true);
                return;
            }
            self.docker_confirm = Some(DockerConfirm {
                question: format!("Remove container '{}' (docker rm)?", c.name),
                target: c.target(&engine),
                what: format!("removing {}", c.name),
                args: docker::container_args("rm", &c.name),
                engine,
            });
            return;
        }
        match row {
            DockerRow::Engine(Engine::Ssh(n)) => self.flash(
                format!("set Docker to no on the SSH host '{n}' to drop it from this list"),
                false,
            ),
            DockerRow::Engine(Engine::Local) => {
                self.flash("this machine is always listed", false)
            }
            DockerRow::Stack(_, s) if s.is_empty() => {
                self.flash("these belong to no stack — → picks one of them", false)
            }
            DockerRow::Stack(_, s) => {
                self.docker_confirm = Some(DockerConfirm {
                    question: format!(
                        "Take stack '{s}' down? Its containers and networks are removed; \
                         volumes are kept (docker compose down)"
                    ),
                    target: LogTarget::docker(engine.key(), &s, ""),
                    what: format!("taking stack {s} down"),
                    args: docker::compose_args(&s, "down"),
                    engine,
                })
            }
        }
    }

    /// The containers a docker pane is about, for the state strip over its
    /// log: the one container, or every container of the stack.
    pub fn docker_strip(&self, target: &LogTarget) -> Vec<docker::Container> {
        let LogTarget::Docker {
            engine,
            stack,
            container,
        } = target
        else {
            return Vec::new();
        };
        if stack.is_empty() && container.is_empty() {
            return Vec::new();
        }
        self.docker
            .get(&Engine::from_key(engine))
            .map(|st| {
                docker::members(&st.containers, stack)
                    .into_iter()
                    .filter(|c| container.is_empty() || &c.name == container)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn on_tick(&mut self) {
        // Omarchy switches themes by rewriting one file; following it is
        // reading that file, so the program changes colour with the desktop.
        if self.theme.name == theme::OMARCHY {
            if let Some(t) = self.omarchy_watch.poll() {
                self.theme = t;
            }
        }
        let dt = self.last_tick.elapsed().as_secs_f64().max(0.5);
        let mut total_rate = 0u64;
        // Polling needs the sessions mutably and recording needs the journal,
        // so what changed is collected first and written down afterwards.
        let mut changed: Vec<(LogTarget, String, bool)> = Vec::new();
        for (name, active) in self.active.iter_mut() {
            let before = active.status;
            active.poll();
            active.sample_rates(dt);
            total_rate += active.rate_tx + active.rate_rx;
            if active.status != before {
                let detail = match &active.error {
                    Some(e) => format!("{} — {e}", active.status.label()),
                    None => active.status.label().to_string(),
                };
                changed.push((
                    LogTarget::Tunnel(name.clone()),
                    detail,
                    active.status == Status::Failed,
                ));
            }
        }
        if self.throughput_history.len() >= THROUGHPUT_HISTORY {
            self.throughput_history.pop_front();
        }
        self.throughput_history.push_back(total_rate);

        for (name, session) in self.rdp_active.iter_mut() {
            let before = session.status;
            session.poll();
            if session.status != before {
                changed.push((
                    LogTarget::Rdp(name.clone()),
                    session.status.label(),
                    matches!(session.status, RdpStatus::Exited(c) if c != 0),
                ));
            }
        }
        self.poll_ssh_windows();
        self.poll_shell_windows();
        for (name, session) in self.ovpn_active.iter_mut() {
            let before = session.status;
            session.poll();
            if session.status != before {
                let detail = match session.fault() {
                    Some(f) => format!("{} — {f}", session.status.label()),
                    None => session.status.label(),
                };
                changed.push((
                    LogTarget::Vpn(ProviderId::Openvpn, name.clone()),
                    detail,
                    matches!(session.status, OvpnStatus::Exited(c) if c != 0),
                ));
            }
        }
        for (target, detail, failed) in changed {
            if failed {
                self.journal.fail(target, detail);
            } else {
                self.journal.note(target, detail);
            }
        }
        self.sync_openvpn();

        self.drain_vpn();
        // Poll each installed provider on its own clock, and never while one of
        // its own actions is still in flight.
        let due: Vec<ProviderId> = self
            .vpn
            .providers
            .iter()
            .filter(|p| {
                p.installed
                    && p.id != ProviderId::Openvpn
                    && p.busy.is_none()
                    && p.last_refresh.elapsed() >= Duration::from_secs(VPN_REFRESH_SECS)
            })
            .map(|p| p.id)
            .collect();
        for id in due {
            self.refresh_provider(id);
        }
        // The sweep is nobody's client, so it runs on a clock of its own.
        if self.scan_at.elapsed() >= Duration::from_secs(SCAN_SECS) {
            self.refresh_scan();
        }
        if self.ticket_at.elapsed() >= TICKET_REFRESH {
            self.ticket_at = Instant::now();
            privileged::keep_warm();
        }

        self.on_docker_tick();

        self.handle_reconnects();
        self.advance_activation();

        if let Some((_, _, at)) = &self.status_msg {
            if at.elapsed() > Duration::from_secs(6) {
                self.status_msg = None;
            }
        }
    }

    fn drain_vpn(&mut self) {
        while let Ok(msg) = self.vpn_rx.try_recv() {
            match msg {
                // What is on the machine belongs to no one client, so it is
                // merged into every one of them.
                VpnMsg::Scanned(found) => {
                    self.scan_pending = false;
                    if let Some(e) = &found.error {
                        self.note(LogTarget::Program, format!("scanning for VPN connections: {e}"));
                    }
                    self.scan = found;
                    for id in ProviderId::ALL {
                        self.merge_foreign(id);
                    }
                    // A process that has gone can never need a SIGKILL, and its
                    // pid will eventually belong to something else.
                    let live: Vec<u32> =
                        self.scan.processes.iter().map(|p| p.pid).collect();
                    self.termed.retain(|pid| live.contains(pid));
                }
                VpnMsg::Refreshed {
                    provider: id,
                    profiles,
                    status,
                } => {
                    let mut listing_failed = None;
                    let state = self.vpn.get_mut(id);
                    match profiles {
                        Ok(p) => {
                            state.profiles = p;
                            state.clamp_selection();
                            state.error = None;
                        }
                        Err(e) => {
                            state.error = Some(e.clone());
                            listing_failed = Some(e);
                        }
                    }
                    state.status = status;
                    state.last_refresh = Instant::now();
                    self.merge_foreign(id);
                    // A poll that failed is worth keeping: it is usually the
                    // reason a step later times out waiting for this client.
                    if let Some(e) = listing_failed {
                        self.journal.fail(LogTarget::vpn(id), format!("status: {e}"));
                    }
                }
                VpnMsg::LoginNeeded {
                    provider,
                    profile,
                    waiting,
                    error,
                } => self.on_login_needed(provider, profile, waiting, error),
                VpnMsg::Outdated {
                    provider,
                    installed,
                    supported,
                } => {
                    self.note(
                        LogTarget::vpn(provider),
                        format!(
                            "{} {installed} is older than {supported}, the release this build supports",
                            provider.slug()
                        ),
                    );
                    self.update_prompt = Some(UpdatePrompt {
                        provider,
                        installed,
                        supported,
                    });
                }
                VpnMsg::ActionDone {
                    provider: id,
                    desc,
                    error,
                } => {
                    self.vpn.get_mut(id).busy = None;
                    // The attempt is over, so nothing is waiting on a browser any
                    // more. A login that is what went wrong says so for itself,
                    // in the prompt the client raises next.
                    self.clear_sso(id);
                    // Whatever it was, the machine is not what it was.
                    self.scan_soon();
                    match error {
                        Some(e) => {
                            self.vpn.get_mut(id).error = Some(e.clone());
                            self.report(
                                LogTarget::vpn(id),
                                format!("{} {desc} failed: {e}", id.slug()),
                                true,
                            );
                        }
                        None => self.report(
                            LogTarget::vpn(id),
                            format!("{}: {desc} done", id.slug()),
                            false,
                        ),
                    }
                }
            }
        }
    }

    fn handle_reconnects(&mut self) {
        let now = Instant::now();
        let failed: Vec<String> = self
            .active
            .iter()
            .filter(|(_, a)| a.status == Status::Failed)
            .map(|(n, _)| n.clone())
            .collect();

        for name in failed {
            let Some(t) = self.tunnels.iter().find(|t| t.name == name).cloned() else {
                continue;
            };
            if !t.auto_reconnect {
                continue;
            }
            // Retrying is pointless while what it runs through is down —
            // including whatever the SSH host it rides needs for itself.
            let blocked = self
                .tunnel_requirements(&t)
                .iter()
                .any(|r| !self.vpn_satisfied(&r.vpn) || !self.tunnel_requirement_met(&r.tunnel));
            if blocked {
                continue;
            }
            let entry = self.reconnect.entry(name.clone()).or_insert(ReconnectState {
                next_at: now + Duration::from_secs(3),
                attempts: 0,
            });
            if now < entry.next_at {
                continue;
            }
            let attempts = entry.attempts + 1;
            let backoff = Duration::from_secs((3 * attempts.min(10)) as u64);
            let via = self.ssh_entry_for(&t).cloned();
            match tunnel::spawn(&t, via.as_ref(), &self.ssh_password_helper) {
                Ok(mut fresh) => {
                    let prev = self.active.remove(&name);
                    if let Some(mut prev) = prev {
                        fresh.restarts = prev.restarts + 1;
                        prev.stop();
                    }
                    self.active.insert(name.clone(), fresh);
                    self.reconnect.remove(&name);
                    self.report(
                        LogTarget::Tunnel(name.clone()),
                        format!("reconnecting '{name}' (attempt {attempts})"),
                        false,
                    );
                }
                Err(_) => {
                    self.reconnect.insert(
                        name,
                        ReconnectState {
                            next_at: now + backoff,
                            attempts,
                        },
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(name: &str, vpn: &str, dep: &str) -> Tunnel {
        Tunnel {
            name: name.into(),
            group: String::new(),
            ssh_host: "bastion".into(),
            forward: ForwardType::Local,
            local_port: 1234,
            remote_host: "db".into(),
            remote_port: 5432,
            extra_args: String::new(),
            auto_reconnect: false,
            requires_vpn: vpn.into(),
            depends_on: dep.into(),
        }
    }

    fn ssh_host(name: &str, vpn: &str, dep: &str) -> SshHost {
        SshHost {
            name: name.into(),
            group: String::new(),
            host: "127.0.0.1".into(),
            port: 22,
            username: String::new(),
            key_path: String::new(),
            password: String::new(),
            skip_host_key_check: false,
            extra_args: String::new(),
            depends_on: dep.into(),
            requires_vpn: vpn.into(),
            remote_dir: String::new(),
            docker: false,
        }
    }

    fn catalog<'a>(tunnels: &'a [Tunnel], hosts: &'a [SshHost]) -> Catalog<'a> {
        Catalog {
            tunnels,
            ssh_hosts: hosts,
            rdp_conns: &[],
        }
    }

    fn rdp_conn(name: &str, vpn: &str) -> RdpConnection {
        RdpConnection {
            name: name.into(),
            group: String::new(),
            host: "10.0.0.1".into(),
            port: 3389,
            domain: String::new(),
            username: "user".into(),
            extra_args: String::new(),
            depends_on: String::new(),
            requires_vpn: vpn.into(),
        }
    }

    fn names(steps: &[Step]) -> Vec<String> {
        steps.iter().map(Step::short).collect()
    }

    #[test]
    fn picker_starts_on_none_and_cycles_through_tunnels() {
        let ts = vec![tunnel("a", "", ""), tunnel("b", "", "")];
        let mut p = Picker::tunnels(&ts, "", None);
        assert_eq!(p.value(), "");
        assert_eq!(p.label(), "(none)");
        p.next();
        assert_eq!(p.value(), "a");
        p.next();
        assert_eq!(p.value(), "b");
        p.next();
        assert_eq!(p.value(), "");
        p.prev();
        assert_eq!(p.value(), "b");
    }

    #[test]
    fn a_tunnel_is_not_offered_as_its_own_dependency() {
        let ts = vec![tunnel("a", "", ""), tunnel("b", "", "")];
        let p = Picker::tunnels(&ts, "", Some("a"));
        assert_eq!(p.values(), vec!["", "b"]);
    }

    #[test]
    fn picker_keeps_a_dependency_whose_tunnel_is_gone() {
        // Deleting the tunnel must not silently unlink the connection.
        let ts = vec![tunnel("a", "", "")];
        let p = Picker::tunnels(&ts, "deleted", None);
        assert_eq!(p.value(), "deleted");
        assert_eq!(p.options.len(), 3);
    }

    /// A view with one provider marked installed and given some profiles, so
    /// the picker and the plan can be exercised without any VPN client present.
    fn view_with(entries: &[(ProviderId, &[&str])]) -> VpnView {
        let mut view = VpnView::new();
        for state in &mut view.providers {
            state.installed = false;
            state.profiles.clear();
        }
        for (id, names) in entries {
            let state = &mut view.providers[id.index()];
            state.installed = true;
            state.profiles = names
                .iter()
                .map(|n| VpnProfile {
                    name: (*n).to_string(),
                    active: false,
                    detail: String::new(),
                    foreign: None,
                    within: None,
                })
                .collect();
        }
        view
    }

    #[test]
    fn a_connection_controlcenter_is_not_holding_never_speaks_for_the_client() {
        let mut view = view_with(&[(ProviderId::Openvpn, &["work"])]);
        let state = &mut view.providers[ProviderId::Openvpn.index()];
        state.profiles.push(VpnProfile {
            name: "orphan".into(),
            // It is up — that is why it is listed at all.
            active: true,
            detail: "pid 4242 · root · not started here".into(),
            within: None,
            foreign: Some(scan::Foreign::Process(scan::Process {
                pid: 4242,
                provider: ProviderId::Openvpn,
                argv: vec!["/usr/bin/openvpn".into(), "--config".into(), "/etc/x.ovpn".into()],
                uid: 0,
                age_secs: Some(60),
            })),
        });
        // The client is not "on" the orphan's profile: nothing here brought it
        // up, so nothing here may report it as the profile that is active.
        assert_eq!(state.active_profile(), None);
        assert_eq!(state.stored().count(), 1);
        assert_eq!(state.foreign().count(), 1);
        assert_eq!(state.foreign().next().unwrap().name, "orphan");

        // And once one of ours really is up, that is the one that answers.
        state.profiles[0].active = true;
        assert_eq!(state.active_profile(), Some("work"));
    }

    #[test]
    fn vpn_picker_offers_none_any_vpn_and_every_provider_profile() {
        let view = view_with(&[
            (ProviderId::Netbird, &["work", "home"]),
            (ProviderId::Wireguard, &["office"]),
        ]);
        let p = Picker::vpn(&view, VPN_ANY);
        assert_eq!(p.label(), "any VPN");
        assert_eq!(
            p.values(),
            vec![
                "",
                "*",
                "netbird:*",
                "netbird:work",
                "netbird:home",
                "wireguard:*",
                "wireguard:office",
            ]
        );
    }

    #[test]
    fn the_picker_shows_a_legacy_bare_name_as_the_netbird_profile_it_means() {
        let view = view_with(&[(ProviderId::Netbird, &["work"])]);
        let p = Picker::vpn(&view, "work");
        assert_eq!(p.value(), "netbird:work");
        assert_eq!(p.label(), "netbird: work");
    }

    #[test]
    fn a_configured_profile_is_offered_even_before_its_client_is_installed() {
        let mut view = view_with(&[(ProviderId::Wireguard, &["home"])]);
        view.providers[ProviderId::Wireguard.index()].installed = false;
        let p = Picker::vpn(&view, "");
        assert!(p.values().contains(&"wireguard:home"));
    }

    #[test]
    fn a_client_with_neither_an_install_nor_profiles_is_left_out() {
        let view = view_with(&[]);
        assert_eq!(Picker::vpn(&view, "").values(), vec!["", "*"]);
    }

    #[test]
    fn the_picker_keeps_a_requirement_whose_profile_is_gone() {
        let view = view_with(&[(ProviderId::Wireguard, &["office"])]);
        let p = Picker::vpn(&view, "wireguard:deleted");
        assert_eq!(p.value(), "wireguard:deleted");
    }

    #[test]
    fn stacked_tunnels_are_planned_bottom_up() {
        // app runs through mid, mid runs through base.
        let ts = vec![
            tunnel("base", "", ""),
            tunnel("mid", "", "base"),
            tunnel("app", "", "mid"),
        ];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(names(&plan), ["tun base", "tun mid", "tun app"]);
    }

    #[test]
    fn the_vpn_a_tunnel_deep_in_the_stack_needs_is_hoisted_to_the_front() {
        let ts = vec![tunnel("base", "work", ""), tunnel("app", "", "base")];
        let hosts = vec![ssh_host("login", "", "app")];
        let plan = catalog(&ts, &hosts)
            .build_plan(vec![Step::Ssh("login".into())])
            .unwrap();
        assert_eq!(
            names(&plan),
            ["vpn netbird: work", "tun base", "tun app", "ssh login"]
        );
    }

    #[test]
    fn a_legacy_bare_profile_name_still_means_netbird() {
        let ts = vec![tunnel("a", "work", "")];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("a".into())])
            .unwrap();
        assert_eq!(plan[0], Step::Vpn("netbird:work".into()));
    }

    #[test]
    fn a_named_profile_wins_over_any_profile_of_the_same_provider() {
        let ts = vec![
            tunnel("base", "netbird:*", ""),
            tunnel("app", "netbird:work", "base"),
        ];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(plan[0], Step::Vpn("netbird:work".into()));
        assert_eq!(plan.len(), 3);
    }

    #[test]
    fn a_named_provider_supersedes_a_bare_any_vpn() {
        let ts = vec![
            tunnel("base", VPN_ANY, ""),
            tunnel("app", "wireguard:home", "base"),
        ];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(plan[0], Step::Vpn("wireguard:home".into()));
        assert_eq!(plan.len(), 3);
    }

    #[test]
    fn two_providers_in_one_chain_both_get_a_step_in_provider_order() {
        // The tailscale requirement is declared first but netbird sorts ahead.
        let ts = vec![
            tunnel("base", "tailscale:work", ""),
            tunnel("app", "netbird:tn", "base"),
        ];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(
            plan[..2],
            [
                Step::Vpn("netbird:tn".into()),
                Step::Vpn("tailscale:work".into())
            ]
        );
        assert_eq!(names(&plan)[2..], ["tun base", "tun app"]);
    }

    #[test]
    fn two_different_profiles_of_the_same_provider_are_still_rejected() {
        let ts = vec![
            tunnel("base", "wireguard:home", ""),
            tunnel("app", "wireguard:office", "base"),
        ];
        let err = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap_err();
        assert!(
            err.contains("wireguard") && err.contains("'home'") && err.contains("'office'"),
            "{err}"
        );
    }

    #[test]
    fn two_different_netbird_profiles_are_rejected_however_they_are_spelled() {
        // One legacy bare name, one namespaced — the same contradiction.
        let ts = vec![tunnel("base", "home", ""), tunnel("app", "netbird:work", "base")];
        let err = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap_err();
        assert!(err.contains("'work'") && err.contains("'home'"), "{err}");
    }

    #[test]
    fn a_cycle_is_reported_instead_of_recursing_forever() {
        let ts = vec![tunnel("a", "", "b"), tunnel("b", "", "a")];
        let err = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("a".into())])
            .unwrap_err();
        assert!(err.starts_with("dependency cycle: a → b → a"), "{err}");
    }

    #[test]
    fn a_shared_dependency_is_started_once_for_a_whole_group() {
        let ts = vec![
            tunnel("base", "", ""),
            tunnel("one", "", "base"),
            tunnel("two", "", "base"),
        ];
        let plan = catalog(&ts, &[])
            .build_plan(vec![Step::Tunnel("one".into()), Step::Tunnel("two".into())])
            .unwrap();
        assert_eq!(names(&plan), ["tun base", "tun one", "tun two"]);
    }

    #[test]
    fn a_shared_dependency_is_started_once_for_a_whole_ssh_group() {
        // Opening a group of logins that all sit behind the same tunnel and
        // VPN brings each of those up once, then hands out the sessions.
        let ts = vec![tunnel("base", "work", "")];
        let hosts = vec![
            ssh_host("app-1", "", "base"),
            ssh_host("app-2", "", "base"),
        ];
        let plan = catalog(&ts, &hosts)
            .build_plan(vec![Step::Ssh("app-1".into()), Step::Ssh("app-2".into())])
            .unwrap();
        assert_eq!(
            names(&plan),
            ["vpn netbird: work", "tun base", "ssh app-1", "ssh app-2"]
        );
    }

    #[test]
    fn every_member_of_an_rdp_group_keeps_its_own_password() {
        let conns = vec![
            Step::Rdp {
                name: "one".into(),
                password: "a".into(),
            },
            Step::Rdp {
                name: "two".into(),
                password: "b".into(),
            },
        ];
        let plan = catalog(&[], &[]).build_plan(conns.clone()).unwrap();
        assert_eq!(plan, conns);
    }

    fn host_names(hosts: &[SshHost]) -> Vec<String> {
        hosts.iter().map(|h| h.name.clone()).collect()
    }

    fn grouped(name: &str, group: &str) -> SshHost {
        SshHost {
            group: group.into(),
            ..ssh_host(name, "", "")
        }
    }

    #[test]
    fn rows_put_ungrouped_entries_first_then_each_group_with_its_members() {
        let hosts = vec![
            grouped("a", "prod"),
            grouped("loose", ""),
            grouped("b", "prod"),
            grouped("c", "dev"),
        ];
        let rows = build_rows(&hosts, |h| &h.group);
        assert_eq!(
            rows,
            vec![
                RowItem::Item(1),
                RowItem::Group("prod".into()),
                RowItem::Item(0),
                RowItem::Item(2),
                RowItem::Group("dev".into()),
                RowItem::Item(3),
            ]
        );
        assert_eq!(members_of(&hosts, |h| &h.group, "prod"), vec![0, 2]);
    }

    #[test]
    fn an_entry_moves_among_its_own_group_and_leaves_the_rest_alone() {
        let mut hosts = vec![
            grouped("a", "prod"),
            grouped("loose", ""),
            grouped("b", "prod"),
            grouped("c", "dev"),
        ];
        // "b" is the second member of prod; up puts it first.
        let moved = reorder(&mut hosts, |h| &h.group, &RowItem::Item(2), Move::Up);
        assert_eq!(moved, Some(RowItem::Item(0)));
        assert_eq!(
            host_names(&hosts),
            vec!["b".to_string(), "loose".into(), "a".into(), "c".into()]
        );
    }

    #[test]
    fn an_entry_at_the_edge_of_its_group_does_not_leave_it() {
        let mut hosts = vec![grouped("a", "prod"), grouped("b", "prod"), grouped("c", "dev")];
        // Down from the last member of prod would land it in dev, which is a
        // group change and not something a reorder may do.
        assert_eq!(
            reorder(&mut hosts, |h| &h.group, &RowItem::Item(1), Move::Down),
            None
        );
        assert_eq!(host_names(&hosts), vec!["a".to_string(), "b".into(), "c".into()]);
    }

    #[test]
    fn a_group_header_moves_the_whole_group_past_the_next_one() {
        let mut hosts = vec![
            grouped("a", "prod"),
            grouped("loose", ""),
            grouped("b", "prod"),
            grouped("c", "dev"),
        ];
        let moved = reorder(
            &mut hosts,
            |h| &h.group,
            &RowItem::Group("dev".into()),
            Move::Up,
        );
        assert_eq!(moved, Some(RowItem::Group("dev".into())));
        // Members keep their order, and the ungrouped entry stays on top.
        assert_eq!(
            host_names(&hosts),
            vec!["loose".to_string(), "c".into(), "a".into(), "b".into()]
        );
        assert_eq!(
            build_rows(&hosts, |h| &h.group),
            vec![
                RowItem::Item(0),
                RowItem::Group("dev".into()),
                RowItem::Item(1),
                RowItem::Group("prod".into()),
                RowItem::Item(2),
                RowItem::Item(3),
            ]
        );
    }

    #[test]
    fn a_page_stops_at_the_ends_where_the_arrows_would_wrap() {
        assert_eq!(page_to(0, 40, Move::Down), 10);
        assert_eq!(page_to(35, 40, Move::Down), 39);
        assert_eq!(page_to(3, 40, Move::Up), 0);
        // A list shorter than a page, and an empty one, still land on a row
        // that exists.
        assert_eq!(page_to(2, 4, Move::Down), 3);
        assert_eq!(page_to(0, 0, Move::Down), 0);
    }

    #[test]
    fn the_first_group_has_nowhere_further_up_to_go() {
        let mut hosts = vec![grouped("a", "prod"), grouped("c", "dev")];
        assert_eq!(
            reorder(
                &mut hosts,
                |h| &h.group,
                &RowItem::Group("prod".into()),
                Move::Up
            ),
            None
        );
        assert_eq!(host_names(&hosts), vec!["a".to_string(), "c".into()]);
    }

    #[test]
    fn ungrouped_entries_reorder_among_themselves_and_stay_above_the_groups() {
        let mut hosts = vec![grouped("a", "prod"), grouped("l1", ""), grouped("l2", "")];
        let moved = reorder(&mut hosts, |h| &h.group, &RowItem::Item(2), Move::Up);
        assert_eq!(moved, Some(RowItem::Item(1)));
        assert_eq!(host_names(&hosts), vec!["a".to_string(), "l2".into(), "l1".into()]);
        assert_eq!(
            build_rows(&hosts, |h| &h.group),
            vec![
                RowItem::Item(1),
                RowItem::Item(2),
                RowItem::Group("prod".into()),
                RowItem::Item(0),
            ]
        );
    }

    #[test]
    fn a_vpn_profile_moves_by_name_and_stops_at_the_end_of_the_list() {
        let mut profiles = vec![
            WireguardProfile {
                name: "home".into(),
                ..Default::default()
            },
            WireguardProfile {
                name: "work".into(),
                ..Default::default()
            },
        ];
        assert_eq!(
            move_named(&mut profiles, |p| &p.name, "work", Move::Up),
            Some(0)
        );
        assert_eq!(profiles[0].name, "work");
        assert_eq!(move_named(&mut profiles, |p| &p.name, "work", Move::Up), None);
        assert_eq!(
            move_named(&mut profiles, |p| &p.name, "gone", Move::Down),
            None
        );
        assert_eq!(profiles[0].name, "work");
    }

    #[test]
    fn a_list_without_groups_has_a_row_per_entry() {
        let hosts = vec![ssh_host("a", "", ""), ssh_host("b", "", "")];
        let rows = build_rows(&hosts, |h| &h.group);
        assert_eq!(rows, vec![RowItem::Item(0), RowItem::Item(1)]);
    }

    #[test]
    fn a_missing_dependency_names_the_tunnel_that_is_gone() {
        let hosts = vec![ssh_host("login", "", "deleted")];
        let err = catalog(&[], &hosts)
            .build_plan(vec![Step::Ssh("login".into())])
            .unwrap_err();
        assert!(err.contains("'deleted'"), "{err}");
    }

    #[test]
    fn only_what_is_up_and_asks_for_the_profile_counts_as_a_rider() {
        let ts = vec![
            tunnel("up-on-home", "netbird:home", ""),
            tunnel("down-on-home", "netbird:home", ""),
            tunnel("on-work", "netbird:work", ""),
        ];
        let conns = vec![rdp_conn("desk", "netbird:home"), rdp_conn("other", "")];
        let cat = Catalog {
            tunnels: &ts,
            ssh_hosts: &[],
            rdp_conns: &conns,
        };
        let (tunnels, rdp) =
            cat.riders_cut_by("netbird:home", "", &|n| n == "up-on-home", &|n| n == "desk");
        assert_eq!(tunnels, ["up-on-home"]);
        assert_eq!(rdp, ["desk"]);
    }

    #[test]
    fn a_legacy_bare_profile_name_rides_on_the_same_netbird_profile() {
        // "home" is how a requirement was written before there was more than
        // one client, so it must count against netbird:home.
        let ts = vec![tunnel("legacy", "home", "")];
        let cat = catalog(&ts, &[]);
        let (tunnels, _) = cat.riders_cut_by("netbird:home", "", &|_| true, &|_| true);
        assert_eq!(tunnels, ["legacy"]);
    }

    fn pangolin_view() -> VpnView {
        let mut view = view_with(&[(ProviderId::Pangolin, &["me#acme", "me#beta"])]);
        for p in &mut view.providers[ProviderId::Pangolin.index()].profiles {
            let label = p.name.split('#').nth(1).unwrap().to_string();
            p.within = Some(crate::vpn::Within {
                parent: "me".into(),
                label,
            });
        }
        view
    }

    #[test]
    fn an_organisation_is_filed_inside_its_account_beside_any_organisation() {
        let picker = Picker::vpn(&pangolin_view(), "");
        let account = ["pangolin".to_string(), "me".to_string()];
        let inside: Vec<&str> = picker
            .options
            .iter()
            .filter(|o| o.folder == account)
            .map(|o| o.value.as_str())
            .collect();
        assert_eq!(inside, ["pangolin:me", "pangolin:me#acme", "pangolin:me#beta"]);
    }

    #[test]
    fn a_requirement_from_before_organisations_still_names_an_option() {
        let picker = Picker::vpn(&pangolin_view(), "pangolin:me");
        assert_eq!(picker.value(), "pangolin:me");
        assert!(picker.options.iter().all(|o| !o.name.contains("(missing)")));
    }

    #[test]
    fn an_account_on_several_organisations_is_still_one_profile() {
        let view = pangolin_view();
        let state = &view.providers[ProviderId::Pangolin.index()];
        assert_eq!(state.sole_profile().as_deref(), Some("me"));
    }

    #[test]
    fn an_organisation_is_more_specific_than_its_account_and_excludes_another() {
        let mut vpn = vec!["pangolin:me".to_string()];
        Catalog::merge_vpn(&mut vpn, "pangolin:me#acme").unwrap();
        assert_eq!(vpn, ["pangolin:me#acme"]);
        // Asking for the account afterwards adds nothing.
        Catalog::merge_vpn(&mut vpn, "pangolin:me").unwrap();
        assert_eq!(vpn, ["pangolin:me#acme"]);
        // One client is on one organisation.
        assert!(Catalog::merge_vpn(&mut vpn, "pangolin:me#beta").is_err());
    }

    #[test]
    fn moving_an_account_between_organisations_only_cuts_what_asked_for_the_old_one() {
        let ts = vec![
            tunnel("on-acme", "pangolin:me#acme", ""),
            tunnel("on-beta", "pangolin:me#beta", ""),
            tunnel("on-account", "pangolin:me", ""),
        ];
        let cat = catalog(&ts, &[]);
        let up = |_: &str| true;
        let (tunnels, _) = cat.riders_cut_by("pangolin:me#acme", "pangolin:me#beta", &up, &up);
        assert_eq!(tunnels, ["on-acme"]);
        // Going to another account takes the account's riders too.
        let (tunnels, _) = cat.riders_cut_by("pangolin:me#acme", "pangolin:you", &up, &up);
        assert_eq!(tunnels, ["on-acme", "on-account"]);
    }

    #[test]
    fn a_hash_means_nothing_on_a_client_without_scopes() {
        assert!(!profile_covers(ProviderId::Wireguard, "home", "home#2"));
        assert!(profile_covers(ProviderId::Pangolin, "me", "me#acme"));
        assert!(!profile_covers(ProviderId::Pangolin, "me#acme", "me"));
        assert!(!profile_covers(ProviderId::Pangolin, "me", "mexico#acme"));
    }

    #[test]
    fn nothing_rides_on_a_profile_no_one_asks_for() {
        // The switch then goes through without a prompt.
        let ts = vec![tunnel("a", "netbird:work", "")];
        let cat = catalog(&ts, &[]);
        let (tunnels, rdp) = cat.riders_cut_by("netbird:home", "", &|_| true, &|_| true);
        assert!(tunnels.is_empty() && rdp.is_empty());
    }

    #[test]
    fn a_tunnel_riding_an_ssh_host_takes_on_what_that_host_needs() {
        let mut t = tunnel("app", "", "");
        t.ssh_host = ssh_entry_ref("jump");
        // The host itself is only reachable over a VPN and another tunnel.
        let hosts = vec![ssh_host("jump", "wireguard:office", "base")];
        let ts = vec![t, tunnel("base", "", "")];
        let plan = catalog(&ts, &hosts)
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(
            names(&plan),
            vec!["vpn wireguard: office", "tun base", "tun app"]
        );
        // No ssh session is opened: the host is how the tunnel connects, not
        // something that has to be up first.
        assert!(!plan.iter().any(|s| matches!(s, Step::Ssh(_))));
    }

    #[test]
    fn a_tunnel_and_the_host_it_rides_can_need_different_vpns() {
        let mut t = tunnel("app", "netbird:work", "");
        t.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "wireguard:office", "")];
        let ts = vec![t];
        let plan = catalog(&ts, &hosts)
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(
            names(&plan),
            vec!["vpn netbird: work", "vpn wireguard: office", "tun app"]
        );
    }

    #[test]
    fn two_profiles_of_one_client_still_clash_when_one_comes_from_the_host() {
        let mut t = tunnel("app", "wireguard:home", "");
        t.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "wireguard:office", "")];
        let ts = vec![t];
        let err = catalog(&ts, &hosts)
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap_err();
        assert!(err.contains("at the same time"), "{err}");
    }

    #[test]
    fn a_tunnel_stacked_on_one_that_rides_a_host_gets_the_whole_chain() {
        let mut base = tunnel("base", "", "");
        base.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "netbird:work", "")];
        let ts = vec![tunnel("app", "", "base"), base];
        let plan = catalog(&ts, &hosts)
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap();
        assert_eq!(names(&plan), vec!["vpn netbird: work", "tun base", "tun app"]);
    }

    #[test]
    fn a_tunnel_that_rides_a_host_needing_that_very_tunnel_is_a_cycle() {
        let mut t = tunnel("app", "", "");
        t.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "", "app")];
        let ts = vec![t];
        let err = catalog(&ts, &hosts)
            .build_plan(vec![Step::Tunnel("app".into())])
            .unwrap_err();
        assert!(err.contains("dependency cycle"), "{err}");
    }

    #[test]
    fn taking_a_vpn_down_counts_a_tunnel_that_only_needs_it_through_its_host() {
        let mut t = tunnel("app", "", "");
        t.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "netbird:work", "")];
        let ts = vec![t];
        let (tunnels, _) = catalog(&ts, &hosts).riders_cut_by("netbird:work", "", &|_| true, &|_| false);
        assert_eq!(tunnels, vec!["app".to_string()]);
    }

    #[test]
    fn saving_a_tunnel_that_closes_a_loop_is_caught() {
        let ts = vec![tunnel("a", "", "b"), tunnel("b", "", "a")];
        assert!(tunnel_cycle(&ts, &[], "a").is_some());
        let fine = vec![tunnel("a", "", ""), tunnel("b", "", "a")];
        assert!(tunnel_cycle(&fine, &[], "b").is_none());
    }

    #[test]
    fn a_loop_that_runs_through_an_ssh_host_is_caught_too() {
        // The tunnel rides a host that cannot be reached without the tunnel.
        let mut a = tunnel("a", "", "");
        a.ssh_host = ssh_entry_ref("jump");
        let hosts = vec![ssh_host("jump", "", "a")];
        assert_eq!(
            tunnel_cycle(&[a.clone()], &hosts, "a").as_deref(),
            Some("a → a")
        );
        // And is not reported when the host needs a different tunnel.
        let hosts = vec![ssh_host("jump", "", "b")];
        let ts = vec![a, tunnel("b", "", "")];
        assert!(tunnel_cycle(&ts, &hosts, "a").is_none());
    }
}
