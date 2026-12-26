//! A node with the real eBPF programs, and the proxy in this process. `main.go` starts processes
//! that make the sockets of the applications in their own cgroups and network namespaces.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use lattice::proto::{self, ConfigDelta, PolicySet, Resource, node_report::Report, resource::Kind};
use lattice::{Guard, Label};
use prost::Message;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedMutexGuard, mpsc};
use wire::keys::{Keys, Lifetime};
use wire::maps::PodLabel;
use wire::node::{Node, Queued};

/// The name of the node.
pub const NODE: &str = "node-a";
const HOUR: Duration = Duration::from_secs(3600);

/// Makes each governed pod a sandbox, whose containers have their own network stack.
pub static SANDBOX: LazyLock<bool> = LazyLock::new(|| std::env::var_os("SANDBOX").is_some());

pub const SECRET: Label = Label {
    secrecy: 192,
    compartments: 2,
    ..Label::BOTTOM
};

static TOOL: LazyLock<PathBuf> = LazyLock::new(|| {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("node");
    let built = Command::new("go")
        .args(["build", "-buildvcs=false", "-o"])
        .arg(&path)
        .arg("./crates/wire/tests/node")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .status();
    assert!(built.unwrap().success(), "building the test node");
    path
});

/// A certificate authority.
pub struct Authority {
    pub certificate: String,
    pub key: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

/// The proxy trusts this authority.
pub static AUTHORITY: LazyLock<Authority> = LazyLock::new(|| {
    let authority = Authority::new("trusted");
    let name = format!("authority-{}.pem", std::process::id());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, &authority.certificate).unwrap();
    // SAFETY: the tests read the environment only through `std::env`, which has a lock.
    unsafe { std::env::set_var("SSL_CERT_FILE", path) };
    authority
});

impl Authority {
    pub fn new(name: &str) -> Self {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        Self {
            certificate: issuer.pem(),
            key: issuer.key().serialize_pem(),
            issuer,
        }
    }

    pub fn server(&self, name: &str) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new([name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let builder = ServerConfig::builder_with_provider(wire::tls::provider())
            .with_safe_default_protocol_versions();
        Arc::new(
            builder
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate.der().clone()], key)
                .unwrap(),
        )
    }

    pub fn client(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(wire::tls::provider())
            .with_safe_default_protocol_versions();
        Arc::new(
            builder
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }
}

struct Tool {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Tool {
    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("the test node ended")
    }

    fn call(&mut self, request: &Value) -> io::Result<Value> {
        writeln!(self.input.as_mut().unwrap(), "{request}")?;
        let reply = self.read();
        match reply["Error"].as_str() {
            Some(error) => Err(io::Error::other(error.to_owned())),
            None => Ok(reply),
        }
    }
}

impl Drop for Tool {
    fn drop(&mut self) {
        drop(self.input.take());
        let ended = self.child.wait().unwrap();
        if !std::thread::panicking() {
            assert!(ended.success(), "the test node failed");
        }
    }
}

/// A node with its proxy.
pub struct TestNode {
    machine: Arc<Machine>,
    pub node: Arc<Node>,
    pub reports: tokio::sync::Mutex<mpsc::Receiver<Queued>>,
}

/// The parts that all nodes share.
struct Machine {
    tool: Mutex<Tool>,
    count: Mutex<u32>,
    nodes: Mutex<Vec<Arc<Node>>>,
    _alone: OwnedMutexGuard<()>,
}

/// The rule for one destination.
pub struct Target {
    pub to: &'static str,
    pub port: u16,
    pub rule: proto::Rule,
}

/// A rule that sends the traffic to the proxy.
pub fn target(to: &'static str, port: u16) -> Target {
    Target {
        to,
        port,
        rule: proto::Rule {
            redirect: true,
            ..Default::default()
        },
    }
}

/// Accepts all labels up to `max_secrecy`.
pub fn ceiling(max_secrecy: u8) -> proto::Guard {
    Guard {
        max_secrecy,
        ..Guard::UNGUARDED
    }
    .into()
}

impl Target {
    pub fn source(mut self, label: Label) -> Self {
        self.rule.source = Some(label.into());
        self
    }

    pub fn protocol(mut self, protocol: proto::Protocol) -> Self {
        self.rule.protocol = protocol.into();
        self
    }

    pub fn tls(mut self, modes: &[proto::TlsMode]) -> Self {
        self.rule.tls = modes.iter().map(|m| (*m).into()).collect();
        self
    }

    /// Adds a guard on secrecy, with optional conditions on the method and the MCP tool.
    pub fn guard(mut self, max_secrecy: u8, methods: &[&str], tools: &[&str]) -> Self {
        let texts = |all: &[&str]| all.iter().map(|t| t.to_string()).collect();
        self.sink(proto::SinkGuard {
            name: "ns/policy/guard".into(),
            bounds: Some(ceiling(max_secrecy)),
            http_methods: texts(methods),
            mcp_tools: texts(tools),
            ..Default::default()
        });
        self
    }

    pub fn sink(&mut self, sink: proto::SinkGuard) {
        let methods = sink.http_methods.is_empty();
        if methods && sink.mcp_tools.is_empty() && sink.json_fields.is_empty() {
            self.rule.enforce = sink.bounds;
        }
        self.rule.opaque_enforce = sink.bounds;
        self.rule.sink_guards.push(sink);
    }
}

/// Compiles targets with different destinations.
pub fn policy(id: u32, granularity: proto::Granularity, targets: Vec<Target>) -> PolicySet {
    let mut set = PolicySet {
        granularity: granularity.into(),
        strict_heap_isolation: true,
        kernel_id: id,
        dictionary_epoch: 1,
        ..Default::default()
    };
    for (index, target) in (1..).zip(targets) {
        set.rules.push(proto::Rule {
            index,
            ..target.rule
        });
        let (ip, length) = target.to.split_once('/').unwrap_or((target.to, "32"));
        let protocol = if target.port == 0 { 0 } else { 6 };
        let Ok(IpAddr::V4(ip)) = ip.parse() else {
            set.fqdns.push(proto::FqdnRule {
                pattern: ip.into(),
                port: target.port.into(),
                protocol,
                rule: index,
                guarded: set.rules.last().is_some_and(|r| !r.sink_guards.is_empty()),
            });
            continue;
        };
        if length == "0" {
            set.external_rule = index;
        }
        set.prefixes.push(proto::Prefix {
            address: ip.to_ipv6_mapped().octets().to_vec(),
            length: 96 + length.parse::<u32>().unwrap(),
            port: target.port.into(),
            protocol,
            rule: index,
        });
    }
    set
}

/// A policy set for a pod whose connections all go through the proxy.
pub fn sandbox(id: u32, targets: Vec<Target>) -> PolicySet {
    policy(id, proto::Granularity::Sandbox, targets)
}

fn delta(upserts: Vec<Resource>) -> ConfigDelta {
    ConfigDelta {
        upserts,
        removed: Vec::new(),
        synced: true,
    }
}

/// The public keys of a node.
fn public_keys(node: &Node) -> impl Iterator<Item = (String, Kind)> {
    let keys = node.keys.public(&node.name).keys.into_iter();
    keys.map(|key| {
        let name = format!("key/{}/{}/{}", node.name, key.usage, key.epoch);
        let node = node.name.clone();
        (name, Kind::PublicKey(proto::PublicKey { node, ..key }))
    })
}

fn peer(ip: IpAddr, node: &str) -> (String, Kind) {
    let peer = proto::Peer {
        ip: ip.to_string(),
        node: node.into(),
        ..Default::default()
    };
    (format!("peer/{ip}"), Kind::Peer(peer))
}

impl TestNode {
    pub async fn new() -> Arc<Self> {
        Self::with_resolver("127.0.0.1:53".parse().unwrap()).await
    }

    pub async fn with_resolver(resolver: SocketAddr) -> Arc<Self> {
        // The process of the tests can be in one cgroup only.
        static ALONE: LazyLock<Arc<tokio::sync::Mutex<()>>> = LazyLock::new(Arc::default);
        let alone = ALONE.clone().lock_owned().await;
        LazyLock::force(&AUTHORITY);
        let _ = tracing_subscriber::fmt()
            .with_env_filter("wire=debug")
            .with_test_writer()
            .try_init();
        let mut child = Command::new(&*TOOL)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (input, output) = (
            child.stdin.take(),
            BufReader::new(child.stdout.take().unwrap()),
        );
        let mut tool = Tool {
            child,
            input,
            output,
        };
        let pins = tool.read()["Pins"].as_str().unwrap().into();
        let machine = Arc::new(Machine {
            tool: Mutex::new(tool),
            count: Mutex::default(),
            nodes: Mutex::default(),
            _alone: alone,
        });
        Self::start(NODE, pins, resolver, machine).await
    }

    /// Starts the proxy of a different node. The two nodes share the maps, and each proxy has its own
    /// pods. This must be before the first pod.
    pub async fn second(&self) -> Arc<Self> {
        let (pins, machine) = (self.node.pin_path.clone(), self.machine.clone());
        Self::start("node-b", pins, self.node.resolver, machine).await
    }

    async fn start(
        name: &str,
        pins: PathBuf,
        resolver: SocketAddr,
        machine: Arc<Machine>,
    ) -> Arc<Self> {
        let lifetime = Lifetime {
            rotation: HOUR,
            validity: HOUR,
        };
        let (sender, reports) = mpsc::channel(4096);
        let keys = Keys::new(lifetime, lifetime).unwrap();
        let node = Node::new(name.into(), pins, resolver, 64 << 20, keys, sender).unwrap();
        node.open_maps().unwrap();
        tokio::spawn(node.clone().beat());
        machine.nodes.lock().unwrap().push(node.clone());
        let keys = Vec::from_iter(
            machine
                .nodes
                .lock()
                .unwrap()
                .iter()
                .flat_map(|n| public_keys(n)),
        );
        let settings = proto::Settings {
            trust_domain: "test".into(),
            cluster_domain: "cluster.local".into(),
            internal_cidrs: vec!["10.0.0.0/25".into()],
        };
        let bits = [("Finance".to_owned(), 0), ("CustomerPII".to_owned(), 1)].into();
        let dictionary = proto::Dictionary {
            epoch: 1,
            bits,
            ..Default::default()
        };
        let this = Arc::new(Self {
            machine,
            node,
            reports: tokio::sync::Mutex::new(reports),
        });
        let fixed = [
            ("settings".to_owned(), Kind::Settings(settings)),
            ("dictionary".to_owned(), Kind::Dictionary(dictionary)),
        ];
        this.apply(fixed.into_iter().chain(keys)).await;
        this
    }

    pub fn call(&self, request: Value) -> Value {
        self.machine
            .tool
            .lock()
            .unwrap()
            .call(&request)
            .unwrap_or_else(|e| panic!("{request}: {e}"))
    }

    /// Sends resources to the proxy, and those that are not of a pod also to the other nodes.
    pub async fn apply(&self, resources: impl IntoIterator<Item = (String, Kind)>) {
        let (own, shared): (Vec<_>, Vec<_>) = resources
            .into_iter()
            .map(|(name, kind)| Resource {
                name,
                kind: Some(kind),
            })
            .partition(|r| matches!(r.kind, Some(Kind::Pod(_) | Kind::PolicySet(_))));
        let nodes = self.machine.nodes.lock().unwrap().clone();
        for node in nodes {
            node.apply(delta(shared.clone())).await;
        }
        self.node.apply(delta(own)).await;
    }

    /// Sets the node of a governed address.
    pub async fn set_peer(&self, ip: IpAddr, node: &str) {
        self.apply([peer(ip, node)]).await;
    }

    /// Sets the node of a governed address, and the other nodes do not get it.
    pub async fn set_own_peer(&self, ip: IpAddr, node: &str) {
        self.apply_own([peer(ip, node)]).await;
    }

    /// Adds the keys of a node, and the other nodes do not get them.
    pub async fn add_keys(&self, of: &Node) {
        self.apply_own(public_keys(of)).await;
    }

    /// Removes the keys of a node, and the other nodes keep them.
    pub async fn remove_keys(&self, of: &Node) {
        let removed = public_keys(of).map(|(name, _)| name).collect();
        let delta = ConfigDelta {
            removed,
            ..delta(Vec::new())
        };
        self.node.apply(delta).await;
    }

    async fn apply_own(&self, resources: impl IntoIterator<Item = (String, Kind)>) {
        let resources = resources.into_iter().map(|(name, kind)| Resource {
            name,
            kind: Some(kind),
        });
        self.node.apply(delta(resources.collect())).await;
    }

    fn next(&self) -> u32 {
        let mut count = self.machine.count.lock().unwrap();
        *count += 1;
        *count
    }

    fn app(self: &Arc<Self>, name: &str, slot: u32, reply: &Value) -> App {
        App {
            host: self.clone(),
            name: name.into(),
            slot,
            pid: reply["PID"].as_i64().unwrap() as i32,
            netns: reply["Netns"].as_str().unwrap_or("").into(),
            ip: reply["IP"].as_str().unwrap().parse().unwrap(),
            conf: Mutex::default(),
        }
    }

    /// Starts a process that is not in a pod, with an address that is not in the cluster.
    pub fn external(self: &Arc<Self>, name: &str) -> App {
        self.process(name, self.next() + 128)
    }

    /// Starts a process that is not governed, with an address in the cluster.
    pub fn internal(self: &Arc<Self>, name: &str) -> App {
        self.process(name, self.next() + 64)
    }

    fn process(self: &Arc<Self>, name: &str, number: u32) -> App {
        let reply = self.call(json!({"op": "external", "name": name, "Policy": number}));
        self.app(name, 0, &reply)
    }

    /// Starts a pod in the network namespace of the node. The node gets a route to `to`.
    pub fn host_pod(self: &Arc<Self>, name: &str, to: &App) -> App {
        let reply = self.call(json!({"op": "hostPod", "name": name, "IP": to.ip}));
        self.app(name, 0, &reply)
    }

    /// Starts a governed pod, and waits for its listeners.
    pub async fn pod(self: &Arc<Self>, name: &str, set: PolicySet) -> App {
        self.pod_with(name, set, |_| {}).await
    }

    pub async fn pod_with(
        self: &Arc<Self>,
        name: &str,
        set: PolicySet,
        change: impl FnOnce(&mut proto::Pod),
    ) -> App {
        self.start_pod(name, set, change, *SANDBOX).await
    }

    /// Starts a governed pod that is a sandbox.
    pub async fn guest(self: &Arc<Self>, name: &str, set: PolicySet) -> App {
        self.start_pod(name, set, |_| {}, true).await
    }

    async fn start_pod(
        self: &Arc<Self>,
        name: &str,
        set: PolicySet,
        change: impl FnOnce(&mut proto::Pod),
        sandbox: bool,
    ) -> App {
        let slot = self.next();
        let reply =
            self.call(json!({"op": "pod", "name": name, "Policy": slot, "Sandbox": sandbox}));
        let app = self.app(name, slot, &reply);
        let mut pod = proto::Pod {
            uid: name.into(),
            namespace: "ns".into(),
            name: name.into(),
            service_account: name.into(),
            ips: vec![app.ip.to_string()],
            cgroup_id: reply["Cgroup"].as_u64().unwrap(),
            slot,
            netns_path: app.netns.clone(),
            sandbox,
            ..Default::default()
        };
        change(&mut pod);
        *app.conf.lock().unwrap() = pod;
        self.set_peer(app.ip, &self.node.name).await;
        app.set_policy(set).await;
        app
    }

    /// Waits for a report that `find` accepts.
    pub async fn report<T>(&self, find: impl Fn(Report) -> Option<T>) -> T {
        let mut reports = self.reports.lock().await;
        let wait = async {
            loop {
                let report = reports.recv().await.unwrap().0.report.unwrap();
                if let Some(found) = find(report) {
                    return found;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the report did not come")
    }
}

/// A process with its own network namespace.
pub struct App {
    pub host: Arc<TestNode>,
    pub name: String,
    pub ip: IpAddr,
    pub slot: u32,
    pid: i32,
    /// The path of the network namespace of the pod.
    netns: String,
    pub conf: Mutex<proto::Pod>,
}

impl App {
    pub fn at(&self, port: u16) -> SocketAddr {
        (self.ip, port).into()
    }

    /// Runs a system call in the process.
    pub fn call(&self, op: &str, mut request: Value) -> io::Result<Value> {
        request["op"] = op.into();
        request["name"] = self.name.as_str().into();
        self.host.machine.tool.lock().unwrap().call(&request)
    }

    /// Moves a socket of the process to this process.
    fn take(&self, reply: &Value) -> OwnedFd {
        let fd = reply["FD"].as_i64().unwrap() as i32;
        // SAFETY: the system calls have no pointers, and each result is a new file descriptor.
        let taken = unsafe {
            let process = libc::syscall(libc::SYS_pidfd_open, self.pid, 0) as i32;
            assert!(process >= 0, "{}", io::Error::last_os_error());
            let process = OwnedFd::from_raw_fd(process);
            let taken = libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), fd, 0) as i32;
            assert!(taken >= 0, "{}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(taken)
        };
        self.call("close", json!({"FD": fd})).unwrap();
        taken
    }

    pub fn dial(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = std::net::TcpStream::from(self.take(&self.call("dial", json!({"To": to}))?));
        socket.set_nonblocking(true)?;
        TcpStream::from_std(socket)
    }

    pub fn listen(&self, port: u16) -> TcpListener {
        let socket = std::net::TcpListener::from(
            self.take(&self.call("listen", json!({"Port": port})).unwrap()),
        );
        socket.set_nonblocking(true).unwrap();
        TcpListener::from_std(socket).unwrap()
    }

    pub fn udp(&self, op: &str, to: SocketAddr) -> UdpSocket {
        let socket = self.call(
            op,
            json!({"UDP": true, "To": to, "Port": if op == "listen" { to.port() } else { 0 }}),
        );
        let socket = std::net::UdpSocket::from(self.take(&socket.unwrap()));
        socket.set_nonblocking(true).unwrap();
        UdpSocket::from_std(socket).unwrap()
    }

    /// The local ports of the open connections from the namespace of the pod to `to`.
    pub fn connections(&self, to: SocketAddr) -> Vec<String> {
        let IpAddr::V4(ip) = to.ip() else {
            panic!("{to}")
        };
        let to = format!("{:08X}:{:04X}", u32::from_ne_bytes(ip.octets()), to.port());
        let table = std::fs::read_to_string(self.netns.replace("ns/net", "net/tcp")).unwrap();
        let sockets = table
            .lines()
            .map(|line| Vec::from_iter(line.split_whitespace()));
        let open = sockets.filter(|s| (s[2], s[3]) == (&to, "01"));
        open.map(|s| s[1].to_owned()).collect()
    }

    /// Sets the state of the network interface to `up` or `down`.
    pub fn set_link(&self, state: &str) {
        let namespace = format!("--net={}", self.netns);
        let mut command = Command::new("nsenter");
        command.args([&namespace, "ip", "link", "set", "eth0", state]);
        assert!(command.status().unwrap().success());
    }

    pub fn write(&self, fd: &Value, data: impl AsRef<[u8]>) -> io::Result<()> {
        self.call("write", json!({"FD": fd, "Data": STANDARD.encode(data)}))
            .map(drop)
    }

    pub fn read(&self, fd: &Value) -> io::Result<Vec<u8>> {
        let reply = self.call("read", json!({"FD": fd}))?;
        let data = reply["Data"].as_str().unwrap_or("");
        Ok(STANDARD.decode(data).unwrap())
    }

    /// Accepts a connection of `listener`, and reads until `end`. An answer cannot come before its
    /// request.
    pub fn accept_request(&self, listener: &Value, end: &[u8]) -> Value {
        let connection = self.call("accept", json!({"FD": listener})).unwrap()["FD"].clone();
        let mut got = Vec::new();
        while !got.windows(end.len()).any(|part| part == end) {
            let data = self.read(&connection).unwrap();
            assert!(!data.is_empty(), "{got:?}");
            got.extend(data);
        }
        connection
    }

    fn labels(&self) -> PodLabel {
        let maps = self.host.node.maps().unwrap();
        maps.labels.get(self.slot).unwrap()
    }

    /// The label of the pod.
    pub fn label(&self) -> Label {
        self.labels().all
    }

    /// The label of the input that no lease has.
    pub fn direct(&self) -> Label {
        self.labels().direct
    }

    /// Joins a label into the pod, as if it read a Secret.
    pub fn taint(&self, label: Label) {
        self.host
            .node
            .maps()
            .unwrap()
            .labels
            .join(self.slot, label, true)
            .unwrap();
    }

    /// Limits the data of the pod, as if it can write to a volume whose guard is the rule 2.
    pub fn limit(&self, max_secrecy: u8) {
        self.host.call(
            json!({"op": "limit", "name": self.name, "Slot": self.slot, "MaxSecrecy": max_secrecy}),
        );
    }

    /// Changes the policy set of the pod as the agent does.
    pub async fn set_policy(&self, set: PolicySet) {
        let id = set.kernel_id;
        let is_lease = set.granularity() == proto::Granularity::Lease;
        let flags = match set.granularity() {
            proto::Granularity::Sandbox => 0,
            proto::Granularity::Task => 1,
            proto::Granularity::Lease => 2,
        };
        self.host.call(
            json!({"op": "policy", "Policy": id, "Set": STANDARD.encode(set.encode_to_vec())}),
        );
        let name = format!("policy/{id}");
        let pod = {
            let mut conf = self.conf.lock().unwrap();
            conf.policy_set = name.clone();
            conf.generation += 1;
            conf.clone()
        };
        let (key, generation) = (format!("pod/{}", pod.uid), pod.generation);
        self.host
            .apply([(name, Kind::PolicySet(set)), (key.clone(), Kind::Pod(pod))])
            .await;
        let listening = |report| match report {
            Report::PodState(s) if s.name == key && s.generation == generation => Some(s.state()),
            _ => None,
        };
        assert_eq!(
            self.host.report(listening).await,
            proto::pod_state::State::Listening
        );
        self.host.call(json!({
            "op": "register", "name": self.name, "IP": self.ip, "Slot": self.slot, "Policy": id, "Flags": flags,
        }));
        self.host
            .call(json!({"op": "attach", "name": self.name, "All": is_lease}));
    }
}
