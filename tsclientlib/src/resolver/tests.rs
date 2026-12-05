use super::*;
use crate::tests::create_logger;
use hickory_net::proto::{
	op::{Message, ResponseCode},
	rr::{
		Name, Record, RecordType,
		rdata::{A, AAAA, SRV},
	},
};
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts};
use std::sync::{Arc, Mutex};
use tokio::{
	net::{TcpListener, UdpSocket},
	task::JoinHandle,
};

#[test]
fn parse_ip_without_port() {
	let res = parse_ip("127.0.0.1");
	assert_eq!(
		res.unwrap(),
		ParseIpResult::Addr(format!("127.0.0.1:{}", DEFAULT_PORT).parse().unwrap())
	);
}

#[test]
fn parse_ip_with_port() {
	let res = parse_ip("127.0.0.1:1");
	assert_eq!(res.unwrap(), ParseIpResult::Addr("127.0.0.1:1".parse().unwrap()));
}

#[test]
fn parse_ip6_without_port() {
	let res = parse_ip("::");
	assert_eq!(
		res.unwrap(),
		ParseIpResult::Addr(format!("[::]:{}", DEFAULT_PORT).parse().unwrap())
	);
}

#[test]
fn parse_ip6_without_port2() {
	let res = parse_ip("[::]");
	assert_eq!(
		res.unwrap(),
		ParseIpResult::Addr(format!("[::]:{}", DEFAULT_PORT).parse().unwrap())
	);
}

#[test]
fn parse_ip6_with_port() {
	let res = parse_ip("[::]:1");
	assert_eq!(res.unwrap(), ParseIpResult::Addr("[::]:1".parse().unwrap()));
}

#[test]
fn parse_ip_address_without_port() {
	assert_eq!(parse_ip("localhost").unwrap(), ParseIpResult::Other("localhost", None));
}

#[test]
fn parse_ip_address_with_port() {
	assert_eq!(parse_ip("localhost:1").unwrap(), ParseIpResult::Other("localhost", Some(1)));
}

#[test]
fn parse_ip_with_large_port() {
	assert!(parse_ip("127.0.0.1:65536").is_err());
}

#[tokio::test]
async fn resolve_localhost() {
	create_logger();
	let res: Vec<_> = resolve("127.0.0.1".into()).map(|r| r.unwrap()).collect().await;
	let addr = format!("127.0.0.1:{}", DEFAULT_PORT).parse::<SocketAddr>().unwrap();
	assert_eq!(res.as_slice(), &[addr]);
}

// Every fixture binds an ephemeral loopback port and owns its server task.
struct Server {
	address: SocketAddr,
	task: JoinHandle<()>,
}

impl Server {
	async fn finish(mut self) {
		tokio::time::timeout(Duration::from_secs(3), &mut self.task)
			.await
			.expect("local server did not finish")
			.expect("local server failed");
	}
}

impl Drop for Server {
	fn drop(&mut self) {
		self.task.abort();
	}
}

#[derive(Clone)]
struct LocalNetwork {
	resolver: TokioResolver,
	nickname_url: String,
}

impl ResolveNetwork for LocalNetwork {
	fn dns(&self) -> Result<TokioResolver> {
		Ok(self.resolver.clone())
	}
	async fn lookup_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
		let ips = self
			.resolver
			.lookup_ip(host)
			.await
			.map_err(|error| Error::ResolveHost(std::io::Error::other(error)))?;
		Ok(ips.iter().map(|ip| SocketAddr::new(ip, port)).collect())
	}
	fn nickname_url(&self) -> &str {
		&self.nickname_url
	}
}

struct DnsFixture {
	_server: Server,
	network: LocalNetwork,
	queries: Arc<Mutex<Vec<(String, RecordType)>>>,
}

impl DnsFixture {
	async fn new(records: Vec<Record>) -> Self {
		let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let address = socket.local_addr().unwrap();
		let queries = Arc::new(Mutex::new(Vec::new()));
		let observed = queries.clone();
		let task = tokio::spawn(async move {
			let mut buffer = [0; 4096];
			loop {
				let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
				let request = Message::from_vec(&buffer[..len]).unwrap();
				let mut response = Message::response(request.metadata.id, request.metadata.op_code);
				response.metadata.authoritative = true;
				response.metadata.recursion_available = true;
				response.metadata.recursion_desired = request.metadata.recursion_desired;
				for query in &request.queries {
					observed
						.lock()
						.unwrap()
						.push((query.name().to_ascii().to_lowercase(), query.query_type()));
					response.add_query(query.clone());
					if !records.iter().any(|r| r.name == *query.name()) {
						response.metadata.response_code = ResponseCode::NXDomain;
					}
					for record in &records {
						if record.name == *query.name()
							&& record.data.record_type() == query.query_type()
						{
							response.add_answer(record.clone());
						}
					}
				}
				socket.send_to(&response.to_vec().unwrap(), peer).await.unwrap();
			}
		});
		let mut nameserver = NameServerConfig::udp(address.ip());
		nameserver.connections[0].port = address.port();
		let config = ResolverConfig::from_name_servers(vec![nameserver]);
		let mut builder =
			TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
		let options = builder.options_mut();
		options.use_hosts_file = ResolveHosts::Never;
		options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
		options.timeout = Duration::from_millis(200);
		options.attempts = 1;
		options.cache_size = 0;
		let network = LocalNetwork {
			resolver: builder.build().unwrap(),
			// Unexpected nickname lookups must fail locally, never reach the public service.
			nickname_url: "http://127.0.0.1:0/lookup".into(),
		};
		Self { _server: Server { address, task }, network, queries }
	}

	fn queried(&self, name: &str, kind: RecordType) -> bool {
		self.queries.lock().unwrap().contains(&(name.into(), kind))
	}
}

fn a(name: &str, ip: [u8; 4]) -> Record {
	Record::from_rdata(Name::from_ascii(name).unwrap(), 0, RData::A(A(ip.into())))
}

fn srv(name: &str, priority: u16, weight: u16, port: u16, target: &str) -> Record {
	Record::from_rdata(
		Name::from_ascii(name).unwrap(),
		0,
		RData::SRV(SRV::new(priority, weight, port, Name::from_ascii(target).unwrap())),
	)
}

async fn tsdns(expected: &str, response: &[u8]) -> Server {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let address = listener.local_addr().unwrap();
	let expected = expected.as_bytes().to_vec();
	let response = response.to_vec();
	let task = tokio::spawn(async move {
		let (mut socket, _) = listener.accept().await.unwrap();
		let mut request = vec![0; expected.len()];
		socket.read_exact(&mut request).await.unwrap();
		assert_eq!(request, expected, "TSDNS must receive the original address");
		socket.write_all(&response).await.unwrap();
	});
	Server { address, task }
}

async fn nickname(expected_path: &str, status: u16, body: &str) -> Server {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let address = listener.local_addr().unwrap();
	let expected = format!("GET {expected_path} HTTP/1.1\r\n");
	let response = format!(
		"HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
		body.len()
	);
	let task = tokio::spawn(async move {
		let (mut socket, _) = listener.accept().await.unwrap();
		let mut request = Vec::new();
		while !request.ends_with(b"\r\n\r\n") {
			assert!(request.len() < 8192, "HTTP request headers too large");
			request.push(socket.read_u8().await.unwrap());
		}
		assert!(request.starts_with(expected.as_bytes()), "unexpected nickname request");
		socket.write_all(response.as_bytes()).await.unwrap();
	});
	Server { address, task }
}

async fn addresses(address: &str, network: LocalNetwork) -> Vec<SocketAddr> {
	tokio::time::timeout(
		Duration::from_secs(3),
		resolve_with(address.into(), network).try_collect(),
	)
	.await
	.expect("local resolution did not finish")
	.unwrap()
}

#[tokio::test]
async fn dns_fallback_resolves_ipv4_ipv6_and_explicit_port() {
	let dns = DnsFixture::new(vec![
		a("voice.test.", [192, 0, 2, 10]),
		Record::from_rdata(
			Name::from_ascii("voice.test.").unwrap(),
			0,
			RData::AAAA(AAAA("2001:db8::10".parse().unwrap())),
		),
	])
	.await;
	let mut actual = addresses("voice.test:4567", dns.network.clone()).await;
	actual.sort();
	let mut expected =
		vec!["192.0.2.10:4567".parse().unwrap(), "[2001:db8::10]:4567".parse().unwrap()];
	expected.sort();
	assert_eq!(actual, expected);
	assert!(dns.queried("_ts3._udp.voice.test.", RecordType::SRV));
	assert!(dns.queried("_tsdns._tcp.voice.test.", RecordType::SRV));
	assert!(addresses("absent.test", dns.network.clone()).await.is_empty());
}

#[tokio::test]
async fn srv_tsdns_and_host_results_preserve_order_and_port_override() {
	for explicit in [false, true] {
		let address = if explicit { "room.voice.test:4567" } else { "room.voice.test" };
		let server = tsdns(address, b"192.0.2.20:2345").await;
		let dns = DnsFixture::new(vec![
			srv("_ts3._udp.room.voice.test.", 0, 1, 1234, "srv.test."),
			a("srv.test.", [192, 0, 2, 10]),
			srv("_tsdns._tcp.voice.test.", 0, 1, server.address.port(), "tsdns.test."),
			a("tsdns.test.", [127, 0, 0, 1]),
			a("room.voice.test.", [192, 0, 2, 30]),
		])
		.await;
		let ports = if explicit { [4567; 3] } else { [1234, 2345, DEFAULT_PORT] };
		let expected: Vec<SocketAddr> = [10, 20, 30]
			.iter()
			.copied()
			.zip(ports)
			.map(|(last, port)| SocketAddr::from(([192, 0, 2, last], port)))
			.collect();
		assert_eq!(addresses(address, dns.network.clone()).await, expected);
		server.finish().await;
	}
}

#[tokio::test]
async fn srv_keeps_zero_weight_records_and_orders_priorities() {
	let dns = DnsFixture::new(vec![
		srv("_ts3._udp.voice.test.", 20, 0, 2020, "srv.test."),
		srv("_ts3._udp.voice.test.", 10, 0, 1010, "srv.test."),
		a("srv.test.", [192, 0, 2, 10]),
	])
	.await;
	assert_eq!(
		addresses("voice.test", dns.network.clone()).await,
		vec!["192.0.2.10:1010".parse().unwrap(), "192.0.2.10:2020".parse().unwrap()]
	);
}

#[tokio::test]
async fn srv_mixed_weights_return_each_target_once_within_priority_groups() {
	let dns = DnsFixture::new(vec![
		srv("_ts3._udp.voice.test.", 20, 9, 2021, "srv.test."),
		srv("_ts3._udp.voice.test.", 10, 0, 1010, "srv.test."),
		srv("_ts3._udp.voice.test.", 20, 0, 2020, "srv.test."),
		srv("_ts3._udp.voice.test.", 10, 5, 1011, "srv.test."),
		a("srv.test.", [192, 0, 2, 10]),
	])
	.await;
	let actual = addresses("voice.test", dns.network.clone()).await;
	let mut ports: Vec<_> = actual.iter().map(SocketAddr::port).collect();
	assert_eq!(ports.len(), 4);
	// Order within one priority is random; completeness and priority are not.
	ports[..2].sort();
	ports[2..].sort();
	assert_eq!(ports, [1010, 1011, 2020, 2021]);
}

#[tokio::test]
async fn tsdns_errors_fall_back_to_host_lookup() {
	for response in [b"404 not found".as_slice(), b"not-an-ip", b"\xff"] {
		let server = tsdns("voice.test", response).await;
		let dns = DnsFixture::new(vec![
			srv("_tsdns._tcp.voice.test.", 0, 1, server.address.port(), "tsdns.test."),
			a("tsdns.test.", [127, 0, 0, 1]),
			a("voice.test.", [192, 0, 2, 30]),
		])
		.await;
		assert_eq!(
			addresses("voice.test", dns.network.clone()).await,
			vec!["192.0.2.30:9987".parse().unwrap()]
		);
		server.finish().await;
	}
}

#[tokio::test]
async fn nickname_response_resolves_lines_hostnames_and_ports() {
	let server = nickname(
		"/lookup?name=local+nickname",
		200,
		"192.0.2.10\r\n\r\nnick.test:2345\n[2001:db8::10]:3456\n",
	)
	.await;
	let dns = DnsFixture::new(vec![a("nick.test.", [192, 0, 2, 20])]).await;
	let mut network = dns.network.clone();
	network.nickname_url = format!("http://{}/lookup", server.address);
	let actual: Vec<_> = tokio::time::timeout(
		Duration::from_secs(3),
		resolve_nickname_with("local nickname".into(), network).try_collect(),
	)
	.await
	.unwrap()
	.unwrap();
	assert_eq!(
		actual,
		vec![
			"192.0.2.10:9987".parse::<SocketAddr>().unwrap(),
			"192.0.2.20:2345".parse().unwrap(),
			"[2001:db8::10]:3456".parse().unwrap()
		]
	);
	server.finish().await;
}

#[tokio::test]
async fn nickname_precedes_dns_and_honors_explicit_port() {
	let server = nickname("/lookup?name=voice%3A4567", 200, "192.0.2.10:1234").await;
	let dns = DnsFixture::new(vec![a("voice.", [192, 0, 2, 20])]).await;
	let mut network = dns.network.clone();
	network.nickname_url = format!("http://{}/lookup", server.address);
	assert_eq!(
		addresses("voice:4567", network).await,
		vec!["192.0.2.10:4567".parse().unwrap(), "192.0.2.20:4567".parse().unwrap()]
	);
	server.finish().await;
}

#[tokio::test]
async fn nickname_http_failure_falls_back_to_dns() {
	let server = nickname("/lookup?name=voice", 503, "unavailable").await;
	let dns = DnsFixture::new(vec![a("voice.", [192, 0, 2, 20])]).await;
	let mut network = dns.network.clone();
	network.nickname_url = format!("http://{}/lookup", server.address);
	assert_eq!(addresses("voice", network).await, vec!["192.0.2.20:9987".parse().unwrap()]);
	server.finish().await;
}
