//! Resolve TeamSpeak server addresses of any kind.
// Changes with TeamSpeak client 3.1:
// https://support.teamspeakusa.com/index.php?/Knowledgebase/Article/View/332

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str;

use futures::prelude::*;
use hickory_net::proto::rr::RData;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{CLOUDFLARE, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use itertools::Itertools;
use rand::RngExt;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{self, TcpStream};
use tokio::time::Duration;
use tracing::{debug, instrument, warn};

const DEFAULT_PORT: u16 = 9987;
const DNS_PREFIX_TCP: &str = "_tsdns._tcp.";
const DNS_PREFIX_UDP: &str = "_ts3._udp.";
const NICKNAME_LOOKUP_ADDRESS: &str = "https://named.myteamspeak.com/lookup";
/// Wait this amount of seconds before giving up.
const TIMEOUT_SECONDS: u64 = 10;

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
	#[error("Failed to create resolver: {0}")]
	CreateResolver(#[source] hickory_net::NetError),
	#[error("Invalid IPv4 address")]
	InvalidIp4Address,
	#[error("Invalid IPv6 address")]
	InvalidIp6Address,
	#[error("Invalid IP address")]
	InvalidIpAddress,
	#[error("Not a valid nickname")]
	InvalidNickname,
	#[error("Failed to parse port: {0}")]
	InvalidPort(#[source] std::num::ParseIntError),
	#[error("Failed to contact {0} server: {1}")]
	Io(&'static str, #[source] std::io::Error),
	#[error("Failed to parse url: {0}")]
	NicknameParseUrl(#[source] url::ParseError),
	#[error("Failed to resolve nickname: {0}")]
	NicknameResolve(#[source] reqwest::Error),
	#[error("Failed to resolve hostname: {0}")]
	ResolveHost(#[source] tokio::io::Error),
	#[error("Failed to get SRV record")]
	SrvLookup(#[source] hickory_net::NetError),
	#[error("tsdns did not return an ip address but {0:?}")]
	TsdnsAddressInvalidResponse(String),
	#[error("tsdns server does not know the address")]
	TsdnsAddressNotFound,
	#[error("Failed to parse tsdns response: {0}")]
	TsdnsParseResponse(#[source] std::str::Utf8Error),
}

#[derive(Debug, PartialEq, Eq)]
enum ParseIpResult<'a> {
	Addr(SocketAddr),
	Other(&'a str, Option<u16>),
}

/// Beware that this may be slow because it tries all available methods.
///
/// The following methods are tried:
/// 1. If the address is an ip, the ip is returned
/// 1. Server nicknames are resolved by a http request to TeamSpeak
/// 1. The SRV record at `_ts3._udp.<address>`
/// 1. The SRV record at `_tsdns._tcp.address.tld` to get the address of a tsdns
///    server, e.g. when the address is `ts3.subdomain.from.com`, the SRV record
///    at `_tsdns._tcp.from.com` is requested
/// 1. Directly resolve the address to an ip address
///
/// If a port is given with `:port`, it overwrites the automatically determined
/// port. IPv6 addresses are put in square brackets when a port is present:
/// `[::1]:9987`
#[instrument]
pub fn resolve(address: String) -> impl Stream<Item = Result<SocketAddr>> {
	resolve_with(address, SystemNetwork)
}

// Keep network selection private; production uses the OS and public nickname service.
trait ResolveNetwork: Clone + Send + Sync + 'static {
	fn dns(&self) -> Result<TokioResolver>;
	fn lookup_host(
		&self, host: &str, port: u16,
	) -> impl std::future::Future<Output = Result<Vec<SocketAddr>>> + Send;
	fn nickname_url(&self) -> &str {
		NICKNAME_LOOKUP_ADDRESS
	}
}

#[derive(Clone, Copy)]
struct SystemNetwork;

impl ResolveNetwork for SystemNetwork {
	fn dns(&self) -> Result<TokioResolver> {
		create_resolver()
	}

	async fn lookup_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
		net::lookup_host((host, port))
			.await
			.map(|addrs| addrs.collect())
			.map_err(Error::ResolveHost)
	}
}

fn resolve_with(
	address: String, network: impl ResolveNetwork,
) -> impl Stream<Item = Result<SocketAddr>> {
	debug!("Starting resolve");
	let addr;
	let port;
	match parse_ip(&address) {
		Ok(ParseIpResult::Addr(res)) => {
			return stream::once(future::ok(res)).left_stream();
		}
		Ok(ParseIpResult::Other(a, p)) => {
			addr = a.to_string();
			port = p;
			if let Some(port) = port {
				debug!(port, "Found port");
			}
		}
		Err(res) => return stream::once(future::err(res)).left_stream(),
	}

	// Resolve as nickname
	let res = if !address.contains('.') && addr != "localhost" {
		debug!("Resolving nickname");
		// Could be a server nickname
		resolve_nickname_with(address.clone(), network.clone())
			.map_ok(move |mut addr| {
				if let Some(port) = port {
					addr.set_port(port);
				}
				addr
			})
			.left_stream()
	} else {
		stream::once(future::err(Error::InvalidNickname)).right_stream()
	};

	// The system config does not yet work on android:
	// https://github.com/bluejekyll/trust-dns/issues/652
	let addr2 = addr.clone();
	let srv_network = network.clone();
	// TODO Move current span into stream
	let res = res.chain(
		stream::once(async move {
			// Try to get the address by an SRV record
			Result::<_>::Ok(resolve_srv(srv_network, format!("{DNS_PREFIX_UDP}{addr2}.")).map_ok(
				move |mut addr| {
					if let Some(port) = port {
						addr.set_port(port);
					}
					addr
				},
			))
		})
		.try_flatten(),
	);

	// Try to get the address of a tsdns server by an SRV record
	let addr2 = addr.clone();
	let srv_network = network.clone();
	// TODO Move current span into stream
	let res = res.chain(
		stream::once(async move {
			// Trim address to two components
			let name = if let Some(i) = addr2.rfind('.').and_then(|i| addr2[..i].rfind('.')) {
				&addr2[i + 1..]
			} else {
				&addr2
			};
			// Pick the first srv record of the first server that answers
			Result::<_>::Ok(resolve_srv(srv_network, format!("{DNS_PREFIX_TCP}{name}.")).and_then(
				move |srv| {
					let address = address.clone();
					async move {
						// Got tsdns server
						let mut addr = resolve_tsdns(srv, &address).await?;
						if let Some(port) = port {
							// Overwrite port if it was specified
							addr.set_port(port);
						}
						Ok(addr)
					}
				},
			))
		})
		.try_flatten(),
	);

	// Interpret as normal address and resolve with system resolver
	let res = res.chain(
		stream::once(async move {
			let res = network
				.lookup_host(&addr, port.unwrap_or(DEFAULT_PORT))
				.await?
				.into_iter()
				.map(Ok)
				.collect::<Vec<_>>();
			Result::<_>::Ok(stream::iter(res))
		})
		.try_flatten(),
	);

	// TODO Move current span into stream
	tokio_stream::StreamExt::timeout(res, Duration::from_secs(TIMEOUT_SECONDS))
		.filter_map(move |r: std::result::Result<Result<SocketAddr>, _>| {
			future::ready(match r {
				// Timeout
				Err(_) => None,
				// Error
				Ok(Err(error)) => {
					debug!(%error, "Resolver failed in one step");
					None
				}
				// Success
				Ok(Ok(r)) => Some(Ok(r)),
			})
		})
		.right_stream()
}

// Windows for some reason automatically adds a link-local address to the dns
// resolver. These addresses are usually not reachable and should be filtered out.
// See: https://superuser.com/questions/638566/strange-value-in-dns-shown-in-ipconfig
const FILTERED_IPS: &[IpAddr] = &[
	IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 1)),
	IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 2)),
	IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 3)),
];

fn create_resolver() -> Result<TokioResolver> {
	let (config, options) = match hickory_resolver::system_conf::read_system_conf() {
		Ok((mut config, options)) => {
			config.name_servers.retain(|ns| !FILTERED_IPS.contains(&ns.ip));
			(config, options)
		}
		Err(error) => {
			warn!(%error, "Failed to use system dns resolver config");
			// Fallback
			(ResolverConfig::udp_and_tcp(&CLOUDFLARE), ResolverOpts::default())
		}
	};
	let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
	*builder.options_mut() = options;
	builder.build().map_err(Error::CreateResolver)
}

fn parse_ip(address: &str) -> Result<ParseIpResult<'_>> {
	let mut addr = address;
	let mut port = None;
	if let Some(pos) = address.rfind(':') {
		// Either with port or IPv6 address
		if address.find(':').unwrap() == pos {
			// Port is appended
			addr = &address[..pos];
			port = Some(&address[pos + 1..]);
			if addr.chars().all(|c| c.is_ascii_digit() || c == '.') {
				// IPv4 address
				return Ok(ParseIpResult::Addr(
					std::net::ToSocketAddrs::to_socket_addrs(address)
						.map_err(|_| Error::InvalidIp4Address)?
						.next()
						.ok_or(Error::InvalidIp4Address)?,
				));
			}
		} else if let Some(pos_bracket) = address.rfind(']') {
			if pos_bracket < pos {
				// IPv6 address and port
				return Ok(ParseIpResult::Addr(
					std::net::ToSocketAddrs::to_socket_addrs(address)
						.map_err(|_| Error::InvalidIp6Address)?
						.next()
						.ok_or(Error::InvalidIp6Address)?,
				));
			} else if pos_bracket == address.len() - 1 && address.starts_with('[') {
				// IPv6 address
				return Ok(ParseIpResult::Addr(
					std::net::ToSocketAddrs::to_socket_addrs(&(
						&address[1..pos_bracket],
						DEFAULT_PORT,
					))
					.map_err(|_| Error::InvalidIp6Address)?
					.next()
					.ok_or(Error::InvalidIp6Address)?,
				));
			} else {
				return Err(Error::InvalidIpAddress);
			}
		} else {
			// IPv6 address
			return Ok(ParseIpResult::Addr(
				std::net::ToSocketAddrs::to_socket_addrs(&(address, DEFAULT_PORT))
					.map_err(|_| Error::InvalidIp6Address)?
					.next()
					.ok_or(Error::InvalidIp6Address)?,
			));
		}
	} else if address.chars().all(|c| c.is_ascii_digit() || c == '.') {
		// IPv4 address
		return Ok(ParseIpResult::Addr(
			std::net::ToSocketAddrs::to_socket_addrs(&(address, DEFAULT_PORT))
				.map_err(|_| Error::InvalidIp4Address)?
				.next()
				.ok_or(Error::InvalidIp4Address)?,
		));
	}
	let port = if let Some(port) = port.map(|p| p.parse().map_err(Error::InvalidPort)) {
		Some(port?)
	} else {
		None
	};
	Ok(ParseIpResult::Other(addr, port))
}

pub fn resolve_nickname(nickname: String) -> impl Stream<Item = Result<SocketAddr>> {
	resolve_nickname_with(nickname, SystemNetwork)
}

fn resolve_nickname_with(
	nickname: String, network: impl ResolveNetwork,
) -> impl Stream<Item = Result<SocketAddr>> {
	stream::once(async {
		let nickname = nickname;
		let url =
			reqwest::Url::parse_with_params(network.nickname_url(), Some(("name", &nickname)))
				.map_err(Error::NicknameParseUrl)?;
		let body = reqwest::get(url)
			.await
			.map_err(Error::NicknameResolve)?
			.error_for_status()
			.map_err(Error::NicknameResolve)?
			.text()
			.await
			.map_err(Error::NicknameResolve)?;
		let addrs = body
			.split(&['\r', '\n'][..])
			.filter(|s| !s.is_empty())
			.map(|s| Result::<_>::Ok(s.to_string()))
			.collect::<Vec<_>>();

		Result::<_>::Ok(
			stream::iter(addrs)
				.and_then(move |addr| {
					let network = network.clone();
					async move {
						match parse_ip(&addr)? {
							ParseIpResult::Addr(a) => Ok(stream::once(future::ok(a)).left_stream()),
							ParseIpResult::Other(a, p) => {
								let addrs =
									network.lookup_host(a, p.unwrap_or(DEFAULT_PORT)).await?;
								Ok(stream::iter(addrs).map(Result::<_>::Ok).right_stream())
							}
						}
					}
				})
				.try_flatten(),
		)
	})
	.try_flatten()
}

pub async fn resolve_tsdns<A: net::ToSocketAddrs>(server: A, addr: &str) -> Result<SocketAddr> {
	let mut stream = TcpStream::connect(server).await.map_err(|e| Error::Io("tsdns", e))?;
	stream.write_all(addr.as_bytes()).await.map_err(|e| Error::Io("tsdns", e))?;
	let mut data = Vec::new();
	stream.read_to_end(&mut data).await.map_err(|e| Error::Io("tsdns", e))?;

	let addr = str::from_utf8(&data).map_err(Error::TsdnsParseResponse)?;
	if addr.starts_with("404") {
		return Err(Error::TsdnsAddressNotFound);
	}
	match parse_ip(addr)? {
		ParseIpResult::Addr(a) => Ok(a),
		_ => Err(Error::TsdnsAddressInvalidResponse(addr.to_string())),
	}
}

fn resolve_srv(
	network: impl ResolveNetwork, addr: String,
) -> impl Stream<Item = Result<SocketAddr>> {
	stream::once(async {
		let resolver = network.dns()?;
		let lookup = resolver.srv_lookup(addr).await.map_err(Error::SrvLookup)?;
		let srvs = lookup
			.answers()
			.iter()
			.map(|r| {
				let RData::SRV(srv) = &r.data else { panic!("Unexpected answer") };
				srv.clone()
			})
			.collect::<Vec<_>>();

		let srvs = srvs.into_iter().sorted_by_key(|srv| srv.priority).collect::<Vec<_>>();
		let prios = srvs.into_iter().chunk_by(|srv| srv.priority);
		let mut sorted_entries = Vec::new();
		for (_, entries) in &prios {
			// RFC 2782: zero-weight records come first and remain selectable.
			let mut entries = entries.sorted_by_key(|srv| srv.weight).collect::<Vec<_>>();
			while !entries.is_empty() {
				let total: u32 = entries.iter().map(|srv| u32::from(srv.weight)).sum();
				let selected = rand::rng().random_range(0..=total);
				let mut cumulative = 0;
				let index = entries
					.iter()
					.position(|srv| {
						cumulative += u32::from(srv.weight);
						cumulative >= selected
					})
					.unwrap();
				sorted_entries.push(entries.remove(index));
			}
		}

		let res = sorted_entries
			.into_iter()
			.map(|e| Ok((e.target.to_ascii(), e.port)))
			.collect::<Vec<Result<(String, u16)>>>();
		drop(resolver);
		Ok(stream::iter(res)
			.and_then(move |(e, port)| {
				let network = network.clone();
				async move {
					let res = network
						.lookup_host(&e, port)
						.await?
						.into_iter()
						.map(Ok)
						.collect::<Vec<_>>();
					Ok(stream::iter(res))
				}
			})
			.try_flatten())
	})
	.try_flatten()
}

#[cfg(test)]
#[path = "resolver/tests.rs"]
mod test;
