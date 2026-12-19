//! Host-side Egress allowlist proxy over `VZFileHandleNetworkDeviceAttachment`.
//!
//! Architecture:
//! - Host creates a `socketpair(AF_UNIX, SOCK_DGRAM, 0)`.
//! - One end goes to `VZFileHandleNetworkDeviceAttachment` inside `Virtualization.framework`.
//! - The other end feeds a `smoltcp` user-space L2 Ethernet + IPv4 stack (`10.77.0.1/24`,
//!   `any_ip = true`) running on a dedicated host thread.
//! - DNS (UDP/53): only domains matching the explicit allowlist are resolved; any private,
//!   RFC1918, loopback, link-local, or CGNAT IP in the answer is stripped (anti-DNS-rebinding).
//! - TCP: only connections to IPs resolved from an allowlisted domain (and never RFC1918/localhost)
//!   are bridged to the host network. Every attempt is logged as JSONL to `egress.jsonl`.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, IpAddress, IpCidr, IpProtocol, Ipv4Packet,
    TcpPacket, TcpSeqNumber, UdpPacket,
};

/// Host gateway IPv4 address inside the virtual L2 link.
pub const GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);

const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x02, 0x53, 0x41, 0x4e, 0x44, 0x01]);
const MAX_ETHERNET_MTU: usize = 1514;
const MAX_ACTIVE_TCP: usize = 32;
const TCP_BUF_SIZE: usize = 64 * 1024;

/// Domain allowlist policy enforced by the host Egress proxy.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    allowed_domains: Vec<String>,
}

impl EgressPolicy {
    /// Build a normalized domain allowlist (lowercased, trailing dots stripped).
    #[must_use]
    pub fn new(domains: Vec<String>) -> Self {
        let allowed_domains = domains
            .into_iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Self { allowed_domains }
    }

    /// Check whether `domain` matches an exact entry or `*.suffix` entry in the allowlist.
    #[must_use]
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        self.allowed_domains.iter().any(|rule| {
            if let Some(suffix) = rule.strip_prefix("*.") {
                norm == suffix
                    || (norm.len() > suffix.len()
                        && norm.ends_with(suffix)
                        && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.')
            } else {
                norm == *rule
            }
        })
    }
}

/// Returns `true` if `ip` is private (RFC1918), loopback, link-local, CGNAT, broadcast, or unspecified.
#[must_use]
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        // CGNAT 100.64.0.0/10 (RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Documentation / reserved >= 240.0.0.0
        || o[0] >= 240
}

#[derive(Serialize)]
struct EgressLogEvent<'a> {
    ts_unix_ms: u128,
    proto: &'a str,
    target: &'a str,
    action: &'a str,
    reason: &'a str,
}

struct EgressLogger {
    file: Option<File>,
}

impl EgressLogger {
    fn open(path: &Path) -> Self {
        let file = OpenOptions::new().create(true).append(true).open(path).ok();
        Self { file }
    }

    fn log(&mut self, proto: &str, target: &str, action: &str, reason: &str) {
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let ev = EgressLogEvent {
            ts_unix_ms,
            proto,
            target,
            action,
            reason,
        };
        if let Some(file) = &mut self.file
            && let Ok(line) = serde_json::to_string(&ev)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Running host-side Egress proxy owning the host end of the L2 `SOCK_DGRAM` pair.
pub struct EgressProxy {
    vm_fd: OwnedFd,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Create a `SOCK_DGRAM` pair and start the host Egress proxy thread.
    pub fn start(policy: EgressPolicy, log_path: PathBuf) -> Result<Self> {
        let mut fds = [-1i32; 2];
        // SAFETY: Standard POSIX `socketpair` creating two connected Unix datagram sockets.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error())
                .context("socketpair(AF_UNIX, SOCK_DGRAM) failed");
        }

        // Enlarge socket buffers so bursts of Ethernet frames are not dropped.
        let buf_sz: libc::c_int = 4 * 1024 * 1024;
        for fd in fds {
            // SAFETY: Valid newly created socket fds.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const buf_sz).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const buf_sz).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        // Set proxy end to non-blocking for the smoltcp poll loop.
        // SAFETY: Valid socket fd `fds[1]`.
        unsafe {
            let flags = libc::fcntl(fds[1], libc::F_GETFL, 0);
            if flags >= 0 {
                let _ = libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        // SAFETY: Both fds are newly created and owned exclusively here.
        let vm_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let proxy_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let thread = thread::spawn(move || {
            run_proxy_loop(proxy_fd, &policy, &log_path, &stop_flag);
        });

        Ok(Self {
            vm_fd,
            stop,
            thread: Some(thread),
        })
    }

    /// Raw fd to pass to `VZFileHandleNetworkDeviceAttachment`.
    #[must_use]
    pub fn vm_net_fd(&self) -> RawFd {
        self.vm_fd.as_raw_fd()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum IngressVerdict {
    Allow,
    Drop,
    Block {
        proto: &'static str,
        target: String,
        reason: &'static str,
        reply_frame: Option<Vec<u8>>,
    },
}

fn check_tcp_destination(
    dst_ip: Ipv4Addr,
    allowed_ips: &HashMap<Ipv4Addr, String>,
) -> std::result::Result<&str, &'static str> {
    if is_blocked_ipv4(dst_ip) {
        Err("blocked private/RFC1918/localhost IP")
    } else if let Some(domain) = allowed_ips.get(&dst_ip) {
        Ok(domain.as_str())
    } else {
        Err("IP not resolved from allowlisted domain")
    }
}

/// Enforce allowlist policy on raw guest Ethernet frames before `smoltcp` sees them.
///
/// Blocking disallowed TCP `SYN` frames here prevents `smoltcp` (`any_ip = true`) from
/// sending a bogus local `SYN-ACK` prior to `sock.abort()`, and blocking non-gateway UDP
/// prevents `1.1.1.1:53` probes from receiving proxy responses.
fn filter_guest_frame(frame: &[u8], allowed_ips: &HashMap<Ipv4Addr, String>) -> IngressVerdict {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return IngressVerdict::Drop;
    };

    match eth.ethertype() {
        EthernetProtocol::Arp => return IngressVerdict::Allow,
        EthernetProtocol::Ipv4 => {}
        _ => return IngressVerdict::Drop,
    }

    let Ok(ipv4) = Ipv4Packet::new_checked(eth.payload()) else {
        return IngressVerdict::Drop;
    };
    let dst_ip = ipv4.dst_addr();

    match ipv4.next_header() {
        IpProtocol::Udp => {
            let Ok(udp) = UdpPacket::new_checked(ipv4.payload()) else {
                return IngressVerdict::Drop;
            };
            if dst_ip == GATEWAY_IPV4 && udp.dst_port() == 53 {
                IngressVerdict::Allow
            } else {
                IngressVerdict::Block {
                    proto: "udp",
                    target: format!("{dst_ip}:{}", udp.dst_port()),
                    reason: "direct UDP outside gateway DNS is blocked",
                    reply_frame: None,
                }
            }
        }
        IpProtocol::Tcp => {
            let Ok(tcp) = TcpPacket::new_checked(ipv4.payload()) else {
                return IngressVerdict::Drop;
            };
            match check_tcp_destination(dst_ip, allowed_ips) {
                Ok(_) => IngressVerdict::Allow,
                Err(reason) => {
                    if tcp.syn() && !tcp.ack() {
                        let rst = build_tcp_rst_frame(&eth, &ipv4, &tcp);
                        IngressVerdict::Block {
                            proto: "tcp",
                            target: format!("{dst_ip}:{}", tcp.dst_port()),
                            reason,
                            reply_frame: Some(rst),
                        }
                    } else {
                        IngressVerdict::Drop
                    }
                }
            }
        }
        IpProtocol::Icmp => {
            if dst_ip == GATEWAY_IPV4 {
                IngressVerdict::Allow
            } else {
                IngressVerdict::Drop
            }
        }
        _ => IngressVerdict::Drop,
    }
}

/// Synthesize a valid L2/IPv4/TCP `RST+ACK` frame to immediately reject a blocked guest `SYN`.
fn build_tcp_rst_frame(
    eth: &EthernetFrame<&[u8]>,
    ipv4: &Ipv4Packet<&[u8]>,
    tcp: &TcpPacket<&[u8]>,
) -> Vec<u8> {
    let eth_hdr_len = EthernetFrame::<&[u8]>::header_len();
    let ip_hdr_len = 20usize;
    let tcp_hdr_len = 20usize;
    let mut buf = vec![0u8; eth_hdr_len + ip_hdr_len + tcp_hdr_len];

    let mut out_eth = EthernetFrame::new_unchecked(&mut buf);
    out_eth.set_dst_addr(eth.src_addr());
    out_eth.set_src_addr(GATEWAY_MAC);
    out_eth.set_ethertype(EthernetProtocol::Ipv4);

    let mut out_ip = Ipv4Packet::new_unchecked(out_eth.payload_mut());
    out_ip.set_version(4);
    out_ip.set_header_len(ip_hdr_len as u8);
    out_ip.set_dscp(0);
    out_ip.set_ecn(0);
    out_ip.set_total_len((ip_hdr_len + tcp_hdr_len) as u16);
    out_ip.set_ident(0);
    out_ip.clear_flags();
    out_ip.set_dont_frag(true);
    out_ip.set_frag_offset(0);
    out_ip.set_hop_limit(64);
    out_ip.set_next_header(IpProtocol::Tcp);
    out_ip.set_src_addr(ipv4.dst_addr());
    out_ip.set_dst_addr(ipv4.src_addr());
    out_ip.fill_checksum();

    let src_ip = IpAddress::Ipv4(ipv4.dst_addr());
    let dst_ip = IpAddress::Ipv4(ipv4.src_addr());
    let mut out_tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
    out_tcp.set_src_port(tcp.dst_port());
    out_tcp.set_dst_port(tcp.src_port());
    out_tcp.set_seq_number(TcpSeqNumber(0));
    out_tcp.set_ack_number(tcp.seq_number() + 1);
    out_tcp.set_header_len(tcp_hdr_len as u8);
    out_tcp.clear_flags();
    out_tcp.set_rst(true);
    out_tcp.set_ack(true);
    out_tcp.set_window_len(0);
    out_tcp.set_urgent_at(0);
    out_tcp.fill_checksum(&src_ip, &dst_ip);

    buf
}

struct DgramEthDevice {
    fd: OwnedFd,
    rx_queue: VecDeque<Vec<u8>>,
}

impl DgramEthDevice {
    fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            rx_queue: VecDeque::new(),
        }
    }

    fn drain_and_filter(
        &mut self,
        allowed_ips: &HashMap<Ipv4Addr, String>,
        logger: &mut EgressLogger,
    ) -> bool {
        let mut drained_any = false;
        let mut buf = [0u8; MAX_ETHERNET_MTU + 64];
        for _ in 0..64 {
            // SAFETY: Non-blocking recv from our owned datagram socket.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
            drained_any = true;
            let pkt = &buf[..n as usize];
            match filter_guest_frame(pkt, allowed_ips) {
                IngressVerdict::Allow => self.rx_queue.push_back(pkt.to_vec()),
                IngressVerdict::Drop => {}
                IngressVerdict::Block {
                    proto,
                    target,
                    reason,
                    reply_frame,
                } => {
                    logger.log(proto, &target, "BLOCK", reason);
                    if let Some(reply) = reply_frame {
                        // SAFETY: Writing a complete L2 Ethernet frame to the VM datagram socket.
                        unsafe {
                            let _ = libc::send(
                                self.fd.as_raw_fd(),
                                reply.as_ptr().cast(),
                                reply.len(),
                                0,
                            );
                        }
                    }
                }
            }
        }
        drained_any
    }
}

struct DgramRxToken(Vec<u8>);

impl RxToken for DgramRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct DgramTxToken {
    fd: RawFd,
}

impl TxToken for DgramTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        // SAFETY: Writing a complete L2 Ethernet frame to the VM datagram socket.
        unsafe {
            let _ = libc::send(self.fd, buf.as_ptr().cast(), buf.len(), 0);
        }
        res
    }
}

impl Device for DgramEthDevice {
    type RxToken<'a>
        = DgramRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = DgramTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            DgramRxToken(pkt),
            DgramTxToken {
                fd: self.fd.as_raw_fd(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(DgramTxToken {
            fd: self.fd.as_raw_fd(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_ETHERNET_MTU;
        // Compute checksums on TX for the Linux guest; tolerate offloaded RX checksums from virtio-net.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps
    }
}

struct ActiveTcpBridge {
    handle: SocketHandle,
    upstream: TcpStream,
    target_desc: String,
    upstream_closed: bool,
}

fn run_proxy_loop(proxy_fd: OwnedFd, policy: &EgressPolicy, log_path: &Path, stop: &AtomicBool) {
    let mut logger = EgressLogger::open(log_path);
    let mut device = DgramEthDevice::new(proxy_fd);

    let mut cfg = Config::new(GATEWAY_MAC.into());
    cfg.random_seed = 0x5A4D_AC01;

    let start = Instant::now();
    let now_smol = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

    let mut iface = Interface::new(cfg, &mut device, now_smol(start));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IPV4), 24));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IPV4);
    iface.set_any_ip(true);

    let mut sockets = SocketSet::new(vec![]);

    // Bind DNS UDP/53 strictly to gateway IP so direct probes to 1.1.1.1:53 are never answered.
    let dns_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16384]);
    let dns_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16384]);
    let mut dns_sock = udp::Socket::new(dns_rx, dns_tx);
    let _ = dns_sock.bind((IpAddress::Ipv4(GATEWAY_IPV4), 53));
    let dns_handle = sockets.add(dns_sock);

    // Allowed IPv4 -> domain cache populated strictly by allowlisted DNS responses.
    let mut allowed_ips: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut tcp_bridges: Vec<ActiveTcpBridge> = Vec::new();
    let mut listen_ports: Vec<(u16, SocketHandle)> = Vec::new();

    // Pre-allocate listeners for common egress ports (80, 443). Blocked SYNs are rejected
    // at L2 before `iface.poll`, and accepted connections are re-checked below as defense-in-depth.
    for port in [443u16, 80u16] {
        let h = add_tcp_listener(&mut sockets, port);
        listen_ports.push((port, h));
    }

    while !stop.load(Ordering::Relaxed) {
        let ts = now_smol(start);
        let drained = device.drain_and_filter(&allowed_ips, &mut logger);
        let polled = iface.poll(ts, &mut device, &mut sockets) != smoltcp::iface::PollResult::None;
        let did_work = drained || polled;

        // 1. Handle DNS UDP/53 queries
        {
            let sock = sockets.get_mut::<udp::Socket>(dns_handle);
            while let Ok((payload, meta)) = sock.recv() {
                let query = payload.to_vec();
                let resp = handle_dns_query(&query, policy, &mut allowed_ips, &mut logger);
                if let Some(reply_bytes) = resp {
                    let _ = sock.send_slice(&reply_bytes, meta.endpoint);
                }
            }
        }

        // 2. Check listening TCP sockets for newly accepted guest connections
        for (port, handle) in &mut listen_ports {
            let sock = sockets.get_mut::<tcp::Socket>(*handle);
            if sock.is_active() && sock.state() != tcp::State::Listen {
                let dst_ep = sock.local_endpoint();
                let Some(IpAddress::Ipv4(dst_ip)) = dst_ep.map(|e| e.addr) else {
                    sock.abort();
                    let new_h = add_tcp_listener(&mut sockets, *port);
                    *handle = new_h;
                    continue;
                };
                let target = format!("{dst_ip}:{port}");

                let decision = check_tcp_destination(dst_ip, &allowed_ips).map(str::to_owned);

                match decision {
                    Ok(domain) if tcp_bridges.len() < MAX_ACTIVE_TCP => {
                        match TcpStream::connect_timeout(
                            &SocketAddr::V4(SocketAddrV4::new(dst_ip, *port)),
                            Duration::from_secs(5),
                        ) {
                            Ok(stream) => {
                                let _ = stream.set_nonblocking(true);
                                logger.log(
                                    "tcp",
                                    &format!("{domain} ({target})"),
                                    "ALLOW",
                                    "allowlist match",
                                );
                                let active_h = *handle;
                                tcp_bridges.push(ActiveTcpBridge {
                                    handle: active_h,
                                    upstream: stream,
                                    target_desc: format!("{domain} ({target})"),
                                    upstream_closed: false,
                                });
                                *handle = add_tcp_listener(&mut sockets, *port);
                            }
                            Err(err) => {
                                logger.log("tcp", &target, "ERROR", &err.to_string());
                                sock.abort();
                                *handle = add_tcp_listener(&mut sockets, *port);
                            }
                        }
                    }
                    Ok(_) => {
                        logger.log(
                            "tcp",
                            &target,
                            "BLOCK",
                            "max concurrent TCP connections reached",
                        );
                        sock.abort();
                        *handle = add_tcp_listener(&mut sockets, *port);
                    }
                    Err(reason) => {
                        logger.log("tcp", &target, "BLOCK", reason);
                        sock.abort();
                        *handle = add_tcp_listener(&mut sockets, *port);
                    }
                }
            }
        }

        // 3. Pump bidirectional bytes for active TCP bridges
        let mut buf = [0u8; 16 * 1024];
        tcp_bridges.retain_mut(|bridge| {
            let sock = sockets.get_mut::<tcp::Socket>(bridge.handle);

            // Guest -> Upstream
            if sock.can_recv() {
                let _ = sock.recv(|data| match bridge.upstream.write(data) {
                    Ok(n) => (n, ()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, ()),
                    Err(_) => {
                        bridge.upstream_closed = true;
                        (data.len(), ())
                    }
                });
            }

            // Upstream -> Guest (respect smoltcp send buffer capacity to avoid dropping bytes)
            let free_space = sock.send_capacity().saturating_sub(sock.send_queue());
            if !bridge.upstream_closed && sock.can_send() && free_space > 0 {
                let to_read = buf.len().min(free_space);
                match bridge.upstream.read(&mut buf[..to_read]) {
                    Ok(0) => {
                        bridge.upstream_closed = true;
                        sock.close();
                    }
                    Ok(n) => {
                        let _ = sock.send_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        bridge.upstream_closed = true;
                        sock.abort();
                    }
                }
            }

            let done =
                !sock.is_open() || (bridge.upstream_closed && !sock.may_send() && !sock.may_recv());
            if done {
                let _ = &bridge.target_desc;
                sockets.remove(bridge.handle);
                false
            } else {
                true
            }
        });

        if !did_work {
            thread::sleep(Duration::from_micros(250));
        }
    }
}

fn add_tcp_listener(sockets: &mut SocketSet<'_>, port: u16) -> SocketHandle {
    let rx = tcp::SocketBuffer::new(vec![0; TCP_BUF_SIZE]);
    let tx = tcp::SocketBuffer::new(vec![0; TCP_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx, tx);
    let _ = sock.listen(port);
    sockets.add(sock)
}

/// Minimal RFC 1035 DNS A-record handler with allowlist + anti-DNS-rebinding filter.
fn handle_dns_query(
    query: &[u8],
    policy: &EgressPolicy,
    allowed_ips: &mut HashMap<Ipv4Addr, String>,
    logger: &mut EgressLogger,
) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let txid = [query[0], query[1]];
    let (domain, qend) = parse_dns_qname(query, 12)?;
    if qend + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[qend], query[qend + 1]]);
    let question_slice = &query[12..qend + 4];

    if !policy.is_domain_allowed(&domain) {
        logger.log("dns", &domain, "BLOCK", "domain not in allowlist");
        return Some(build_dns_error(txid, question_slice, 5)); // REFUSED
    }

    // Only resolve IPv4 A records (qtype == 1) on the IPv4 egress link.
    if qtype != 1 {
        logger.log("dns", &domain, "ALLOW", "non-A query empty answer");
        return Some(build_dns_answer(txid, question_slice, &[]));
    }

    let resolved: Vec<Ipv4Addr> = format!("{domain}:443")
        .to_socket_addrs()
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|sa| match sa {
            SocketAddr::V4(v4) => {
                let ip = *v4.ip();
                if is_blocked_ipv4(ip) { None } else { Some(ip) }
            }
            SocketAddr::V6(_) => None,
        })
        .take(4)
        .collect();

    if resolved.is_empty() {
        logger.log(
            "dns",
            &domain,
            "BLOCK",
            "no public IPv4 answers (or blocked RFC1918 rebinding)",
        );
        return Some(build_dns_error(txid, question_slice, 3)); // NXDOMAIN
    }

    for ip in &resolved {
        allowed_ips.insert(*ip, domain.clone());
    }
    logger.log("dns", &domain, "ALLOW", "resolved public IPv4");
    Some(build_dns_answer(txid, question_slice, &resolved))
}

fn parse_dns_qname(pkt: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    while offset < pkt.len() {
        let len = pkt[offset] as usize;
        offset += 1;
        if len == 0 {
            return Some((labels.join("."), offset));
        }
        if len > 63 || offset + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[offset..offset + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset += len;
    }
    None
}

fn build_dns_error(txid: [u8; 2], question: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + question.len());
    out.extend_from_slice(&txid);
    out.push(0x81); // QR=1, RD=1
    out.push(0x80 | (rcode & 0x0f)); // RA=1, RCODE
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(question);
    out
}

fn build_dns_answer(txid: [u8; 2], question: &[u8], ips: &[Ipv4Addr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + question.len() + ips.len() * 16);
    out.extend_from_slice(&txid);
    out.push(0x81); // QR=1, RD=1
    out.push(0x80); // RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);

    for ip in ips {
        out.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to offset 12
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_exact_and_wildcard_matching() {
        let policy = EgressPolicy::new(vec!["api.github.com".to_owned(), "*.crates.io".to_owned()]);

        assert!(policy.is_domain_allowed("api.github.com"));
        assert!(policy.is_domain_allowed("API.GITHUB.COM."));
        assert!(!policy.is_domain_allowed("evil-api.github.com"));
        assert!(!policy.is_domain_allowed("github.com"));

        assert!(policy.is_domain_allowed("crates.io"));
        assert!(policy.is_domain_allowed("static.crates.io"));
        assert!(!policy.is_domain_allowed("notcrates.io"));
    }

    #[test]
    fn rfc1918_and_loopback_ips_are_blocked() {
        assert!(is_blocked_ipv4(Ipv4Addr::LOCALHOST));
        assert!(is_blocked_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_blocked_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_blocked_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_blocked_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(is_blocked_ipv4(Ipv4Addr::new(100, 64, 0, 1)));

        assert!(!is_blocked_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_blocked_ipv4(Ipv4Addr::new(140, 82, 121, 6)));
    }

    fn make_tcp_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        syn: bool,
        ack: bool,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 14 + 20 + 20];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth.set_src_addr(EthernetAddress([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]));
        eth.set_dst_addr(GATEWAY_MAC);
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(src_ip);
        ip.set_dst_addr(dst_ip);
        ip.fill_checksum();

        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(src_port);
        tcp.set_dst_port(dst_port);
        tcp.set_seq_number(TcpSeqNumber(seq as i32));
        tcp.set_header_len(20);
        tcp.clear_flags();
        tcp.set_syn(syn);
        tcp.set_ack(ack);
        tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));

        buf
    }

    fn make_udp_frame(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 14 + 20 + 8];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        eth.set_src_addr(EthernetAddress([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]));
        eth.set_dst_addr(GATEWAY_MAC);
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(28);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(src_ip);
        ip.set_dst_addr(dst_ip);
        ip.fill_checksum();

        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_src_port(src_port);
        udp.set_dst_port(dst_port);
        udp.set_len(8);
        udp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));

        buf
    }

    #[test]
    fn filter_allows_gateway_dns_and_blocks_direct_external_udp() {
        let allowed = HashMap::new();
        let guest_ip = Ipv4Addr::new(10, 77, 0, 2);

        let gw_dns = make_udp_frame(guest_ip, GATEWAY_IPV4, 54321, 53);
        assert_eq!(filter_guest_frame(&gw_dns, &allowed), IngressVerdict::Allow);

        let direct_cf = make_udp_frame(guest_ip, Ipv4Addr::new(1, 1, 1, 1), 54321, 53);
        match filter_guest_frame(&direct_cf, &allowed) {
            IngressVerdict::Block {
                proto,
                target,
                reply_frame,
                ..
            } => {
                assert_eq!(proto, "udp");
                assert_eq!(target, "1.1.1.1:53");
                assert!(reply_frame.is_none());
            }
            other => panic!("expected UDP Block, got {other:?}"),
        }
    }

    #[test]
    fn filter_rejects_disallowed_tcp_syn_with_valid_rst_ack() {
        let mut allowed = HashMap::new();
        allowed.insert(Ipv4Addr::new(151, 101, 128, 223), "pypi.org".to_owned());
        // Even if a private IP were ever inserted, RFC1918 remains blocked.
        allowed.insert(Ipv4Addr::new(10, 0, 0, 1), "evil.local".to_owned());

        let guest_ip = Ipv4Addr::new(10, 77, 0, 2);

        let ok_syn = make_tcp_frame(
            guest_ip,
            Ipv4Addr::new(151, 101, 128, 223),
            40000,
            443,
            1000,
            true,
            false,
        );
        assert_eq!(filter_guest_frame(&ok_syn, &allowed), IngressVerdict::Allow);

        for (dst_ip, dst_port) in [
            (Ipv4Addr::new(10, 0, 0, 1), 80),
            (Ipv4Addr::new(192, 168, 1, 1), 80),
            (Ipv4Addr::new(1, 1, 1, 1), 443),
            (Ipv4Addr::new(192, 0, 2, 1), 80),
        ] {
            let syn = make_tcp_frame(guest_ip, dst_ip, 41234, dst_port, 5000, true, false);
            match filter_guest_frame(&syn, &allowed) {
                IngressVerdict::Block {
                    proto,
                    target,
                    reply_frame: Some(rst_bytes),
                    ..
                } => {
                    assert_eq!(proto, "tcp");
                    assert_eq!(target, format!("{dst_ip}:{dst_port}"));

                    let eth = EthernetFrame::new_checked(&rst_bytes).expect("valid ethernet");
                    assert_eq!(eth.src_addr(), GATEWAY_MAC);
                    assert_eq!(
                        eth.dst_addr(),
                        EthernetAddress([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
                    );

                    let ip = Ipv4Packet::new_checked(eth.payload()).expect("valid ipv4");
                    assert!(ip.verify_checksum());
                    assert_eq!(ip.src_addr(), dst_ip);
                    assert_eq!(ip.dst_addr(), guest_ip);

                    let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
                    assert!(
                        tcp.verify_checksum(&IpAddress::Ipv4(dst_ip), &IpAddress::Ipv4(guest_ip))
                    );
                    assert_eq!(tcp.src_port(), dst_port);
                    assert_eq!(tcp.dst_port(), 41234);
                    assert!(tcp.rst());
                    assert!(tcp.ack());
                    assert!(!tcp.syn());
                    assert_eq!(tcp.seq_number(), TcpSeqNumber(0));
                    assert_eq!(tcp.ack_number(), TcpSeqNumber(5001));
                }
                other => {
                    panic!("expected TCP Block with RST for {dst_ip}:{dst_port}, got {other:?}")
                }
            }
        }

        // Non-SYN TCP packet to blocked IP is silently dropped without RST reply.
        let ack_only = make_tcp_frame(
            guest_ip,
            Ipv4Addr::new(10, 0, 0, 1),
            41234,
            80,
            5001,
            false,
            true,
        );
        assert_eq!(
            filter_guest_frame(&ack_only, &allowed),
            IngressVerdict::Drop
        );
    }
}
