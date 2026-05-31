//! TCP / UDP PAL for the Nintendo Switch (Horizon) target.
//!
//! The std side keeps no IPC marshalling: every operation is delegated to a
//! user-crate `unsafe extern "Rust" fn __switch_bsd_*` symbol that talks to
//! the Horizon `bsd:u` service via nx. Socket descriptors are plain `i32`
//! file descriptors handed out by the kernel, so the std wrapper structs
//! just carry the fd and close on `Drop`.
//!
//! errno values returned across the bridge are FreeBSD-style integers and
//! get mapped to `io::ErrorKind` variants by `bsd_err`. The acceptance
//! criteria for US-007 call out ECONNREFUSED / EAGAIN / ETIMEDOUT — those
//! and a few other common ones (ECONNRESET, EPIPE, EADDRINUSE, …) are
//! mapped explicitly; everything else falls through as `Other`.

use crate::fmt;
use crate::io::{self, BorrowedCursor, ErrorKind, IoSlice, IoSliceMut};
use crate::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, ToSocketAddrs};
use crate::sync::atomic::{Atomic, AtomicBool, Ordering};
use crate::time::Duration;

// ---------------------------------------------------------------------------
// Bridge ABI — must agree with hello-switch/src/main.rs.
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone)]
struct SwitchSockResult {
    /// Positive / zero values are success; negative values mean "see `errno`".
    /// For `socket` / `accept` this carries the new fd. For `recv` / `send`
    /// this carries the byte count. For other ops `0` on success.
    ret: i32,
    /// FreeBSD-style errno. Only meaningful when `ret < 0`.
    errno: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct SwitchSockAddr {
    /// IPv4 address in network byte order (BE).
    ip_be: u32,
    /// Port in network byte order (BE).
    port_be: u16,
    _pad: u16,
}

impl SwitchSockAddr {
    fn from_v4(a: SocketAddrV4) -> Self {
        Self {
            ip_be: u32::from_be_bytes(a.ip().octets()),
            port_be: a.port().to_be(),
            _pad: 0,
        }
    }

    fn to_socket(self) -> SocketAddr {
        let octets = self.ip_be.to_be_bytes();
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
            u16::from_be(self.port_be),
        ))
    }
}

const DOMAIN_INET: i32 = 2;
const TYPE_STREAM: i32 = 1;
const TYPE_DGRAM: i32 = 2;
const PROTO_IP: i32 = 0;
const PROTO_UDP: i32 = 17;

const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;

unsafe extern "Rust" {
    fn __switch_bsd_init() -> i32;
    fn __switch_bsd_socket(domain: i32, sock_type: i32, protocol: i32) -> SwitchSockResult;
    fn __switch_bsd_bind(fd: i32, addr: SwitchSockAddr) -> SwitchSockResult;
    fn __switch_bsd_connect(fd: i32, addr: SwitchSockAddr) -> SwitchSockResult;
    fn __switch_bsd_listen(fd: i32, backlog: i32) -> SwitchSockResult;
    fn __switch_bsd_accept(fd: i32, addr: &mut SwitchSockAddr) -> SwitchSockResult;
    fn __switch_bsd_recv(fd: i32, buf: &mut [u8]) -> SwitchSockResult;
    fn __switch_bsd_send(fd: i32, buf: &[u8]) -> SwitchSockResult;
    fn __switch_bsd_recv_from(
        fd: i32,
        buf: &mut [u8],
        addr: &mut SwitchSockAddr,
    ) -> SwitchSockResult;
    fn __switch_bsd_send_to(fd: i32, buf: &[u8], addr: SwitchSockAddr) -> SwitchSockResult;
    fn __switch_bsd_shutdown(fd: i32, how: i32) -> SwitchSockResult;
    fn __switch_bsd_close(fd: i32);
    fn __switch_bsd_set_nonblocking(fd: i32, nonblocking: bool) -> SwitchSockResult;
    fn __switch_bsd_set_nodelay(fd: i32, value: bool) -> SwitchSockResult;
    fn __switch_bsd_get_socket_name(fd: i32, addr: &mut SwitchSockAddr) -> SwitchSockResult;
    fn __switch_bsd_get_peer_name(fd: i32, addr: &mut SwitchSockAddr) -> SwitchSockResult;
    /// Resolves `host` via `sfdnsres::GetHostByNameRequest`. Fills up to
    /// `out.len()` IPv4 `SwitchSockAddr`s (each with `port_be = port.to_be()`)
    /// and returns the count actually written, or a negative error code.
    fn __switch_bsd_lookup_host(host: &[u8], port: u16, out: &mut [SwitchSockAddr]) -> i32;
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

static BSD_INIT: Atomic<bool> = AtomicBool::new(false);

fn ensure_init() -> io::Result<()> {
    if BSD_INIT.load(Ordering::Acquire) {
        return Ok(());
    }
    let rc = unsafe { __switch_bsd_init() };
    if rc != 0 {
        return Err(io::Error::new(
            ErrorKind::Other,
            "bsd:u initialize failed",
        ));
    }
    BSD_INIT.store(true, Ordering::Release);
    Ok(())
}

fn bsd_err(errno: i32) -> io::Error {
    let kind = match errno {
        // FreeBSD EAGAIN=35, Linux EAGAIN=11. The Horizon `bsd:u` errno
        // numbering is FreeBSD-style, but accept both for defence-in-depth.
        11 | 35 => ErrorKind::WouldBlock,
        4 => ErrorKind::Interrupted,                 // EINTR
        9 => ErrorKind::Other,                       // EBADF
        13 => ErrorKind::PermissionDenied,           // EACCES
        22 => ErrorKind::InvalidInput,               // EINVAL
        32 => ErrorKind::BrokenPipe,                 // EPIPE
        48 => ErrorKind::AddrInUse,                  // EADDRINUSE
        49 => ErrorKind::AddrNotAvailable,           // EADDRNOTAVAIL
        51 => ErrorKind::NetworkUnreachable,         // ENETUNREACH
        53 => ErrorKind::ConnectionAborted,          // ECONNABORTED
        54 => ErrorKind::ConnectionReset,            // ECONNRESET
        56 => ErrorKind::Other,                      // EISCONN
        57 => ErrorKind::NotConnected,               // ENOTCONN
        60 => ErrorKind::TimedOut,                   // ETIMEDOUT
        61 => ErrorKind::ConnectionRefused,          // ECONNREFUSED
        64 => ErrorKind::HostUnreachable,            // EHOSTDOWN
        65 => ErrorKind::HostUnreachable,            // EHOSTUNREACH
        _ => ErrorKind::Other,
    };
    io::Error::new(kind, format!("bsd errno {}", errno))
}

fn ok_or_err(r: SwitchSockResult) -> io::Result<i32> {
    if r.ret < 0 { Err(bsd_err(r.errno)) } else { Ok(r.ret) }
}

fn to_v4(addr: &SocketAddr) -> io::Result<SocketAddrV4> {
    match addr {
        SocketAddr::V4(v4) => Ok(*v4),
        SocketAddr::V6(_) => Err(io::Error::new(
            ErrorKind::Unsupported,
            "IPv6 not supported on bsd:u",
        )),
    }
}

// ---------------------------------------------------------------------------
// Socket — raw fd wrapper with close-on-drop.
// ---------------------------------------------------------------------------

struct Socket(i32);

impl Socket {
    fn new_tcp() -> io::Result<Self> {
        ensure_init()?;
        let r = unsafe { __switch_bsd_socket(DOMAIN_INET, TYPE_STREAM, PROTO_IP) };
        ok_or_err(r).map(Socket)
    }

    fn new_udp() -> io::Result<Self> {
        ensure_init()?;
        let r = unsafe { __switch_bsd_socket(DOMAIN_INET, TYPE_DGRAM, PROTO_UDP) };
        ok_or_err(r).map(Socket)
    }

    fn fd(&self) -> i32 {
        self.0
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { __switch_bsd_close(self.0) };
    }
}

// ---------------------------------------------------------------------------
// TcpStream
// ---------------------------------------------------------------------------

pub struct TcpStream {
    inner: Socket,
}

impl TcpStream {
    fn from_fd(fd: i32) -> Self {
        Self { inner: Socket(fd) }
    }

    /// Returns the raw bsd:u file descriptor backing this stream. Used by the
    /// `mio` Switch backend to register the socket with the bsd:u Poll-based
    /// selector — std doesn't ship `os::fd::AsRawFd` for `target_os =
    /// "switch"`, so this is the public accessor.
    pub fn as_raw_fd(&self) -> i32 {
        self.inner.fd()
    }

    /// Takes ownership of `fd` and wraps it as a `TcpStream`. The fd must
    /// already be in the connected state (the bsd:u sysmodule does not
    /// distinguish stream and dgram fds; the caller's responsibility).
    pub unsafe fn from_raw_fd_switch(fd: i32) -> Self {
        Self::from_fd(fd)
    }

    /// Detach the underlying fd, returning it to the caller. Drop of the
    /// returned i32 does **not** close the fd; the caller assumes ownership.
    pub fn into_raw_fd(self) -> i32 {
        let fd = self.inner.0;
        crate::mem::forget(self);
        fd
    }

    fn connect_one(addr: &SocketAddr) -> io::Result<Self> {
        let v4 = to_v4(addr)?;
        let sock = Socket::new_tcp()?;
        let r =
            unsafe { __switch_bsd_connect(sock.fd(), SwitchSockAddr::from_v4(v4)) };
        ok_or_err(r)?;
        Ok(Self { inner: sock })
    }

    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<TcpStream> {
        super::each_addr(addr, Self::connect_one)
    }

    pub fn connect_timeout(addr: &SocketAddr, _timeout: Duration) -> io::Result<TcpStream> {
        // bsd:u doesn't expose a connect-with-timeout primitive; std callers
        // get a best-effort blocking connect. Honouring `_timeout` would
        // require non-blocking + poll, deferred to a follow-up US.
        Self::connect_one(addr)
    }

    pub fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    pub fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn peek(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, "peek not implemented"))
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let r = unsafe { __switch_bsd_recv(self.inner.fd(), buf) };
        ok_or_err(r).map(|n| n as usize)
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_>) -> io::Result<()> {
        io::default_read_buf(|b| self.read(b), cursor)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        // Single-buffer fallback: read into the first non-empty buffer.
        for b in bufs {
            if !b.is_empty() {
                return self.read(b);
            }
        }
        Ok(0)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let r = unsafe { __switch_bsd_send(self.inner.fd(), buf) };
        ok_or_err(r).map(|n| n as usize)
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        for b in bufs {
            if !b.is_empty() {
                return self.write(b);
            }
        }
        Ok(0)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_get_peer_name(self.inner.fd(), &mut a) };
        ok_or_err(r)?;
        Ok(a.to_socket())
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_get_socket_name(self.inner.fd(), &mut a) };
        ok_or_err(r)?;
        Ok(a.to_socket())
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let h = match how {
            Shutdown::Read => SHUT_RD,
            Shutdown::Write => SHUT_WR,
            Shutdown::Both => SHUT_RDWR,
        };
        let r = unsafe { __switch_bsd_shutdown(self.inner.fd(), h) };
        ok_or_err(r).map(|_| ())
    }

    pub fn duplicate(&self) -> io::Result<TcpStream> {
        Err(io::Error::new(ErrorKind::Unsupported, "duplicate not supported"))
    }

    pub fn set_linger(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    pub fn linger(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn set_keepalive(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn keepalive(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_nodelay(&self, v: bool) -> io::Result<()> {
        let r = unsafe { __switch_bsd_set_nodelay(self.inner.fd(), v) };
        ok_or_err(r).map(|_| ())
    }

    pub fn nodelay(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        Ok(())
    }

    pub fn ttl(&self) -> io::Result<u32> {
        Ok(64)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, v: bool) -> io::Result<()> {
        let r = unsafe { __switch_bsd_set_nonblocking(self.inner.fd(), v) };
        ok_or_err(r).map(|_| ())
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream").field("fd", &self.inner.fd()).finish()
    }
}

// ---------------------------------------------------------------------------
// TcpListener
// ---------------------------------------------------------------------------

pub struct TcpListener {
    inner: Socket,
}

impl TcpListener {
    /// See `TcpStream::as_raw_fd`.
    pub fn as_raw_fd(&self) -> i32 {
        self.inner.fd()
    }

    /// Wrap a bsd:u listener fd. The caller transfers ownership.
    pub unsafe fn from_raw_fd_switch(fd: i32) -> Self {
        Self { inner: Socket(fd) }
    }

    /// Detach the underlying fd. Caller assumes the close obligation.
    pub fn into_raw_fd(self) -> i32 {
        let fd = self.inner.0;
        crate::mem::forget(self);
        fd
    }

    fn bind_one(addr: &SocketAddr) -> io::Result<Self> {
        let v4 = to_v4(addr)?;
        let sock = Socket::new_tcp()?;
        let r = unsafe { __switch_bsd_bind(sock.fd(), SwitchSockAddr::from_v4(v4)) };
        ok_or_err(r)?;
        let r = unsafe { __switch_bsd_listen(sock.fd(), 128) };
        ok_or_err(r)?;
        Ok(Self { inner: sock })
    }

    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<TcpListener> {
        super::each_addr(addr, Self::bind_one)
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_get_socket_name(self.inner.fd(), &mut a) };
        ok_or_err(r)?;
        Ok(a.to_socket())
    }

    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_accept(self.inner.fd(), &mut a) };
        let fd = ok_or_err(r)?;
        Ok((TcpStream::from_fd(fd), a.to_socket()))
    }

    pub fn duplicate(&self) -> io::Result<TcpListener> {
        Err(io::Error::new(ErrorKind::Unsupported, "duplicate not supported"))
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        Ok(())
    }

    pub fn ttl(&self) -> io::Result<u32> {
        Ok(64)
    }

    pub fn set_only_v6(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn only_v6(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, v: bool) -> io::Result<()> {
        let r = unsafe { __switch_bsd_set_nonblocking(self.inner.fd(), v) };
        ok_or_err(r).map(|_| ())
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener").field("fd", &self.inner.fd()).finish()
    }
}

// ---------------------------------------------------------------------------
// UdpSocket
// ---------------------------------------------------------------------------

pub struct UdpSocket {
    inner: Socket,
}

impl UdpSocket {
    /// See `TcpStream::as_raw_fd`.
    pub fn as_raw_fd(&self) -> i32 {
        self.inner.fd()
    }

    /// Wrap a bsd:u datagram fd. Caller transfers ownership.
    pub unsafe fn from_raw_fd_switch(fd: i32) -> Self {
        Self { inner: Socket(fd) }
    }

    /// Detach the underlying fd. Caller assumes the close obligation.
    pub fn into_raw_fd(self) -> i32 {
        let fd = self.inner.0;
        crate::mem::forget(self);
        fd
    }

    fn bind_one(addr: &SocketAddr) -> io::Result<Self> {
        let v4 = to_v4(addr)?;
        let sock = Socket::new_udp()?;
        let r = unsafe { __switch_bsd_bind(sock.fd(), SwitchSockAddr::from_v4(v4)) };
        ok_or_err(r)?;
        Ok(Self { inner: sock })
    }

    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<UdpSocket> {
        super::each_addr(addr, Self::bind_one)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_get_peer_name(self.inner.fd(), &mut a) };
        ok_or_err(r)?;
        Ok(a.to_socket())
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_get_socket_name(self.inner.fd(), &mut a) };
        ok_or_err(r)?;
        Ok(a.to_socket())
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut a = SwitchSockAddr::default();
        let r = unsafe { __switch_bsd_recv_from(self.inner.fd(), buf, &mut a) };
        let n = ok_or_err(r)?;
        Ok((n as usize, a.to_socket()))
    }

    pub fn peek_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::Error::new(ErrorKind::Unsupported, "peek_from not implemented"))
    }

    pub fn send_to(&self, buf: &[u8], addr: &SocketAddr) -> io::Result<usize> {
        let v4 = to_v4(addr)?;
        let r =
            unsafe { __switch_bsd_send_to(self.inner.fd(), buf, SwitchSockAddr::from_v4(v4)) };
        ok_or_err(r).map(|n| n as usize)
    }

    pub fn duplicate(&self) -> io::Result<UdpSocket> {
        Err(io::Error::new(ErrorKind::Unsupported, "duplicate not supported"))
    }

    pub fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    pub fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(None)
    }

    pub fn set_broadcast(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn broadcast(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn multicast_loop_v4(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
        Ok(())
    }

    pub fn multicast_ttl_v4(&self) -> io::Result<u32> {
        Ok(1)
    }

    pub fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn multicast_loop_v6(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn join_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "multicast not implemented"))
    }

    pub fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "multicast not implemented"))
    }

    pub fn leave_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "multicast not implemented"))
    }

    pub fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "multicast not implemented"))
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        Ok(())
    }

    pub fn ttl(&self) -> io::Result<u32> {
        Ok(64)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, v: bool) -> io::Result<()> {
        let r = unsafe { __switch_bsd_set_nonblocking(self.inner.fd(), v) };
        ok_or_err(r).map(|_| ())
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let r = unsafe { __switch_bsd_recv(self.inner.fd(), buf) };
        ok_or_err(r).map(|n| n as usize)
    }

    pub fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, "peek not implemented"))
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let r = unsafe { __switch_bsd_send(self.inner.fd(), buf) };
        ok_or_err(r).map(|n| n as usize)
    }

    pub fn connect<A: ToSocketAddrs>(&self, addr: A) -> io::Result<()> {
        let mut last_err = None;
        for a in addr.to_socket_addrs()? {
            let v4 = match to_v4(&a) {
                Ok(v) => v,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let r =
                unsafe { __switch_bsd_connect(self.inner.fd(), SwitchSockAddr::from_v4(v4)) };
            match ok_or_err(r) {
                Ok(_) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(ErrorKind::InvalidInput, "no addresses")))
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket").field("fd", &self.inner.fd()).finish()
    }
}

// ---------------------------------------------------------------------------
// LookupHost — `sfdnsres::GetHostByNameRequest` via the user-crate bridge.
// ---------------------------------------------------------------------------

/// Caps the number of resolved IPv4 addresses returned for a single host.
/// 16 is plenty for the public CDNs the tracker / TLS paths hit; growing it
/// further just inflates the bridge stack frame.
const LOOKUP_MAX_ADDRS: usize = 16;

pub struct LookupHost {
    addrs: crate::vec::IntoIter<SocketAddr>,
    port: u16,
}

impl LookupHost {
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Iterator for LookupHost {
    type Item = SocketAddr;
    fn next(&mut self) -> Option<SocketAddr> {
        self.addrs.next()
    }
}

pub fn lookup_host(host: &str, port: u16) -> io::Result<LookupHost> {
    // Fast path: caller already supplied a numeric IPv4 literal — no DNS
    // round-trip needed.
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        let mut v = crate::vec::Vec::with_capacity(1);
        v.push(SocketAddr::V4(SocketAddrV4::new(v4, port)));
        return Ok(LookupHost {
            addrs: v.into_iter(),
            port,
        });
    }

    let mut buf = [SwitchSockAddr::default(); LOOKUP_MAX_ADDRS];
    let n = unsafe { __switch_bsd_lookup_host(host.as_bytes(), port, &mut buf) };
    if n < 0 {
        let kind = match n {
            -1 => ErrorKind::HostUnreachable,    // sfdnsres init failure
            -2 => ErrorKind::HostUnreachable,    // IPC transport failure
            -3 => ErrorKind::HostUnreachable,    // h_errno != 0 (HOST_NOT_FOUND etc.)
            -4 => ErrorKind::InvalidInput,       // hostname not valid UTF-8 / too long
            _ => ErrorKind::Other,
        };
        return Err(io::Error::new(kind, format!("sfdnsres lookup failed: {n}")));
    }
    let mut addrs = crate::vec::Vec::with_capacity(n as usize);
    for i in 0..n as usize {
        addrs.push(buf[i].to_socket());
    }
    Ok(LookupHost {
        addrs: addrs.into_iter(),
        port,
    })
}

