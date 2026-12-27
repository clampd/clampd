//! Where a redirected connection was going (doc 16 §9). nftables `redirect`
//! keeps the original destination on the socket; `SO_ORIGINAL_DST` (IPv4)
//! and `IP6T_SO_ORIGINAL_DST` (IPv6) read it. Linux only, through `nix`, so
//! this crate keeps `unsafe_code = "deny"`.

use std::io;
use std::net::SocketAddr;

/// The original destination of a redirected connection.
///
/// # Errors
/// The socket was not redirected, or this is not Linux.
#[cfg(target_os = "linux")]
pub fn original_destination(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use nix::sys::socket::{getsockopt, sockopt};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    let local = stream.local_addr()?;
    if local.is_ipv4() {
        let a = getsockopt(stream, sockopt::OriginalDst).map_err(io::Error::from)?;
        let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
        Ok(SocketAddr::V4(SocketAddrV4::new(
            ip,
            u16::from_be(a.sin_port),
        )))
    } else {
        let a = getsockopt(stream, sockopt::Ip6tOriginalDst).map_err(io::Error::from)?;
        let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
        Ok(SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be(a.sin6_port),
            a.sin6_flowinfo,
            a.sin6_scope_id,
        )))
    }
}

/// The original destination of a redirected connection.
///
/// # Errors
/// Always: transparent redirection is Linux only.
#[cfg(not(target_os = "linux"))]
pub fn original_destination(_stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent redirection needs Linux",
    ))
}
