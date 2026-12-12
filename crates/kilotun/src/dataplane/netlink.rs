//! Netlink by hand: message encoding, attribute parsing and a request/reply socket.
//!
//! Constants are named as in the kernel's uapi headers (`linux/netlink.h`, `linux/genetlink.h`,
//! `linux/rtnetlink.h`, `linux/if_link.h`, `linux/if.h`).
//!
//! Every buffer here may hold key bytes: a request carries a private key or PSK, the kernel echoes
//! a failed request back in its error, and a `WG_CMD_GET_DEVICE` dump carries the private key and
//! every PSK. So every buffer is a [`Zeroizing`] vector that never reallocates once written to.

use std::io;
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::Timeout;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use zeroize::Zeroizing;

use super::Error;

// linux/netlink.h
pub(super) const NLM_F_REQUEST: u16 = 0x01;
pub(super) const NLM_F_ACK: u16 = 0x04;
pub(super) const NLM_F_DUMP_INTR: u16 = 0x10;
pub(super) const NLM_F_ROOT: u16 = 0x100;
pub(super) const NLM_F_MATCH: u16 = 0x200;
pub(super) const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub(super) const NLM_F_EXCL: u16 = 0x200;
pub(super) const NLM_F_CREATE: u16 = 0x400;
pub(super) const NLMSG_NOOP: u16 = 0x1;
pub(super) const NLMSG_ERROR: u16 = 0x2;
pub(super) const NLMSG_DONE: u16 = 0x3;
pub(super) const NLMSG_OVERRUN: u16 = 0x4;
pub(super) const NLA_F_NESTED: u16 = 1 << 15;
pub(super) const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
pub(super) const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);
/// `sizeof(struct nlmsghdr)`.
pub(super) const NLMSG_HDRLEN: usize = 16;
/// `sizeof(struct nlattr)`.
pub(super) const NLA_HDRLEN: usize = 4;

// linux/genetlink.h
pub(super) const GENL_ID_CTRL: u16 = 0x10;
pub(super) const CTRL_CMD_GETFAMILY: u8 = 3;
pub(super) const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub(super) const CTRL_ATTR_FAMILY_NAME: u16 = 2;
/// `sizeof(struct genlmsghdr)`.
pub(super) const GENL_HDRLEN: usize = 4;
/// The controller's own version; the kernel doesn't check it.
pub(super) const GENL_CTRL_VERSION: u8 = 1;

// linux/rtnetlink.h, linux/if_link.h, linux/if.h, linux/socket.h
pub(super) const RTM_NEWLINK: u16 = 16;
pub(super) const IFLA_IFNAME: u16 = 3;
pub(super) const IFLA_LINKINFO: u16 = 18;
pub(super) const IFLA_INFO_KIND: u16 = 1;
pub(super) const IFF_UP: u32 = 1;
pub(super) const AF_UNSPEC: u8 = 0;
pub(super) const AF_INET: u16 = 2;
pub(super) const AF_INET6: u16 = 10;

/// How long the kernel has to answer one request.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Room for any one message the kernel sends: it caps a dump message at 32 KiB, and an error
/// echoes the request, which is smaller than this.
const RECV_BUFFER: usize = 64 * 1024;

/// `NLMSG_ALIGN`/`NLA_ALIGN`: rounds up to 4 bytes.
pub(super) const fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// One netlink message being built, in a buffer sized up front.
///
/// Writing past the capacity panics instead of reallocating, since a reallocation would leave a
/// copy of any key bytes already written in freed memory.
pub(super) struct Msg {
    buf: Zeroizing<Vec<u8>>,
}

impl Msg {
    /// Starts a message: `nlmsghdr` with its length filled in by [`Msg::finish`], port id 0.
    pub(super) fn new(capacity: usize, ty: u16, flags: u16, seq: u32) -> Self {
        let mut m = Self {
            buf: Zeroizing::new(Vec::with_capacity(capacity)),
        };
        m.put(&0u32.to_ne_bytes());
        m.put(&ty.to_ne_bytes());
        m.put(&flags.to_ne_bytes());
        m.put(&seq.to_ne_bytes());
        m.put(&0u32.to_ne_bytes());
        m
    }

    /// Appends `genlmsghdr`.
    pub(super) fn genl(&mut self, cmd: u8, version: u8) {
        self.put(&[cmd, version, 0, 0]);
    }

    /// Appends raw bytes, then pads to 4 bytes.
    pub(super) fn put_aligned(&mut self, bytes: &[u8]) {
        self.put(bytes);
        self.pad();
    }

    /// Appends one attribute.
    pub(super) fn attr(&mut self, ty: u16, payload: &[u8]) {
        let len = u16::try_from(NLA_HDRLEN + payload.len()).expect("attribute too long");
        self.put(&len.to_ne_bytes());
        self.put(&ty.to_ne_bytes());
        self.put_aligned(payload);
    }

    pub(super) fn attr_u8(&mut self, ty: u16, v: u8) {
        self.attr(ty, &[v]);
    }

    pub(super) fn attr_u16(&mut self, ty: u16, v: u16) {
        self.attr(ty, &v.to_ne_bytes());
    }

    pub(super) fn attr_u32(&mut self, ty: u16, v: u32) {
        self.attr(ty, &v.to_ne_bytes());
    }

    /// A NUL-terminated string attribute.
    pub(super) fn attr_str(&mut self, ty: u16, s: &str) {
        let len = u16::try_from(NLA_HDRLEN + s.len() + 1).expect("attribute too long");
        self.put(&len.to_ne_bytes());
        self.put(&ty.to_ne_bytes());
        self.put(s.as_bytes());
        self.put(&[0]);
        self.pad();
    }

    /// Opens a nested attribute, flagged `NLA_F_NESTED`; close it with [`Msg::nest_end`].
    pub(super) fn nest_begin(&mut self, ty: u16) -> usize {
        let start = self.buf.len();
        self.put(&0u16.to_ne_bytes());
        self.put(&(ty | NLA_F_NESTED).to_ne_bytes());
        start
    }

    pub(super) fn nest_end(&mut self, start: usize) {
        let len = u16::try_from(self.buf.len() - start).expect("nest too long");
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    /// Fills in `nlmsg_len` and hands the bytes over.
    pub(super) fn finish(mut self) -> Zeroizing<Vec<u8>> {
        let len = u32::try_from(self.buf.len()).expect("message too long");
        self.buf[..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }

    fn pad(&mut self) {
        let n = align(self.buf.len()) - self.buf.len();
        self.put(&[0; 3][..n]);
    }

    fn put(&mut self, bytes: &[u8]) {
        assert!(
            self.buf.capacity() - self.buf.len() >= bytes.len(),
            "netlink request outgrew its buffer"
        );
        self.buf.extend_from_slice(bytes);
    }
}

/// The attributes in `buf`, types masked with `NLA_TYPE_MASK`. Borrows; copies nothing.
pub(super) fn attrs(mut buf: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut out = Vec::new();
    while buf.len() >= NLA_HDRLEN {
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let ty = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > buf.len() {
            return Err(Error::Malformed("attribute length"));
        }
        out.push((ty, &buf[NLA_HDRLEN..len]));
        buf = buf.get(align(len)..).unwrap_or(&[]);
    }
    Ok(out)
}

/// One message from the kernel.
pub(super) struct Reply<'a> {
    pub(super) ty: u16,
    pub(super) flags: u16,
    pub(super) payload: &'a [u8],
}

/// Splits one datagram into its messages, keeping those with sequence number `seq`.
pub(super) fn messages(mut buf: &[u8], seq: u32) -> Result<Vec<Reply<'_>>, Error> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let word = |i: usize| u32::from_ne_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        let len = word(0) as usize;
        if len < NLMSG_HDRLEN || len > buf.len() {
            return Err(Error::Malformed("message length"));
        }
        if word(8) == seq {
            out.push(Reply {
                ty: u16::from_ne_bytes([buf[4], buf[5]]),
                flags: u16::from_ne_bytes([buf[6], buf[7]]),
                payload: &buf[NLMSG_HDRLEN..len],
            });
        }
        buf = buf.get(align(len)..).unwrap_or(&[]);
    }
    Ok(out)
}

/// What a request's replies ended with.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    /// Not yet: more datagrams follow.
    More,
    /// An ACK or `NLMSG_DONE`.
    Done,
    /// A dump the kernel marked inconsistent; it should be run again.
    Interrupted,
}

/// A netlink socket connected to the kernel, for one request at a time.
pub(super) struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    /// `protocol` is `None` for `NETLINK_ROUTE`.
    pub(super) fn open(protocol: Option<rustix::net::Protocol>) -> Result<Self, Error> {
        let io = |e: rustix::io::Errno| Error::io("netlink socket", e.into());
        let fd = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )
        .map_err(io)?;
        rustix::net::sockopt::set_socket_timeout(&fd, Timeout::Recv, Some(REPLY_TIMEOUT))
            .map_err(io)?;
        rustix::net::bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(io)?;
        rustix::net::connect(&fd, &SocketAddrNetlink::new(0, 0)).map_err(io)?;
        Ok(Self { fd, seq: 0 })
    }

    /// The sequence number for the next request.
    pub(super) fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Sends a request flagged `NLM_F_ACK` and waits for its ACK, passing every other reply
    /// to `on_reply`. The request is zeroized when this returns, however it returns.
    pub(super) fn request(
        &mut self,
        op: &'static str,
        seq: u32,
        msg: Zeroizing<Vec<u8>>,
        on_reply: impl FnMut(&Reply<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match self.exchange(op, seq, msg, on_reply)? {
            End::Interrupted => Err(Error::Malformed("NLM_F_DUMP_INTR on a request")),
            End::Done | End::More => Ok(()),
        }
    }

    /// Runs one dump, passing every message of it to `on_reply`. Returns `false` if the kernel
    /// marked it inconsistent (`NLM_F_DUMP_INTR`), in which case it should be run again. The
    /// request is zeroized when this returns, however it returns.
    pub(super) fn dump(
        &mut self,
        op: &'static str,
        seq: u32,
        msg: Zeroizing<Vec<u8>>,
        on_reply: impl FnMut(&Reply<'_>) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        Ok(!matches!(
            self.exchange(op, seq, msg, on_reply)?,
            End::Interrupted
        ))
    }

    fn exchange(
        &mut self,
        op: &'static str,
        seq: u32,
        msg: Zeroizing<Vec<u8>>,
        mut on_reply: impl FnMut(&Reply<'_>) -> Result<(), Error>,
    ) -> Result<End, Error> {
        let sent = rustix::net::send(&self.fd, &msg, SendFlags::empty())
            .map_err(|e| Error::io(op, e.into()))?;
        drop(msg);
        if sent == 0 {
            return Err(Error::io(op, io::ErrorKind::WriteZero.into()));
        }
        let mut buf = Zeroizing::new(vec![0u8; RECV_BUFFER]);
        let mut interrupted = false;
        loop {
            let (n, full, from) = rustix::net::recvfrom(&self.fd, &mut buf[..], RecvFlags::TRUNC)
                .map_err(|e| Error::io(op, e.into()))?;
            // Only the kernel (port id 0) answers; anything else is ignored.
            let from_kernel = from
                .and_then(|a| SocketAddrNetlink::try_from(a).ok())
                .is_some_and(|a| a.pid() == 0);
            if !from_kernel {
                continue;
            }
            if full > n {
                return Err(Error::Malformed("reply larger than the receive buffer"));
            }
            match dispatch(op, &buf[..n], seq, &mut on_reply, &mut interrupted)? {
                End::More => {}
                End::Done if interrupted => return Ok(End::Interrupted),
                end => return Ok(end),
            }
        }
    }
}

/// Handles one datagram's messages for request `seq`.
pub(super) fn dispatch(
    op: &'static str,
    datagram: &[u8],
    seq: u32,
    on_reply: &mut impl FnMut(&Reply<'_>) -> Result<(), Error>,
    interrupted: &mut bool,
) -> Result<End, Error> {
    for reply in messages(datagram, seq)? {
        match reply.ty {
            NLMSG_NOOP => {}
            NLMSG_OVERRUN => return Err(Error::Malformed("NLMSG_OVERRUN")),
            NLMSG_ERROR | NLMSG_DONE => {
                // `struct nlmsgerr` starts with the error; `NLMSG_DONE` may carry one too.
                let err = reply
                    .payload
                    .get(..4)
                    .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
                return match err {
                    Some(0) => Ok(End::Done),
                    None if reply.ty == NLMSG_DONE => Ok(End::Done),
                    Some(e) if e < 0 => Err(Error::io(op, io::Error::from_raw_os_error(-e))),
                    _ => Err(Error::Malformed("error message")),
                };
            }
            _ => {
                if reply.flags & NLM_F_DUMP_INTR != 0 {
                    *interrupted = true;
                }
                on_reply(&reply)?;
            }
        }
    }
    Ok(End::More)
}
