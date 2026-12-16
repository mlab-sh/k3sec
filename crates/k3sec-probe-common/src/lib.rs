//! Wire types shared between the eBPF programs (kernel) and the userspace loader.
//!
//! `no_std` so the exact same `#[repr(C)]` layout compiles for the BPF target
//! and for the host. One fixed-size [`Event`] flows over the ring buffer; the
//! `kind` discriminant says which fields are meaningful.

#![no_std]

/// Length of the `comm` (thread name) field, matching the kernel's `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;
/// Max captured path/binary length (truncated beyond this).
pub const FILENAME_LEN: usize = 256;

/// Event kind discriminants. These map 1:1 to `SecEvent.kind` strings in
/// userspace (`exec`, `connect`, `file_write`).
pub mod kind {
    pub const EXEC: u32 = 0;
    pub const CONNECT: u32 = 1;
    pub const FILE_WRITE: u32 = 2;
    pub const EXIT: u32 = 3;
    pub const SECRET_READ: u32 = 4;
    /// Connect to a Unix socket (`filename` = its path).
    pub const UNIX_CONNECT: u32 = 5;
    /// A new mount (`aux` = filesystem type).
    pub const MOUNT: u32 = 6;
    /// A non-root process's credentials change (`uid` = the old one).
    pub const CREDS: u32 = 7;
    /// A socket starts listening (`dport` = the local port, `daddr` = its address).
    pub const LISTEN: u32 = 8;
    /// An inbound connection accepted (`daddr`/`dport` = the peer, `aux` = the local port, BE u16).
    pub const ACCEPT: u32 = 9;
    /// A DNS query sent (`daddr`/`dport` = the server, `filename` = the raw question).
    pub const DNS: u32 = 10;
    /// A UDP datagram sent, DNS aside (`daddr`/`dport` = the destination).
    pub const UDP: u32 = 11;
}

/// Slots of the `FLAGS` map userspace sets.
pub mod flag {
    /// Report every UDP datagram, not only DNS (`--kind udp`).
    pub const UDP: u32 = 0;
    /// Offset of `sched_process_exec`'s `filename` field (0: the upstream 8).
    pub const EXEC_FILENAME_AT: u32 = 1;
}

/// Address family values (as in `<sys/socket.h>`), for `Event::af`.
/// A UDP server answering (CoreDNS, a metrics or syslog collector): from its
/// own port to the client's ephemeral one. Every client port is a new
/// destination, so each answer would be its own `udp` event: the probe
/// reports the requests, not the replies.
#[inline(always)]
pub fn is_udp_reply(sport: u16, dport: u16) -> bool {
    const EPHEMERAL: u16 = 32768; // Linux's ip_local_port_range starts here
    sport < EPHEMERAL && dport >= EPHEMERAL
}

pub mod af {
    pub const INET: u16 = 2;
    pub const INET6: u16 = 10;
}

/// A single kernel event. Fixed size for simple, fast ring-buffer transport.
///
/// Field relevance by `kind`:
/// * `exec`: `comm`, `filename` (the executed binary), pid/uid/cgroup.
/// * `connect`: `daddr`, `dport`, `af`, pid/uid/cgroup.
/// * `file_write`, `secret_read`: `filename` (the opened path), pid/uid/cgroup.
/// * `unix_connect`: `filename` (the socket path).
/// * `mount`: `aux` (the filesystem type).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    /// One of [`kind`].
    pub kind: u32,
    pub pid: u32,
    pub uid: u32,
    pub _pad: u32,
    /// Kernel cgroup id (v2 inode) of the process, a stable per-container key.
    pub cgroup_id: u64,
    /// NUL-padded thread name.
    pub comm: [u8; COMM_LEN],
    /// NUL-padded path (exec binary or written file).
    pub filename: [u8; FILENAME_LEN],
    /// Destination address (IPv4 in the first 4 bytes, or full IPv6).
    pub daddr: [u8; 16],
    /// Destination port, host byte order.
    pub dport: u16,
    /// Address family (see [`af`]).
    pub af: u16,
    pub _pad2: u32,
    /// A second NUL-padded string some kinds carry (a mount's filesystem type).
    pub aux: [u8; AUX_LEN],
}

/// Length of [`Event::aux`].
pub const AUX_LEN: usize = 32;

impl Event {
    /// An all-zero event (BPF side fills fields in place).
    pub const fn zeroed() -> Self {
        Self {
            kind: 0,
            pid: 0,
            uid: 0,
            _pad: 0,
            cgroup_id: 0,
            comm: [0; COMM_LEN],
            filename: [0; FILENAME_LEN],
            daddr: [0; 16],
            dport: 0,
            af: 0,
            _pad2: 0,
            aux: [0; AUX_LEN],
        }
    }

    /// Copy an `Event` out of a ring-buffer record (unaligned-safe).
    ///
    /// Returns `None` if the record is too short.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked above; `Event` is `repr(C)` plain-old-data, and
        // `read_unaligned` tolerates any pointer alignment.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn udp_replies_are_server_to_ephemeral() {
        assert!(super::is_udp_reply(53, 41234)); // CoreDNS answering
        assert!(!super::is_udp_reply(41234, 443)); // a QUIC client
        assert!(!super::is_udp_reply(41234, 51820)); // to a WireGuard port
        assert!(!super::is_udp_reply(123, 123)); // NTP
    }
}
