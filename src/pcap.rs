// pcap_backend.rs
//! Glue to fit the `pcap` crate into the provided Socket/Context/Token API.

use std::{
    cell::RefCell,
    fs::File,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use crossbeam_queue::ArrayQueue;
use pcap::{Active, Capture, Device, Packet};
use pcap_parser::{OptionCode, PcapBlockOwned, PcapError, create_reader, traits::PcapReaderIterator};
use smol_str::SmolStr;

use crate::api::{
    BufferDesc, Context, Flags as FlagsTrait, Metadata, MetadataType, Result, Socket, Token,
};

/// -------- Flags ------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PcapFlags {
    /// Snaplen passed to libpcap.
    pub snaplen: i32,
    /// Promiscuous mode.
    pub promiscuous: bool,
    /// Read timeout in milliseconds (for live captures).
    pub timeout_ms: i32,
    /// libpcap immediate mode (deliver packets as soon as they arrive).
    pub immediate: bool,
    /// Optional BPF filter (tcpdump syntax).
    pub filter: Option<String>,
    /// Size of each buffer in the pool (bytes).
    pub buffer_size: usize,
    /// Initial number of buffers to preallocate.
    pub buffer_count: usize,
}

impl Default for PcapFlags {
    fn default() -> Self {
        Self {
            snaplen: 65535,
            promiscuous: true,
            timeout_ms: 1,
            immediate: true,
            filter: None,
            buffer_size: 2048,
            buffer_count: 32,
        }
    }
}

impl FlagsTrait for PcapFlags {}

/// -------- Metadata ----------------------------------------------------------------

// If you need per-packet pcap metadata, create a PcapMeta and add
// a `MetadataType::Pcap(PcapMeta)` variant to your enum. For now we
// supply unit `()` and mark conversion as unreachable.

#[derive(Clone, Debug)]
pub struct Meta {
    pub timestamp: libc::timeval,
    /// Exact packet timestamp in nanoseconds since Unix epoch when available (all offline PCAP
    /// and PCAPNG blocks); `None` for live `libpcap` captures using microsecond `timeval`.
    pub timestamp_ns: Option<u64>,
    pub len: u32,
    pub caplen: u32,
    pub comment: Option<SmolStr>,
    pub link_type: Option<u32>,
    pub if_id: Option<u32>,
}

impl Metadata for Meta {
    fn into_enum(self) -> MetadataType {
        MetadataType::Pcap(self)
    }
}

/// -------- Context + Pool -----------------------------------------------------------

static NEXT_POOL_ID: AtomicUsize = AtomicUsize::new(1);

#[derive(Clone, Debug)]
pub struct PcapContext {
    pool_id: u32,
    buf_capacity: usize,
    // Thread-safe MPMC queue for buffer recycling.
    // Stores raw pointers (as usize) to buffers.
    pool: Arc<ArrayQueue<usize>>,
}

impl PcapContext {
    pub fn new(buf_size: usize, buf_count: usize) -> Self {
        let pool_id = NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed) as u32;
        let pool = Arc::new(ArrayQueue::new(buf_count));

        // Pre-allocate buffers
        for _ in 0..buf_count {
            let buf = vec![0u8; buf_size].into_boxed_slice();
            let ptr = Box::into_raw(buf) as *mut u8 as usize;
            let _ = pool.push(ptr);
        }

        Self {
            pool_id,
            buf_capacity: buf_size,
            pool,
        }
    }
}

impl Drop for PcapContext {
    fn drop(&mut self) {
        if let Some(pool) = Arc::get_mut(&mut self.pool) {
            while let Some(ptr) = pool.pop() {
                unsafe {
                    let _ = Box::from_raw(std::slice::from_raw_parts_mut(
                        ptr as *mut u8,
                        self.buf_capacity,
                    ));
                }
            }
        }
    }
}

impl Context for PcapContext {
    fn pool_id(&self) -> u32 {
        self.pool_id
    }

    /// # Safety
    /// Caller (your `Payload`) guarantees exclusive access to this buffer
    /// until `release()` is called via `Drop`.
    unsafe fn unsafe_buffer(&self, buf_idx: BufferDesc, size: usize) -> *mut [u8] {
        let ptr = usize::from(buf_idx) as *mut u8;
        std::ptr::slice_from_raw_parts_mut(ptr, size)
    }

    fn release(&self, buf_idx: BufferDesc) {
        let ptr = usize::from(buf_idx);
        // Try to return the buffer to the pool.
        if let Err(returned_ptr) = self.pool.push(ptr) {
            // If the pool is full (e.g., due to extra allocations during bursts),
            // we must deallocate the buffer to avoid leaks.
            unsafe {
                let _ = Box::from_raw(std::slice::from_raw_parts_mut(
                    returned_ptr as *mut u8,
                    self.buf_capacity,
                ));
            }
        }
    }
}

/// -------- Socket -------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct NgInterface {
    link_type: u32,
    tsresol: u8,
    tsoffset: i64,
}

impl Default for NgInterface {
    fn default() -> Self {
        Self {
            link_type: 1,
            tsresol: 6,
            tsoffset: 0,
        }
    }
}

/// Converts a 64-bit PCAPNG timestamp (`ticks`) into nanoseconds since Unix epoch according to
/// the interface's `if_tsresol` and `if_tsoffset` options (IETF PCAPNG Section 4.2).
#[inline]
fn pcapng_ticks_to_ns(ticks: u64, tsresol: u8, tsoffset: i64) -> u64 {
    let ticks_ns: u128 = if (tsresol & 0x80) == 0 {
        let exp = u32::from(tsresol & 0x7f);
        if exp <= 9 {
            let mul = 10u128.pow(9 - exp);
            u128::from(ticks).saturating_mul(mul)
        } else {
            let div = 10u128.pow(exp.min(27) - 9);
            u128::from(ticks).checked_div(div).unwrap_or(0)
        }
    } else {
        let shift = u32::from(tsresol & 0x7f).min(63);
        (u128::from(ticks).saturating_mul(1_000_000_000u128)) >> shift
    };

    let total_ns = if tsoffset >= 0 {
        ticks_ns.saturating_add((tsoffset as u128).saturating_mul(1_000_000_000u128))
    } else {
        ticks_ns.saturating_sub(tsoffset.unsigned_abs() as u128 * 1_000_000_000u128)
    };
    u64::try_from(total_ns).unwrap_or(u64::MAX)
}

#[inline]
fn ns_to_timeval(ts_ns: u64) -> libc::timeval {
    libc::timeval {
        tv_sec: (ts_ns / 1_000_000_000) as libc::time_t,
        tv_usec: ((ts_ns % 1_000_000_000) / 1_000) as libc::suseconds_t,
    }
}

struct OfflineReader {
    reader: Box<dyn PcapReaderIterator + Send>,
    legacy_link_type: Option<u32>,
    legacy_nano_precision: bool,
    ng_interfaces: Vec<NgInterface>,
}

enum PcapInner {
    Live {
        cap: Capture<Active>,
        link_type: Option<u32>,
    },
    Offline(OfflineReader),
}

pub struct Sock {
    ctx: PcapContext,
    inner: RefCell<PcapInner>,
}

impl Sock {
    pub fn create_with_context(
        portspec: &str,
        _queue: Option<usize>,
        flags: PcapFlags,
        ctx: PcapContext,
    ) -> Result<Self> {
        // Offline path?
        let path_candidate = portspec.strip_prefix("file:").unwrap_or(portspec);
        let is_file = portspec.starts_with("file:")
            || portspec.ends_with(".pcap")
            || portspec.ends_with(".pcapng")
            || Path::new(path_candidate).is_file();

        let inner = if is_file {
            let file = File::open(path_candidate).map_err(|e| {
                crate::errors::Error::Pcap(pcap::Error::PcapError(e.to_string()))
            })?;

            // Create reader using pcap-parser's autodetection.
            // Requires pcap-parser >= 0.16.0 (or 0.17.0) to ensure Send trait on return type.
            let reader = create_reader(1000000, file).map_err(|e| {
                crate::errors::Error::Pcap(pcap::Error::PcapError(format!("{:?}", e)))
            })?;

            PcapInner::Offline(OfflineReader {
                reader,
                legacy_link_type: None,
                legacy_nano_precision: false,
                ng_interfaces: Vec::new(),
            })
        } else {
            // Live device
            // Accept both a literal device name or "any".
            let dev = Device::from(portspec);
            let mut inactive = Capture::from_device(dev).map_err(crate::errors::Error::from)?;
            inactive = inactive
                .promisc(flags.promiscuous)
                .snaplen(flags.snaplen)
                .timeout(flags.timeout_ms);
            if flags.immediate {
                // not all libpcap builds support immediate mode; ignore if unsupported
                inactive = inactive.immediate_mode(true);
            }
            let mut cap = inactive.open().map_err(crate::errors::Error::from)?;

            if let Some(expr) = flags.filter.as_deref() {
                // Optimize=true, netmask=0 lets libpcap query it
                cap.filter(expr, true).map_err(crate::errors::Error::from)?;
            }

            let link_type = u32::try_from(cap.get_datalink().0).ok();
            PcapInner::Live { cap, link_type }
        };

        let inner = RefCell::new(inner);

        Ok(Self { ctx, inner })
    }

    fn next_packet<'a>(
        cap: &'a mut Capture<Active>,
    ) -> std::result::Result<Packet<'a>, pcap::Error> {
        cap.next_packet()
    }

    fn next_packet_offline(
        offline: &mut OfflineReader,
        buffer: &mut [u8],
    ) -> std::result::Result<(u32, Meta), crate::errors::Error> {
        loop {
            match offline.reader.next() {
                Ok((offset, block)) => {
                    match block {
                        PcapBlockOwned::Legacy(packet) => {
                            let len = packet.origlen;
                            let caplen = packet.caplen.min(packet.data.len() as u32);
                            let copy_len = std::cmp::min(caplen as usize, buffer.len());
                            buffer[..copy_len].copy_from_slice(&packet.data[..copy_len]);

                            let secs = u64::from(packet.ts_sec);
                            let sub = u64::from(packet.ts_usec);
                            let ts_ns = if offline.legacy_nano_precision {
                                secs.saturating_mul(1_000_000_000).saturating_add(sub)
                            } else {
                                secs.saturating_mul(1_000_000_000)
                                    .saturating_add(sub.saturating_mul(1_000))
                            };

                            let meta = Meta {
                                timestamp: ns_to_timeval(ts_ns),
                                timestamp_ns: Some(ts_ns),
                                len,
                                caplen,
                                comment: None,
                                link_type: offline.legacy_link_type,
                                if_id: None,
                            };
                            offline.reader.consume(offset);
                            return Ok((copy_len as u32, meta));
                        }
                        PcapBlockOwned::NG(block) => {
                            match block {
                                pcap_parser::Block::SectionHeader(_) => {
                                    offline.ng_interfaces.clear();
                                    offline.reader.consume(offset);
                                    continue;
                                }
                                pcap_parser::Block::InterfaceDescription(idb) => {
                                    offline.ng_interfaces.push(NgInterface {
                                        link_type: idb.linktype.0 as u32,
                                        tsresol: idb.if_tsresol,
                                        tsoffset: idb.if_tsoffset,
                                    });
                                    offline.reader.consume(offset);
                                    continue;
                                }
                                pcap_parser::Block::EnhancedPacket(packet) => {
                                    let len = packet.origlen;
                                    let caplen = packet.caplen.min(packet.data.len() as u32);
                                    let copy_len = std::cmp::min(caplen as usize, buffer.len());
                                    buffer[..copy_len].copy_from_slice(&packet.data[..copy_len]);

                                    let raw_ts =
                                        (packet.ts_high as u64) << 32 | (packet.ts_low as u64);
                                    let iface = offline
                                        .ng_interfaces
                                        .get(packet.if_id as usize)
                                        .copied();
                                    let (tsresol, tsoffset) = iface
                                        .map(|i| (i.tsresol, i.tsoffset))
                                        .unwrap_or((6, 0));
                                    let ts_ns = pcapng_ticks_to_ns(raw_ts, tsresol, tsoffset);

                                    let comment = packet
                                        .options
                                        .iter()
                                        .find(|opt| opt.code == OptionCode::Comment)
                                        .and_then(|opt| opt.as_str().ok())
                                        .map(|s| s.trim_end_matches('\0'))
                                        .filter(|s| !s.is_empty())
                                        .map(SmolStr::new);

                                    let link_type = iface.map(|i| i.link_type);

                                    let meta = Meta {
                                        timestamp: ns_to_timeval(ts_ns),
                                        timestamp_ns: Some(ts_ns),
                                        len,
                                        caplen,
                                        comment,
                                        link_type,
                                        if_id: Some(packet.if_id),
                                    };
                                    offline.reader.consume(offset);
                                    return Ok((copy_len as u32, meta));
                                }
                                pcap_parser::Block::SimplePacket(packet) => {
                                    let len = packet.origlen;
                                    let caplen = packet.origlen.min(packet.data.len() as u32);
                                    let copy_len = std::cmp::min(caplen as usize, buffer.len());
                                    buffer[..copy_len].copy_from_slice(&packet.data[..copy_len]);

                                    let link_type =
                                        offline.ng_interfaces.first().map(|i| i.link_type);

                                    let meta = Meta {
                                        timestamp: libc::timeval {
                                            tv_sec: 0,
                                            tv_usec: 0,
                                        },
                                        timestamp_ns: Some(0),
                                        len,
                                        caplen,
                                        comment: None,
                                        link_type,
                                        if_id: None,
                                    };
                                    offline.reader.consume(offset);
                                    return Ok((copy_len as u32, meta));
                                }
                                _ => {
                                    // Skip other blocks (stats, name resolution, etc.)
                                    offline.reader.consume(offset);
                                    continue;
                                }
                            }
                        }
                        PcapBlockOwned::LegacyHeader(hdr) => {
                            offline.legacy_link_type = u32::try_from(hdr.network.0).ok();
                            offline.legacy_nano_precision = hdr.is_nanosecond_precision();
                            offline.reader.consume(offset);
                            continue;
                        }
                    }
                }
                Err(PcapError::Eof) => {
                    return Err(crate::errors::Error::Pcap(pcap::Error::NoMorePackets));
                }
                Err(PcapError::Incomplete(_)) => {
                    offline.reader.refill().map_err(|e| {
                        crate::errors::Error::Pcap(pcap::Error::PcapError(format!("{:?}", e)))
                    })?;
                    continue;
                }
                Err(e) => {
                    // Map pcap-parser error to something generic or print it
                    eprintln!("Pcap parser error: {:?}", e);
                    return Err(crate::errors::Error::Pcap(pcap::Error::PcapError(
                        "Parser error".to_string(),
                    )));
                }
            }
        }
    }
}

impl Socket for Sock {
    type Context = PcapContext;
    type Metadata = Meta;
    type Flags = PcapFlags;

    fn recv_token(&self) -> Result<(Token, Self::Metadata)> {
        let ctx = &self.ctx;
        let mut inner = self.inner.borrow_mut();

        // 1. Acquire a buffer from the pool (or allocate if empty)
        let ptr = if let Some(addr) = ctx.pool.pop() {
            addr as *mut u8
        } else {
            // Fallback: pool is empty, allocate a new buffer.
            let buf = vec![0u8; ctx.buf_capacity].into_boxed_slice();
            Box::into_raw(buf) as *mut u8
        };
        let buf_desc = BufferDesc(ptr as usize);

        // 2. Read packet from pcap directly into buffer
        // SAFETY: We own the buffer `ptr`.
        let res = unsafe {
            let slice = std::slice::from_raw_parts_mut(ptr, ctx.buf_capacity);
            match &mut *inner {
                PcapInner::Live { cap, link_type } => match Self::next_packet(cap) {
                    Ok(pkt) => {
                        let meta = Meta {
                            timestamp: pkt.header.ts,
                            timestamp_ns: None,
                            len: pkt.header.len,
                            caplen: pkt.header.caplen,
                            comment: None,
                            link_type: *link_type,
                            if_id: None,
                        };
                        let copy_len = std::cmp::min(pkt.data.len(), slice.len());
                        slice[..copy_len].copy_from_slice(&pkt.data[..copy_len]);
                        Ok((copy_len as u32, meta))
                    }
                    Err(e) => Err(crate::errors::Error::from(e)),
                },
                PcapInner::Offline(offline) => Self::next_packet_offline(offline, slice),
            }
        };

        let (len, meta) = match res {
            Ok(v) => v,
            Err(e) => {
                ctx.release(buf_desc);
                return Err(e);
            }
        };

        // 3. Create Token
        let token = Token::new(buf_desc, ctx.pool_id(), len);

        Ok((token, meta))
    }

    fn send(&self, packet: &[u8]) -> Result<()> {
        match &mut *self.inner.borrow_mut() {
            PcapInner::Live { cap, .. } => {
                cap.sendpacket(packet).map_err(crate::errors::Error::from)
            }
            PcapInner::Offline(_) => {
                // Err(err_str("pcap offline captures cannot send packets")),
                panic!("pcap offline captures cannot send packets")
            }
        }
    }

    fn flush(&self) {
        // libpcap doesn't buffer sends in a way we can flush here; no-op.
    }

    fn create(portspec: &str, queue: Option<usize>, flags: Self::Flags) -> Result<Self> {
        let ctx = PcapContext::new(flags.buffer_size, flags.buffer_count);
        Self::create_with_context(portspec, queue, flags, ctx)
    }

    fn context(&self) -> &Self::Context {
        &self.ctx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_pcapng_shb(buf: &mut Vec<u8>) {
        // Section Header Block (SHB, 28 bytes)
        buf.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
    }

    fn write_pcapng_idb(buf: &mut Vec<u8>, link_type: u16) {
        // Interface Description Block (IDB, 20 bytes)
        buf.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());
        buf.extend_from_slice(&link_type.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());
    }

    fn write_pcapng_epb_if(
        buf: &mut Vec<u8>,
        if_id: u32,
        ts: u64,
        data: &[u8],
        comment: Option<&str>,
    ) {
        let caplen = data.len() as u32;
        let padded_data_len = (caplen as usize + 3) & !3;

        let mut opts = Vec::new();
        if let Some(c) = comment {
            let c_bytes = c.as_bytes();
            let c_len = c_bytes.len() as u16;
            let padded_c_len = (c_bytes.len() + 3) & !3;
            opts.extend_from_slice(&1u16.to_le_bytes()); // opt_comment = 1
            opts.extend_from_slice(&c_len.to_le_bytes());
            opts.extend_from_slice(c_bytes);
            opts.resize(4 + padded_c_len, 0);
            // opt_endofopt = 0
            opts.extend_from_slice(&0u16.to_le_bytes());
            opts.extend_from_slice(&0u16.to_le_bytes());
        }

        let block_len = (32 + padded_data_len + opts.len()) as u32;
        buf.extend_from_slice(&0x0000_0006u32.to_le_bytes()); // EPB magic
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf.extend_from_slice(&if_id.to_le_bytes());
        buf.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        buf.extend_from_slice(&(ts as u32).to_le_bytes());
        buf.extend_from_slice(&caplen.to_le_bytes());
        buf.extend_from_slice(&caplen.to_le_bytes());
        let start = buf.len();
        buf.extend_from_slice(data);
        buf.resize(start + padded_data_len, 0);
        buf.extend_from_slice(&opts);
        buf.extend_from_slice(&block_len.to_le_bytes());
    }

    fn write_pcapng_spb(buf: &mut Vec<u8>, data: &[u8]) {
        let origlen = data.len() as u32;
        let padded_data_len = (origlen as usize + 3) & !3;
        let block_len = (16 + padded_data_len) as u32;
        buf.extend_from_slice(&0x0000_0003u32.to_le_bytes()); // SPB magic
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf.extend_from_slice(&origlen.to_le_bytes());
        let start = buf.len();
        buf.extend_from_slice(data);
        buf.resize(start + padded_data_len, 0);
        buf.extend_from_slice(&block_len.to_le_bytes());
    }

    fn write_pcapng_epb(buf: &mut Vec<u8>, ts: u64, data: &[u8], comment: Option<&str>) {
        write_pcapng_epb_if(buf, 0, ts, data, comment);
    }

    #[test]
    fn test_pcapng_packet_comment_reading() {
        let mut pcapng = Vec::new();
        write_pcapng_shb(&mut pcapng);
        write_pcapng_idb(&mut pcapng, 1); // DLT_EN10MB

        write_pcapng_epb(&mut pcapng, 1_700_000_000_000_000, b"pkt1-payload", Some("malware:styx-ek"));
        write_pcapng_epb(&mut pcapng, 1_700_000_000_001_000, b"pkt2-payload", None);

        let path = std::env::temp_dir().join(format!("nethuns_test_{}.pcapng", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&pcapng).unwrap();
        }

        let sock = Sock::create(path.to_str().unwrap(), None, PcapFlags::default()).unwrap();

        let (p1, m1) = sock.recv().unwrap();
        assert_eq!(&*p1, b"pkt1-payload");
        assert_eq!(m1.comment.as_deref(), Some("malware:styx-ek"));
        assert_eq!(m1.link_type, Some(1));
        assert_eq!(m1.if_id, Some(0));

        let (p2, m2) = sock.recv().unwrap();
        assert_eq!(&*p2, b"pkt2-payload");
        assert_eq!(m2.comment, None);
        assert_eq!(m2.link_type, Some(1));
        assert_eq!(m2.if_id, Some(0));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_pcapng_multi_idb_and_multi_shb_link_types() {
        let mut pcapng = Vec::new();

        // Section 1: 4 distinct DLTs (EN10MB=1, NULL=0, RAW=101, LINUX_SLL=113)
        write_pcapng_shb(&mut pcapng);
        write_pcapng_idb(&mut pcapng, 1);
        write_pcapng_idb(&mut pcapng, 0);
        write_pcapng_idb(&mut pcapng, 101);
        write_pcapng_idb(&mut pcapng, 113);

        write_pcapng_epb_if(&mut pcapng, 0, 1_700_000_000_000_000, b"s1-eth", None);
        write_pcapng_epb_if(&mut pcapng, 1, 1_700_000_000_001_000, b"s1-null", None);
        write_pcapng_epb_if(&mut pcapng, 2, 1_700_000_000_002_000, b"s1-raw", None);
        write_pcapng_epb_if(&mut pcapng, 3, 1_700_000_000_003_000, b"s1-sll", None);
        write_pcapng_spb(&mut pcapng, b"s1-spb");
        write_pcapng_epb_if(&mut pcapng, 99, 1_700_000_000_004_000, b"s1-oob", None);
        write_pcapng_epb_if(&mut pcapng, 70_000, 1_700_000_000_005_000, b"s1-u32", None);

        // Section 2: SHB resets interface table (if_id 0 becomes RAW=101, if_id 1 becomes SLL2=276)
        write_pcapng_shb(&mut pcapng);
        write_pcapng_idb(&mut pcapng, 101);
        write_pcapng_idb(&mut pcapng, 276);

        write_pcapng_epb_if(&mut pcapng, 0, 1_700_000_001_000_000, b"s2-raw", None);
        write_pcapng_epb_if(&mut pcapng, 1, 1_700_000_001_001_000, b"s2-sll2", None);
        write_pcapng_spb(&mut pcapng, b"s2-spb");

        let path = std::env::temp_dir().join(format!(
            "nethuns_multi_dlt_test_{}.pcapng",
            std::process::id()
        ));
        std::fs::write(&path, &pcapng).unwrap();

        let sock = Sock::create(path.to_str().unwrap(), None, PcapFlags::default()).unwrap();

        let expected: &[(&[u8], Option<u32>, Option<u32>)] = &[
            (b"s1-eth", Some(1), Some(0)),
            (b"s1-null", Some(0), Some(1)),
            (b"s1-raw", Some(101), Some(2)),
            (b"s1-sll", Some(113), Some(3)),
            (b"s1-spb", Some(1), None),
            (b"s1-oob", None, Some(99)),
            (b"s1-u32", None, Some(70_000)),
            (b"s2-raw", Some(101), Some(0)),
            (b"s2-sll2", Some(276), Some(1)),
            (b"s2-spb", Some(101), None),
        ];

        for &(exp_data, exp_dlt, exp_if_id) in expected {
            let (pkt, meta) = sock.recv().unwrap();
            assert_eq!(&*pkt, exp_data);
            assert_eq!(meta.link_type, exp_dlt);
            assert_eq!(meta.if_id, exp_if_id);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_legacy_pcap_link_type() {
        for dlt in [1u32, 0u32, 101u32, 113u32] {
            let mut pcap = Vec::new();
            // Legacy PCAP global header (24 bytes, little-endian microsecond)
            pcap.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
            pcap.extend_from_slice(&2u16.to_le_bytes()); // major
            pcap.extend_from_slice(&4u16.to_le_bytes()); // minor
            pcap.extend_from_slice(&0i32.to_le_bytes()); // thiszone
            pcap.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
            pcap.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
            pcap.extend_from_slice(&dlt.to_le_bytes()); // network (DLT)

            let payload = b"legacy-pkt";
            pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // ts_sec
            pcap.extend_from_slice(&500u32.to_le_bytes()); // ts_usec
            pcap.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // caplen
            pcap.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // origlen
            pcap.extend_from_slice(payload);

            let path = std::env::temp_dir().join(format!(
                "nethuns_legacy_dlt_{}_{}.pcap",
                dlt,
                std::process::id()
            ));
            std::fs::write(&path, &pcap).unwrap();

            let sock = Sock::create(path.to_str().unwrap(), None, PcapFlags::default()).unwrap();
            let (pkt, meta) = sock.recv().unwrap();
            assert_eq!(&*pkt, payload);
            assert_eq!(meta.link_type, Some(dlt));
            assert_eq!(meta.if_id, None);
            assert_eq!(meta.timestamp.tv_sec, 1_700_000_000);
            assert_eq!(meta.timestamp.tv_usec, 500);
            assert_eq!(meta.timestamp_ns, Some(1_700_000_000_000_500_000));

            let _ = std::fs::remove_file(&path);
        }
    }

    fn write_pcapng_idb_with_ts(
        buf: &mut Vec<u8>,
        link_type: u16,
        tsresol: Option<u8>,
        tsoffset: Option<i64>,
    ) {
        let mut opts = Vec::new();
        if let Some(r) = tsresol {
            opts.extend_from_slice(&9u16.to_le_bytes()); // if_tsresol = 9
            opts.extend_from_slice(&1u16.to_le_bytes());
            opts.extend_from_slice(&[r, 0, 0, 0]);
        }
        if let Some(off) = tsoffset {
            opts.extend_from_slice(&14u16.to_le_bytes()); // if_tsoffset = 14
            opts.extend_from_slice(&8u16.to_le_bytes());
            opts.extend_from_slice(&off.to_le_bytes());
        }
        if !opts.is_empty() {
            opts.extend_from_slice(&0u16.to_le_bytes()); // opt_endofopt
            opts.extend_from_slice(&0u16.to_le_bytes());
        }
        let block_len = (20 + opts.len()) as u32;
        buf.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf.extend_from_slice(&link_type.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&opts);
        buf.extend_from_slice(&block_len.to_le_bytes());
    }

    #[test]
    fn test_pcapng_if_tsresol_and_tsoffset_including_epoch1970_nanos() {
        let mut pcapng = Vec::new();
        write_pcapng_shb(&mut pcapng);
        // if_id 0: if_tsresol = 9 (nanoseconds)
        write_pcapng_idb_with_ts(&mut pcapng, 1, Some(9), None);
        // if_id 1: default if_tsresol (omitted -> 6, microseconds)
        write_pcapng_idb_with_ts(&mut pcapng, 1, None, None);
        // if_id 2: if_tsresol = 3 (milliseconds) + if_tsoffset = 1_000_000
        write_pcapng_idb_with_ts(&mut pcapng, 1, Some(3), Some(1_000_000));
        // if_id 3: binary if_tsresol = 0x80 | 10 (2^-10 s = 1/1024 s)
        write_pcapng_idb_with_ts(&mut pcapng, 1, Some(0x80 | 10), None);

        // Regression for epoch-1970 nanosecond captures (< 10^16 ticks: 1970-02-06 = 3_117_679.644949000s)
        write_pcapng_epb_if(&mut pcapng, 0, 3_117_679_644_949_000, b"ns-1970", None);
        // Modern nanosecond timestamp with sub-microsecond precision (.123456789s)
        write_pcapng_epb_if(&mut pcapng, 0, 1_700_000_000_123_456_789, b"ns-2023", None);
        // Microsecond default interface
        write_pcapng_epb_if(&mut pcapng, 1, 42_500_000, b"us-1970", None);
        // Millisecond + tsoffset interface: 2_500 ms + 1_000_000 s = 1_000_002.500 s
        write_pcapng_epb_if(&mut pcapng, 2, 2_500, b"ms-offset", None);
        // Binary 2^-10 s interface: 1536 ticks = 1.5 s
        write_pcapng_epb_if(&mut pcapng, 3, 1536, b"bin-1024", None);

        let path = std::env::temp_dir().join(format!(
            "nethuns_tsresol_test_{}.pcapng",
            std::process::id()
        ));
        std::fs::write(&path, &pcapng).unwrap();

        let sock = Sock::create(path.to_str().unwrap(), None, PcapFlags::default()).unwrap();

        let (_, m0) = sock.recv().unwrap();
        assert_eq!(m0.timestamp_ns, Some(3_117_679_644_949_000));
        assert_eq!(m0.timestamp.tv_sec, 3_117_679);
        assert_eq!(m0.timestamp.tv_usec, 644_949);

        let (_, m1) = sock.recv().unwrap();
        assert_eq!(m1.timestamp_ns, Some(1_700_000_000_123_456_789));
        assert_eq!(m1.timestamp.tv_sec, 1_700_000_000);
        assert_eq!(m1.timestamp.tv_usec, 123_456);

        let (_, m2) = sock.recv().unwrap();
        assert_eq!(m2.timestamp_ns, Some(42_500_000_000));
        assert_eq!(m2.timestamp.tv_sec, 42);
        assert_eq!(m2.timestamp.tv_usec, 500_000);

        let (_, m3) = sock.recv().unwrap();
        assert_eq!(m3.timestamp_ns, Some(1_000_002_500_000_000));
        assert_eq!(m3.timestamp.tv_sec, 1_000_002);
        assert_eq!(m3.timestamp.tv_usec, 500_000);

        let (_, m4) = sock.recv().unwrap();
        assert_eq!(m4.timestamp_ns, Some(1_500_000_000));
        assert_eq!(m4.timestamp.tv_sec, 1);
        assert_eq!(m4.timestamp.tv_usec, 500_000);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_legacy_nanosecond_pcap_precision() {
        let mut pcap = Vec::new();
        // Legacy nanosecond PCAP magic (0xA1B2_3C4D)
        pcap.extend_from_slice(&0xA1B2_3C4Du32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());

        let payload = b"nano-legacy";
        // Sub-millisecond fractional nanoseconds (500 ns)
        pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        pcap.extend_from_slice(&500u32.to_le_bytes());
        pcap.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        pcap.extend_from_slice(payload);

        let path = std::env::temp_dir().join(format!(
            "nethuns_legacy_nano_{}.pcap",
            std::process::id()
        ));
        std::fs::write(&path, &pcap).unwrap();

        let sock = Sock::create(path.to_str().unwrap(), None, PcapFlags::default()).unwrap();
        let (_, meta) = sock.recv().unwrap();
        assert_eq!(meta.timestamp_ns, Some(1_700_000_000_000_000_500));
        assert_eq!(meta.timestamp.tv_sec, 1_700_000_000);
        assert_eq!(meta.timestamp.tv_usec, 0);

        let _ = std::fs::remove_file(&path);
    }
}
