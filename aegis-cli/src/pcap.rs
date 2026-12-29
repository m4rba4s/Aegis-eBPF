//! PCAP Forensics Capture for Aegis eBPF Firewall
//!
//! Writes suspect packets (from DPI queue) to standard .pcap files
//! for post-mortem forensic analysis with Wireshark/tcpdump.
//!
//! Features:
//!   - Standard libpcap file format (no external dependencies)
//!   - Configurable max file size with atomic mutex-protected rotation
//!   - Raw IPv4 frame reconstruction from packet metadata

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Max PCAP file size before rotation (default: 50 MB)
const DEFAULT_MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;

/// Max number of rotated files to keep
const MAX_ROTATED_FILES: u32 = 10;

/// PCAP output directory
const PCAP_DIR: &str = "/var/log/aegis/pcap";

/// Libpcap magic number (microsecond precision)
const PCAP_MAGIC: u32 = 0xa1b2c3d4;

struct PcapState {
    writer: BufWriter<File>,
    bytes_written: u64,
    base_path: PathBuf,
}

static PCAP_STATE: Mutex<Option<PcapState>> = Mutex::new(None);

/// PCAP Global Header (24 bytes)
#[repr(C, packed)]
struct PcapGlobalHeader {
    magic_number: u32,
    version_major: u16,
    version_minor: u16,
    thiszone: i32,
    sigfigs: u32,
    snaplen: u32,
    network: u32, // LINKTYPE_RAW_IPV4 = 228
}

/// PCAP Record Header (16 bytes)
#[repr(C, packed)]
struct PcapRecordHeader {
    ts_sec: u32,
    ts_usec: u32,
    incl_len: u32,
    orig_len: u32,
}

/// Initialize PCAP capture directory and first file
pub fn init_pcap() -> std::io::Result<PathBuf> {
    init_pcap_at(Path::new(PCAP_DIR))
}

fn init_pcap_at(dir: &Path) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = dir.join("aegis_suspect.pcap");
    let mut state_guard = PCAP_STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let file = open_new_pcap_file(&path)?;
    *state_guard = Some(PcapState {
        writer: BufWriter::new(file),
        bytes_written: 24,
        base_path: path.clone(),
    });
    info!(path = %path.display(), "PCAP capture initialized");
    Ok(path)
}

fn build_raw_ipv4_packet(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    payload: &[u8],
) -> Vec<u8> {
    let l4_hdr_len = if proto == 6 { 20usize } else { 8usize };
    let max_payload = (u16::MAX as usize) - 20 - l4_hdr_len;
    let clamped_payload = &payload[..payload.len().min(max_payload)];
    let ip_total_len = (20 + l4_hdr_len + clamped_payload.len()) as u16;
    let mut pkt = Vec::with_capacity(ip_total_len as usize);

    // IPv4 header (20 bytes, no options)
    pkt.push(0x45); // version=4, ihl=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&ip_total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // identification
    pkt.extend_from_slice(&[0x40, 0x00]); // flags=DF, fragment=0
    pkt.push(64); // TTL
    pkt.push(proto);
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum (0 = not computed)
    pkt.extend_from_slice(&src_ip.to_ne_bytes());
    pkt.extend_from_slice(&dst_ip.to_ne_bytes());

    // L4 header (minimal)
    if proto == 6 {
        // TCP: src_port, dst_port, seq=0, ack=0, data_offset=5, flags=0
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 8]); // seq + ack
        pkt.push(0x50); // data offset = 5 words
        pkt.push(0x00); // flags
        pkt.extend_from_slice(&[0xff, 0xff]); // window
        pkt.extend_from_slice(&[0x00; 4]); // checksum + urgent
    } else {
        // UDP: src_port, dst_port, length, checksum
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        let udp_len = (8 + clamped_payload.len()) as u16;
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum
    }

    // Payload
    pkt.extend_from_slice(clamped_payload);
    pkt
}

/// Write a suspect packet to the PCAP file.
/// `src_ip`, `dst_ip` in network byte order. `payload` is the L4 payload snippet.
pub fn write_packet(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    payload: &[u8],
    timestamp_ns: u64,
) {
    let mut state_guard = PCAP_STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(state) = state_guard.as_mut() else {
        return;
    };

    if state.bytes_written >= DEFAULT_MAX_FILE_SIZE {
        let _ = state.writer.flush();
        let base_path = state.base_path.clone();
        // Drop old writer by replacing it after rotation
        match rotate_pcap_at(&base_path) {
            Ok(new_file) => {
                state.writer = BufWriter::new(new_file);
                state.bytes_written = 24;
            }
            Err(e) => {
                warn!(error = %e, "PCAP rotation failed");
                return;
            }
        }
    }

    let pkt = build_raw_ipv4_packet(src_ip, dst_ip, src_port, dst_port, proto, payload);
    let ts_ns = if timestamp_ns == 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    } else {
        timestamp_ns
    };

    write_record_to_state(state, &pkt, ts_ns);
}

fn write_record_to_state(state: &mut PcapState, pkt: &[u8], timestamp_ns: u64) {
    let ts_sec = (timestamp_ns / 1_000_000_000) as u32;
    let ts_usec = ((timestamp_ns % 1_000_000_000) / 1000) as u32;

    let record = PcapRecordHeader {
        ts_sec,
        ts_usec,
        incl_len: pkt.len() as u32,
        orig_len: pkt.len() as u32,
    };

    let record_bytes = unsafe {
        std::slice::from_raw_parts(
            &record as *const PcapRecordHeader as *const u8,
            std::mem::size_of::<PcapRecordHeader>(),
        )
    };

    if state.writer.write_all(record_bytes).is_ok()
        && state.writer.write_all(pkt).is_ok()
        && state.writer.flush().is_ok()
    {
        state.bytes_written = state.bytes_written.saturating_add(16 + pkt.len() as u64);
    }
}

// ── Internal Helpers ────────────────────────────────────────────────

fn open_new_pcap_file(path: &Path) -> std::io::Result<File> {
    let mut file = File::create(path)?;
    write_global_header(&mut file)?;
    Ok(file)
}

fn write_global_header(file: &mut File) -> std::io::Result<()> {
    let header = PcapGlobalHeader {
        magic_number: PCAP_MAGIC,
        version_major: 2,
        version_minor: 4,
        thiszone: 0,
        sigfigs: 0,
        snaplen: 65535,
        network: 228, // LINKTYPE_IPV4
    };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            &header as *const PcapGlobalHeader as *const u8,
            std::mem::size_of::<PcapGlobalHeader>(),
        )
    };

    file.write_all(bytes)
}

fn rotate_pcap_at(base: &Path) -> std::io::Result<File> {
    // Shift existing rotated files
    for i in (1..MAX_ROTATED_FILES).rev() {
        let from = base.with_extension(format!("pcap.{}", i));
        let to = base.with_extension(format!("pcap.{}", i + 1));
        if from.exists() {
            fs::rename(&from, &to)?;
        }
    }

    // Rotate current file
    if base.exists() {
        let rotated = base.with_extension("pcap.1");
        fs::rename(base, &rotated)?;
    }

    let file = open_new_pcap_file(base)?;
    info!("PCAP rotated — new capture file created");
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_payload_clamped_to_ipv4_max() {
        let huge = vec![0x41u8; 70_000];
        let pkt_tcp = build_raw_ipv4_packet(0x01020304, 0x05060708, 1234, 80, 6, &huge);
        assert_eq!(pkt_tcp.len(), u16::MAX as usize);
        let pkt_udp = build_raw_ipv4_packet(0x01020304, 0x05060708, 1234, 53, 17, &huge);
        assert_eq!(pkt_udp.len(), u16::MAX as usize);
    }

    #[test]
    fn test_pcap_header_and_record_written() {
        let dir = std::env::temp_dir().join(format!("aegis_pcap_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aegis_suspect.pcap");
        let file = open_new_pcap_file(&path).unwrap();
        let mut state = PcapState {
            writer: BufWriter::new(file),
            bytes_written: 24,
            base_path: path.clone(),
        };
        let pkt = build_raw_ipv4_packet(0x01020304, 0x05060708, 1234, 80, 6, b"hello");
        write_record_to_state(&mut state, &pkt, 1_700_000_000_123_456_789);
        assert_eq!(state.bytes_written, 24 + 16 + pkt.len() as u64);

        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 24 + 16 + pkt.len());
        assert_eq!(&bytes[..4], &PCAP_MAGIC.to_le_bytes());

        let _ = fs::remove_dir_all(&dir);
    }
}
