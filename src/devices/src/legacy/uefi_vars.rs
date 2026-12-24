// Copyright 2026 The libkrun Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::BusDevice;

pub const UEFI_VARS_REGS_SIZE: u64 = 0x20;
const MAX_BUFFER_SIZE: u32 = 64 * 1024;
const MM_HEADER_SIZE: usize = 24;

const REG_MAGIC: u64 = 0x00;
const REG_CMD_STS: u64 = 0x02;
const REG_BUFFER_SIZE: u64 = 0x04;
const REG_DMA_BUFFER_ADDR_LO: u64 = 0x08;
const REG_DMA_BUFFER_ADDR_HI: u64 = 0x0c;
const REG_PIO_BUFFER_TRANSFER: u64 = 0x10;
const REG_PIO_BUFFER_CRC32C: u64 = 0x18;
const REG_FLAGS: u64 = 0x1c;

const FLAG_USE_PIO: u32 = 1 << 0;
const MAGIC_VALUE: u16 = 0x0ef1;

const CMD_RESET: u16 = 0x01;
const CMD_DMA_MM: u16 = 0x02;
const CMD_PIO_MM: u16 = 0x03;
const CMD_PIO_ZERO_OFFSET: u16 = 0x04;

const STS_SUCCESS: u16 = 0x00;
const STS_ERR_UNKNOWN: u16 = 0x10;
const STS_ERR_NOT_SUPPORTED: u16 = 0x11;
const STS_ERR_BAD_BUFFER_SIZE: u16 = 0x12;

const WIRE_MAGIC: u32 = 0x5556_5253; // "UVRS"
const WIRE_VERSION: u16 = 1;
const WIRE_HEADER_SIZE: usize = 16;

const MSG_HELLO: u16 = 1;
const MSG_MM_COMMUNICATE: u16 = 2;

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum UefiVarsError {
    Connect(io::Error),
    Io(io::Error),
    Protocol(String),
}

impl fmt::Display for UefiVarsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UefiVarsError::Connect(e) => write!(f, "failed to connect to uefi-vars helper: {e}"),
            UefiVarsError::Io(e) => write!(f, "uefi-vars socket I/O error: {e}"),
            UefiVarsError::Protocol(msg) => write!(f, "uefi-vars protocol error: {msg}"),
        }
    }
}

impl std::error::Error for UefiVarsError {}

pub enum UefiVarsBackend {
    UnixstreamPath(PathBuf),
    UnixstreamFd(OwnedFd),
}

pub struct UefiVars {
    stream: UnixStream,
    guest_mem: GuestMemoryMmap,
    sts: u16,
    buf_size: u32,
    buf_addr_lo: u32,
    buf_addr_hi: u32,
    pio_xfer_offset: u32,
    pio_xfer_buffer: Vec<u8>,
    use_pio: bool,
}

impl UefiVars {
    pub fn new(backend: UefiVarsBackend, guest_mem: GuestMemoryMmap) -> Result<Self, UefiVarsError> {
        let mut stream = match backend {
            UefiVarsBackend::UnixstreamPath(path) => {
                UnixStream::connect(&path).map_err(UefiVarsError::Connect)?
            }
            UefiVarsBackend::UnixstreamFd(fd) => UnixStream::from(fd),
        };
        stream
            .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(UefiVarsError::Io)?;
        stream
            .set_write_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(UefiVarsError::Io)?;

        let (server_flags, _) = rpc_exchange(&mut stream, MSG_HELLO, 0, &[], 0)?;

        Ok(Self {
            stream,
            guest_mem,
            sts: STS_SUCCESS,
            buf_size: 0,
            buf_addr_lo: 0,
            buf_addr_hi: 0,
            pio_xfer_offset: 0,
            pio_xfer_buffer: Vec::new(),
            use_pio: (server_flags & FLAG_USE_PIO) != 0,
        })
    }

    fn soft_reset(&mut self) {
        self.buf_size = 0;
        self.buf_addr_lo = 0;
        self.buf_addr_hi = 0;
        self.pio_xfer_offset = 0;
        self.pio_xfer_buffer.clear();
    }

    fn handle_cmd(&mut self, cmd: u16) -> u16 {
        match cmd {
            CMD_RESET => {
                self.soft_reset();
                STS_SUCCESS
            }
            CMD_DMA_MM => self.handle_mm(true),
            CMD_PIO_MM => self.handle_mm(false),
            CMD_PIO_ZERO_OFFSET => {
                self.pio_xfer_offset = 0;
                STS_SUCCESS
            }
            _ => STS_ERR_NOT_SUPPORTED,
        }
    }

    fn handle_mm(&mut self, dma_mode: bool) -> u16 {
        let buf_size = self.buf_size as usize;
        if buf_size < MM_HEADER_SIZE {
            return STS_ERR_BAD_BUFFER_SIZE;
        }

        let dma_addr = u64::from(self.buf_addr_lo) | (u64::from(self.buf_addr_hi) << 32);

        let mut header = [0u8; MM_HEADER_SIZE];
        if dma_mode {
            if let Err(e) = self.guest_mem.read_slice(&mut header, GuestAddress(dma_addr)) {
                error!("uefi-vars: failed to read MM header at {dma_addr:#x}: {e}");
                return STS_ERR_UNKNOWN;
            }
        } else {
            if self.pio_xfer_buffer.len() < MM_HEADER_SIZE {
                return STS_ERR_BAD_BUFFER_SIZE;
            }
            header.copy_from_slice(&self.pio_xfer_buffer[..MM_HEADER_SIZE]);
        }

        let msg_len = u64::from_le_bytes(header[16..24].try_into().unwrap());
        let Some(total_size) = (MM_HEADER_SIZE as u64).checked_add(msg_len) else {
            return STS_ERR_BAD_BUFFER_SIZE;
        };
        if total_size > self.buf_size as u64 {
            return STS_ERR_BAD_BUFFER_SIZE;
        }
        let total_size = total_size as usize;

        let mut request = vec![0u8; total_size];
        request[..MM_HEADER_SIZE].copy_from_slice(&header);
        if total_size > MM_HEADER_SIZE {
            if dma_mode {
                let payload_addr = dma_addr.wrapping_add(MM_HEADER_SIZE as u64);
                if let Err(e) = self
                    .guest_mem
                    .read_slice(&mut request[MM_HEADER_SIZE..], GuestAddress(payload_addr))
                {
                    error!("uefi-vars: failed to read MM payload at {payload_addr:#x}: {e}");
                    return STS_ERR_UNKNOWN;
                }
            } else {
                if self.pio_xfer_buffer.len() < total_size {
                    return STS_ERR_BAD_BUFFER_SIZE;
                }
                request[MM_HEADER_SIZE..].copy_from_slice(&self.pio_xfer_buffer[MM_HEADER_SIZE..total_size]);
            }
        }

        let (sts, reply) = match rpc_exchange(
            &mut self.stream,
            MSG_MM_COMMUNICATE,
            self.buf_size,
            &request,
            buf_size,
        ) {
            Ok(resp) => resp,
            Err(e) => {
                error!("uefi-vars: helper RPC failed: {e}");
                return STS_ERR_UNKNOWN;
            }
        };

        if !reply.is_empty() {
            if dma_mode {
                if let Err(e) = self.guest_mem.write_slice(&reply, GuestAddress(dma_addr)) {
                    error!("uefi-vars: failed to write MM reply at {dma_addr:#x}: {e}");
                    return STS_ERR_UNKNOWN;
                }
            } else {
                if reply.len() > self.pio_xfer_buffer.len() {
                    return STS_ERR_BAD_BUFFER_SIZE;
                }
                self.pio_xfer_buffer[..reply.len()].copy_from_slice(&reply);
            }
        }

        sts as u16
    }
}

impl BusDevice for UefiVars {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        if offset == REG_PIO_BUFFER_TRANSFER {
            let start = self.pio_xfer_offset as usize;
            let Some(end) = start.checked_add(data.len()) else {
                data.fill(0);
                return;
            };
            if end > self.pio_xfer_buffer.len() {
                data.fill(0);
                return;
            }
            data.copy_from_slice(&self.pio_xfer_buffer[start..end]);
            self.pio_xfer_offset = end as u32;
            return;
        }

        let val: u64 = match offset {
            REG_MAGIC => u64::from(MAGIC_VALUE),
            REG_CMD_STS => u64::from(self.sts),
            REG_BUFFER_SIZE => u64::from(self.buf_size),
            REG_DMA_BUFFER_ADDR_LO => u64::from(self.buf_addr_lo),
            REG_DMA_BUFFER_ADDR_HI => u64::from(self.buf_addr_hi),
            REG_PIO_BUFFER_CRC32C => {
                let len = self.pio_xfer_offset as usize;
                if len > self.pio_xfer_buffer.len() {
                    0
                } else {
                    u64::from(crc32c(&self.pio_xfer_buffer[..len]))
                }
            }
            REG_FLAGS => u64::from(if self.use_pio { FLAG_USE_PIO } else { 0 }),
            _ => u64::MAX,
        };

        let bytes = val.to_le_bytes();
        let copy_len = data.len().min(bytes.len());
        data[..copy_len].copy_from_slice(&bytes[..copy_len]);
        if data.len() > copy_len {
            data[copy_len..].fill(0);
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        if offset == REG_PIO_BUFFER_TRANSFER {
            let start = self.pio_xfer_offset as usize;
            let Some(end) = start.checked_add(data.len()) else {
                return;
            };
            if end > self.pio_xfer_buffer.len() {
                return;
            }
            self.pio_xfer_buffer[start..end].copy_from_slice(data);
            self.pio_xfer_offset = end as u32;
            return;
        }

        let mut raw = [0u8; 8];
        let copy_len = data.len().min(raw.len());
        raw[..copy_len].copy_from_slice(&data[..copy_len]);
        let val = u64::from_le_bytes(raw);

        match offset {
            REG_CMD_STS => {
                self.sts = self.handle_cmd(val as u16);
            }
            REG_BUFFER_SIZE => {
                let capped = (val.min(u64::from(MAX_BUFFER_SIZE))) as u32;
                self.buf_size = capped;
                self.pio_xfer_offset = 0;
                self.pio_xfer_buffer = vec![0u8; capped as usize];
            }
            REG_DMA_BUFFER_ADDR_LO => {
                self.buf_addr_lo = val as u32;
            }
            REG_DMA_BUFFER_ADDR_HI => {
                self.buf_addr_hi = val as u32;
            }
            _ => {}
        }
    }
}

fn rpc_exchange(
    stream: &mut UnixStream,
    msg_type: u16,
    param: u32,
    payload: &[u8],
    max_reply_len: usize,
) -> Result<(u32, Vec<u8>), UefiVarsError> {
    let mut req_hdr = [0u8; WIRE_HEADER_SIZE];
    req_hdr[0..4].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
    req_hdr[4..6].copy_from_slice(&WIRE_VERSION.to_le_bytes());
    req_hdr[6..8].copy_from_slice(&msg_type.to_le_bytes());
    req_hdr[8..12].copy_from_slice(&param.to_le_bytes());
    req_hdr[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());

    stream.write_all(&req_hdr).map_err(UefiVarsError::Io)?;
    if !payload.is_empty() {
        stream.write_all(payload).map_err(UefiVarsError::Io)?;
    }

    let mut resp_hdr = [0u8; WIRE_HEADER_SIZE];
    stream
        .read_exact(&mut resp_hdr)
        .map_err(UefiVarsError::Io)?;

    let magic = u32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
    let version = u16::from_le_bytes(resp_hdr[4..6].try_into().unwrap());
    let resp_type = u16::from_le_bytes(resp_hdr[6..8].try_into().unwrap());
    let resp_param = u32::from_le_bytes(resp_hdr[8..12].try_into().unwrap());
    let reply_len = u32::from_le_bytes(resp_hdr[12..16].try_into().unwrap()) as usize;

    if magic != WIRE_MAGIC {
        return Err(UefiVarsError::Protocol(format!(
            "bad magic {magic:#010x}"
        )));
    }
    if version != WIRE_VERSION {
        return Err(UefiVarsError::Protocol(format!(
            "unsupported wire version {version}"
        )));
    }
    if resp_type != msg_type {
        return Err(UefiVarsError::Protocol(format!(
            "unexpected message type {resp_type}, expected {msg_type}"
        )));
    }
    if reply_len > max_reply_len {
        return Err(UefiVarsError::Protocol(format!(
            "reply length {reply_len} exceeds limit {max_reply_len}"
        )));
    }

    let mut reply = vec![0u8; reply_len];
    if reply_len > 0 {
        stream
            .read_exact(&mut reply)
            .map_err(UefiVarsError::Io)?;
    }

    Ok((resp_param, reply))
}

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn read_u16(dev: &mut UefiVars, offset: u64) -> u16 {
        let mut buf = [0u8; 2];
        dev.read(0, offset, &mut buf);
        u16::from_le_bytes(buf)
    }

    fn read_u32(dev: &mut UefiVars, offset: u64) -> u32 {
        let mut buf = [0u8; 4];
        dev.read(0, offset, &mut buf);
        u32::from_le_bytes(buf)
    }

    fn write_u16(dev: &mut UefiVars, offset: u64, val: u16) {
        dev.write(0, offset, &val.to_le_bytes());
    }

    fn write_u32(dev: &mut UefiVars, offset: u64, val: u32) {
        dev.write(0, offset, &val.to_le_bytes());
    }

    fn spawn_mock_helper(
        server_flags: u32,
        handler: impl FnOnce(u32, Vec<u8>) -> (u32, Vec<u8>) + Send + 'static,
    ) -> (OwnedFd, thread::JoinHandle<()>) {
        let (client, mut server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let mut hdr = [0u8; WIRE_HEADER_SIZE];
            server.read_exact(&mut hdr).unwrap();
            assert_eq!(u16::from_le_bytes(hdr[6..8].try_into().unwrap()), MSG_HELLO);
            hdr[8..12].copy_from_slice(&server_flags.to_le_bytes());
            hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
            server.write_all(&hdr).unwrap();

            if server.read_exact(&mut hdr).is_err() {
                return;
            }
            assert_eq!(
                u16::from_le_bytes(hdr[6..8].try_into().unwrap()),
                MSG_MM_COMMUNICATE
            );
            let buf_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
            let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            server.read_exact(&mut payload).unwrap();

            let (sts, reply) = handler(buf_size, payload);
            hdr[8..12].copy_from_slice(&sts.to_le_bytes());
            hdr[12..16].copy_from_slice(&(reply.len() as u32).to_le_bytes());
            server.write_all(&hdr).unwrap();
            if !reply.is_empty() {
                server.write_all(&reply).unwrap();
            }
        });
        (client.into(), handle)
    }

    #[test]
    fn crc32c_matches_edk2_and_standard_vectors() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b"h"), 0xb962_98fc);
        assert_eq!(crc32c(b"longlonglonglonglong"), 0xc50f_869d);
    }

    #[test]
    fn dma_mm_round_trip() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x1000), 0x20000)]).unwrap();
        let (fd, server) = spawn_mock_helper(0, |buf_size, mut payload| {
            assert_eq!(buf_size, 0x1000);
            assert_eq!(payload.len(), MM_HEADER_SIZE + 8);
            payload[MM_HEADER_SIZE..].copy_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
            (u32::from(STS_SUCCESS), payload)
        });

        let mut dev = UefiVars::new(UefiVarsBackend::UnixstreamFd(fd), mem.clone()).unwrap();
        assert_eq!(read_u16(&mut dev, REG_MAGIC), MAGIC_VALUE);
        assert_eq!(read_u32(&mut dev, REG_FLAGS), 0);

        write_u16(&mut dev, REG_CMD_STS, CMD_RESET);
        assert_eq!(read_u16(&mut dev, REG_CMD_STS), STS_SUCCESS);

        write_u32(&mut dev, REG_BUFFER_SIZE, 0x1000);
        assert_eq!(read_u32(&mut dev, REG_BUFFER_SIZE), 0x1000);

        let dma_addr = 0x2000u64;
        write_u32(&mut dev, REG_DMA_BUFFER_ADDR_LO, dma_addr as u32);
        write_u32(&mut dev, REG_DMA_BUFFER_ADDR_HI, (dma_addr >> 32) as u32);

        let mut req = [0u8; MM_HEADER_SIZE + 8];
        req[0..16].copy_from_slice(&[0x11; 16]);
        req[16..24].copy_from_slice(&8u64.to_le_bytes());
        req[24..32].copy_from_slice(&1u64.to_le_bytes());
        mem.write_slice(&req, GuestAddress(dma_addr)).unwrap();

        write_u16(&mut dev, REG_CMD_STS, CMD_DMA_MM);
        assert_eq!(read_u16(&mut dev, REG_CMD_STS), STS_SUCCESS);

        let mut resp = [0u8; MM_HEADER_SIZE + 8];
        mem.read_slice(&mut resp, GuestAddress(dma_addr)).unwrap();
        assert_eq!(
            u64::from_le_bytes(resp[24..32].try_into().unwrap()),
            0xdead_beef_cafe_babe
        );
        server.join().unwrap();
    }

    #[test]
    fn pio_mm_round_trip_and_crc32c() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x1000), 0x1000)]).unwrap();
        let (fd, server) = spawn_mock_helper(FLAG_USE_PIO, |buf_size, mut payload| {
            assert_eq!(buf_size, 64);
            payload[MM_HEADER_SIZE..].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            (u32::from(STS_SUCCESS), payload)
        });

        let mut dev = UefiVars::new(UefiVarsBackend::UnixstreamFd(fd), mem).unwrap();
        assert_eq!(read_u32(&mut dev, REG_FLAGS), FLAG_USE_PIO);
        write_u32(&mut dev, REG_BUFFER_SIZE, 64);
        write_u16(&mut dev, REG_CMD_STS, CMD_PIO_ZERO_OFFSET);
        assert_eq!(read_u16(&mut dev, REG_CMD_STS), STS_SUCCESS);

        let mut req = [0u8; MM_HEADER_SIZE + 4];
        req[0..16].copy_from_slice(&[0x22; 16]);
        req[16..24].copy_from_slice(&4u64.to_le_bytes());
        req[24..28].copy_from_slice(&[1, 2, 3, 4]);
        for chunk in req.chunks_exact(4) {
            dev.write(0, REG_PIO_BUFFER_TRANSFER, chunk);
        }
        assert_eq!(read_u32(&mut dev, REG_PIO_BUFFER_CRC32C), crc32c(&req));

        write_u16(&mut dev, REG_CMD_STS, CMD_PIO_MM);
        assert_eq!(read_u16(&mut dev, REG_CMD_STS), STS_SUCCESS);

        write_u16(&mut dev, REG_CMD_STS, CMD_PIO_ZERO_OFFSET);
        let mut resp = [0u8; MM_HEADER_SIZE + 4];
        for chunk in resp.chunks_exact_mut(4) {
            dev.read(0, REG_PIO_BUFFER_TRANSFER, chunk);
        }
        assert_eq!(read_u32(&mut dev, REG_PIO_BUFFER_CRC32C), crc32c(&resp));
        assert_eq!(&resp[24..28], &[0xaa, 0xbb, 0xcc, 0xdd]);
        server.join().unwrap();
    }

    #[test]
    fn disconnected_helper_returns_err_unknown_without_panicking() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x1000), 0x4000)]).unwrap();
        let (client, mut server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let mut hdr = [0u8; WIRE_HEADER_SIZE];
            server.read_exact(&mut hdr).unwrap();
            hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
            hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
            server.write_all(&hdr).unwrap();
            // Drop server to simulate helper crash.
        });

        let mut dev =
            UefiVars::new(UefiVarsBackend::UnixstreamFd(client.into()), mem.clone()).unwrap();
        handle.join().unwrap();

        write_u32(&mut dev, REG_BUFFER_SIZE, 0x1000);
        write_u32(&mut dev, REG_DMA_BUFFER_ADDR_LO, 0x1000);
        let mut req = [0u8; MM_HEADER_SIZE + 4];
        req[16..24].copy_from_slice(&4u64.to_le_bytes());
        mem.write_slice(&req, GuestAddress(0x1000)).unwrap();

        write_u16(&mut dev, REG_CMD_STS, CMD_DMA_MM);
        assert_eq!(read_u16(&mut dev, REG_CMD_STS), STS_ERR_UNKNOWN);
    }
}
