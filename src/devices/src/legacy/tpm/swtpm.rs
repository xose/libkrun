// Copyright 2026 The libkrun Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::io::{self, IoSlice, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

use super::{TpmBackend, TpmError};

pub const TPM_TIS_BUFFER_MAX: usize = 4096;
pub const TPM_RESP_HDR_SIZE: usize = 10;

const CMD_GET_CAPABILITY: u32 = 0x01;
const CMD_INIT: u32 = 0x02;
const CMD_SHUTDOWN: u32 = 0x03;
const CMD_GET_TPMESTABLISHED: u32 = 0x04;
const CMD_SET_LOCALITY: u32 = 0x05;
const CMD_CANCEL_TPM_CMD: u32 = 0x09;
const CMD_RESET_TPMESTABLISHED: u32 = 0x0b;
const CMD_STOP: u32 = 0x0e;
const CMD_SET_DATAFD: u32 = 0x10;
const CMD_SET_BUFFERSIZE: u32 = 0x11;

const PTM_CAP_INIT: u32 = 1 << 0;
const PTM_CAP_SHUTDOWN: u32 = 1 << 1;
const PTM_CAP_GET_TPMESTABLISHED: u32 = 1 << 2;
const PTM_CAP_SET_LOCALITY: u32 = 1 << 3;
const PTM_CAP_CANCEL_TPM_CMD: u32 = 1 << 5;
const PTM_CAP_RESET_TPMESTABLISHED: u32 = 1 << 7;
const PTM_CAP_STOP: u32 = 1 << 10;
const PTM_CAP_SET_DATAFD: u32 = 1 << 12;
const PTM_CAP_SET_BUFFERSIZE: u32 = 1 << 13;

const REQUIRED_TPM2_CAPS: u32 = PTM_CAP_INIT
    | PTM_CAP_SHUTDOWN
    | PTM_CAP_GET_TPMESTABLISHED
    | PTM_CAP_SET_LOCALITY
    | PTM_CAP_RESET_TPMESTABLISHED
    | PTM_CAP_SET_DATAFD
    | PTM_CAP_STOP
    | PTM_CAP_SET_BUFFERSIZE;

const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_TAG_RSP_COMMAND: u16 = 0x00c4;
const TPM2_CC_SELF_TEST: u32 = 0x0000_0143;
const TPM2_CC_READ_CLOCK: u32 = 0x0000_0181;
const TPM_RC_FAILURE: u32 = 0x0000_0101;

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(30);

pub trait TpmEmulator: Send {
    fn buffer_size(&self) -> usize;
    fn get_established(&mut self) -> bool;
    fn reset_established(&mut self, locty: u8);
    fn cancel_cmd(&mut self);
    fn execute_command(&mut self, locty: u8, req: &[u8], resp: &mut [u8]) -> bool;
    fn shutdown(&mut self);
}

pub struct SwtpmClient {
    ctrl: UnixStream,
    data: UnixStream,
    caps: u32,
    buffer_size: usize,
    cur_locty: Option<u8>,
    established_flag: Option<bool>,
    shutdown_sent: bool,
}

impl SwtpmClient {
    pub fn new(backend: TpmBackend) -> Result<Self, TpmError> {
        let mut ctrl = match backend {
            TpmBackend::UnixstreamPath(path) => {
                UnixStream::connect(&path).map_err(TpmError::Connect)?
            }
            TpmBackend::UnixstreamFd(fd) => UnixStream::from(fd),
        };
        ctrl.set_read_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(TpmError::Io)?;
        ctrl.set_write_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(TpmError::Io)?;

        let mut data = setup_data_fd(&mut ctrl)?;
        data.set_read_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(TpmError::Io)?;
        data.set_write_timeout(Some(SOCKET_IO_TIMEOUT))
            .map_err(TpmError::Io)?;

        probe_tpm2(&mut data)?;

        let caps = probe_caps(&mut ctrl)?;
        if (caps & REQUIRED_TPM2_CAPS) != REQUIRED_TPM2_CAPS {
            return Err(TpmError::Protocol(format!(
                "swtpm missing required TPM 2.0 capabilities: got {caps:#010x}, need {REQUIRED_TPM2_CAPS:#010x}"
            )));
        }

        stop_tpm(&mut ctrl)?;
        let current_size = set_buffer_size(&mut ctrl, 0)?;
        let target_size = current_size.min(TPM_TIS_BUFFER_MAX as u32);
        if target_size < TPM_RESP_HDR_SIZE as u32 {
            return Err(TpmError::Protocol(format!(
                "swtpm reported invalid buffer size {current_size}"
            )));
        }
        if target_size != current_size {
            let actual = set_buffer_size(&mut ctrl, target_size)?;
            if actual != target_size {
                return Err(TpmError::Protocol(format!(
                    "swtpm adjusted buffer size from {target_size} to {actual}"
                )));
            }
        }
        init_tpm(&mut ctrl)?;

        Ok(Self {
            ctrl,
            data,
            caps,
            buffer_size: target_size as usize,
            cur_locty: None,
            established_flag: None,
            shutdown_sent: false,
        })
    }

    fn set_locality(&mut self, locty: u8) -> Result<(), TpmError> {
        if self.cur_locty == Some(locty) {
            return Ok(());
        }
        // struct ptm_loc is a 4-byte union whose request field is a single leading uint8_t.
        let req = [locty, 0, 0, 0];
        let res = ctrl_cmd_res(&mut self.ctrl, CMD_SET_LOCALITY, &req)?;
        if res != 0 {
            return Err(TpmError::Protocol(format!(
                "CMD_SET_LOCALITY({locty}) failed with TPM error {res:#x}"
            )));
        }
        self.cur_locty = Some(locty);
        Ok(())
    }

    fn tx_command(&mut self, req: &[u8], resp: &mut [u8]) -> Result<bool, TpmError> {
        if req.len() < TPM_RESP_HDR_SIZE {
            return Err(TpmError::Protocol(format!(
                "TPM request too short: {} bytes",
                req.len()
            )));
        }
        let is_selftest = u32::from_be_bytes(req[6..10].try_into().unwrap()) == TPM2_CC_SELF_TEST;

        self.data.write_all(req).map_err(TpmError::Io)?;
        self.data
            .read_exact(&mut resp[..TPM_RESP_HDR_SIZE])
            .map_err(TpmError::Io)?;

        let resp_len = u32::from_be_bytes(resp[2..6].try_into().unwrap()) as usize;
        if resp_len < TPM_RESP_HDR_SIZE || resp_len > resp.len() {
            return Err(TpmError::Protocol(format!(
                "invalid TPM response size {resp_len} (max {})",
                resp.len()
            )));
        }
        if resp_len > TPM_RESP_HDR_SIZE {
            self.data
                .read_exact(&mut resp[TPM_RESP_HDR_SIZE..resp_len])
                .map_err(TpmError::Io)?;
        }

        let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
        Ok(is_selftest && rc == 0)
    }
}

impl TpmEmulator for SwtpmClient {
    fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    fn get_established(&mut self) -> bool {
        if let Some(flag) = self.established_flag {
            return flag;
        }
        // struct ptm_est is 8 bytes on the wire (ptm_res u32 + bit u8 + 3 padding bytes).
        let mut resp = [0u8; 8];
        if let Err(e) = ctrl_cmd_fixed(&mut self.ctrl, CMD_GET_TPMESTABLISHED, &[], &mut resp) {
            error!("swtpm: CMD_GET_TPMESTABLISHED failed: {e}");
            return false;
        }
        let res = u32::from_be_bytes(resp[0..4].try_into().unwrap());
        if res != 0 {
            error!("swtpm: CMD_GET_TPMESTABLISHED returned TPM error {res:#x}");
            return false;
        }
        let flag = resp[4] != 0;
        self.established_flag = Some(flag);
        flag
    }

    fn reset_established(&mut self, locty: u8) {
        let req = [locty, 0, 0, 0];
        match ctrl_cmd_res(&mut self.ctrl, CMD_RESET_TPMESTABLISHED, &req) {
            Ok(0) => {
                self.established_flag = None;
            }
            Ok(res) => {
                error!("swtpm: CMD_RESET_TPMESTABLISHED({locty}) returned TPM error {res:#x}");
            }
            Err(e) => {
                error!("swtpm: CMD_RESET_TPMESTABLISHED({locty}) failed: {e}");
            }
        }
    }

    fn cancel_cmd(&mut self) {
        if (self.caps & PTM_CAP_CANCEL_TPM_CMD) == 0 {
            return;
        }
        match ctrl_cmd_res(&mut self.ctrl, CMD_CANCEL_TPM_CMD, &[]) {
            Ok(0) => {}
            Ok(res) => error!("swtpm: CMD_CANCEL_TPM_CMD returned TPM error {res:#x}"),
            Err(e) => error!("swtpm: CMD_CANCEL_TPM_CMD failed: {e}"),
        }
    }

    fn execute_command(&mut self, locty: u8, req: &[u8], resp: &mut [u8]) -> bool {
        if let Err(e) = self.set_locality(locty) {
            error!("swtpm: {e}");
            write_fatal_error_response(resp);
            return false;
        }
        match self.tx_command(req, resp) {
            Ok(selftest_done) => selftest_done,
            Err(e) => {
                error!("swtpm: command execution failed: {e}");
                write_fatal_error_response(resp);
                false
            }
        }
    }

    fn shutdown(&mut self) {
        if self.shutdown_sent {
            return;
        }
        self.shutdown_sent = true;
        match ctrl_cmd_res(&mut self.ctrl, CMD_SHUTDOWN, &[]) {
            Ok(0) => {}
            Ok(res) => error!("swtpm: CMD_SHUTDOWN returned TPM error {res:#x}"),
            Err(e) => error!("swtpm: CMD_SHUTDOWN failed: {e}"),
        }
    }
}

impl Drop for SwtpmClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn write_fatal_error_response(out: &mut [u8]) {
    if out.len() >= TPM_RESP_HDR_SIZE {
        out[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        out[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
        out[6..10].copy_from_slice(&TPM_RC_FAILURE.to_be_bytes());
    }
}

fn setup_data_fd(ctrl: &mut UnixStream) -> Result<UnixStream, TpmError> {
    let (local, remote) = UnixStream::pair().map_err(TpmError::Io)?;
    let cmd = CMD_SET_DATAFD.to_be_bytes();
    let iov = [IoSlice::new(&cmd)];
    let fds = [remote.as_raw_fd()];
    let cmsg = [ControlMessage::ScmRights(&fds)];

    let sent = loop {
        match sendmsg::<()>(ctrl.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None) {
            Ok(n) => break n,
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(TpmError::Io(io::Error::from(e))),
        }
    };
    drop(remote);

    if sent == 0 {
        return Err(TpmError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control socket closed while sending CMD_SET_DATAFD",
        )));
    }
    if sent < cmd.len() {
        ctrl.write_all(&cmd[sent..]).map_err(TpmError::Io)?;
    }

    let mut res_buf = [0u8; 4];
    ctrl.read_exact(&mut res_buf).map_err(TpmError::Io)?;
    let res = u32::from_be_bytes(res_buf);
    if res != 0 {
        return Err(TpmError::Protocol(format!(
            "CMD_SET_DATAFD failed with TPM error {res:#x}"
        )));
    }

    Ok(local)
}

fn probe_tpm2(data: &mut UnixStream) -> Result<(), TpmError> {
    let mut probe_req = [0u8; TPM_RESP_HDR_SIZE];
    probe_req[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
    probe_req[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
    probe_req[6..10].copy_from_slice(&TPM2_CC_READ_CLOCK.to_be_bytes());

    data.write_all(&probe_req).map_err(TpmError::Io)?;

    let mut hdr = [0u8; TPM_RESP_HDR_SIZE];
    data.read_exact(&mut hdr).map_err(TpmError::Io)?;

    let tag = u16::from_be_bytes(hdr[0..2].try_into().unwrap());
    let len = u32::from_be_bytes(hdr[2..6].try_into().unwrap()) as usize;
    if !(TPM_RESP_HDR_SIZE..=1024).contains(&len) {
        return Err(TpmError::Protocol(format!(
            "unexpected TPM probe response length {len}"
        )));
    }
    if len > TPM_RESP_HDR_SIZE {
        let mut rest = vec![0u8; len - TPM_RESP_HDR_SIZE];
        data.read_exact(&mut rest).map_err(TpmError::Io)?;
    }

    if tag == TPM2_ST_NO_SESSIONS {
        Ok(())
    } else if tag == TPM_TAG_RSP_COMMAND {
        Err(TpmError::UnsupportedVersion(
            "TPM 1.2 is not supported; start swtpm with --tpm2".to_string(),
        ))
    } else {
        Err(TpmError::Protocol(format!(
            "unexpected TPM probe response tag {tag:#06x}"
        )))
    }
}

fn probe_caps(ctrl: &mut UnixStream) -> Result<u32, TpmError> {
    let mut tail = [0u8; 4];
    let res = ctrl_cmd_with_tail(ctrl, CMD_GET_CAPABILITY, &[], &mut tail)?;
    if res != 0 {
        return Err(TpmError::Protocol(format!(
            "CMD_GET_CAPABILITY failed with TPM error {res:#x}"
        )));
    }
    Ok(u32::from_be_bytes(tail))
}

fn stop_tpm(ctrl: &mut UnixStream) -> Result<(), TpmError> {
    let res = ctrl_cmd_res(ctrl, CMD_STOP, &[])?;
    if res != 0 {
        return Err(TpmError::Protocol(format!(
            "CMD_STOP failed with TPM error {res:#x}"
        )));
    }
    Ok(())
}

fn set_buffer_size(ctrl: &mut UnixStream, wanted: u32) -> Result<u32, TpmError> {
    let mut tail = [0u8; 12];
    let res = ctrl_cmd_with_tail(ctrl, CMD_SET_BUFFERSIZE, &wanted.to_be_bytes(), &mut tail)?;
    if res != 0 {
        return Err(TpmError::Protocol(format!(
            "CMD_SET_BUFFERSIZE({wanted}) failed with TPM error {res:#x}"
        )));
    }
    Ok(u32::from_be_bytes(tail[0..4].try_into().unwrap()))
}

fn init_tpm(ctrl: &mut UnixStream) -> Result<(), TpmError> {
    let res = ctrl_cmd_res(ctrl, CMD_INIT, &0u32.to_be_bytes())?;
    if res != 0 {
        return Err(TpmError::Protocol(format!(
            "CMD_INIT failed with TPM error {res:#x}"
        )));
    }
    Ok(())
}

fn write_ctrl_req(ctrl: &mut UnixStream, cmd: u32, payload: &[u8]) -> Result<(), TpmError> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&cmd.to_be_bytes());
    buf.extend_from_slice(payload);
    ctrl.write_all(&buf).map_err(TpmError::Io)
}

fn ctrl_cmd_res(ctrl: &mut UnixStream, cmd: u32, payload: &[u8]) -> Result<u32, TpmError> {
    write_ctrl_req(ctrl, cmd, payload)?;
    let mut res_buf = [0u8; 4];
    ctrl.read_exact(&mut res_buf).map_err(TpmError::Io)?;
    Ok(u32::from_be_bytes(res_buf))
}

fn ctrl_cmd_with_tail(
    ctrl: &mut UnixStream,
    cmd: u32,
    payload: &[u8],
    tail: &mut [u8],
) -> Result<u32, TpmError> {
    let res = ctrl_cmd_res(ctrl, cmd, payload)?;
    if res == 0 && !tail.is_empty() {
        ctrl.read_exact(tail).map_err(TpmError::Io)?;
    }
    Ok(res)
}

fn ctrl_cmd_fixed(
    ctrl: &mut UnixStream,
    cmd: u32,
    payload: &[u8],
    resp: &mut [u8],
) -> Result<(), TpmError> {
    write_ctrl_req(ctrl, cmd, payload)?;
    ctrl.read_exact(resp).map_err(TpmError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::IoSliceMut;
    use std::net::Shutdown;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    use nix::cmsg_space;
    use nix::sys::socket::{ControlMessageOwned, recvmsg};

    struct MockConfig {
        probe_tag: u16,
        caps: u32,
        initial_buffer_size: u32,
        established: bool,
    }

    impl Default for MockConfig {
        fn default() -> Self {
            Self {
                probe_tag: TPM2_ST_NO_SESSIONS,
                caps: REQUIRED_TPM2_CAPS | PTM_CAP_CANCEL_TPM_CMD,
                initial_buffer_size: 4096,
                established: false,
            }
        }
    }

    fn recv_data_fd(ctrl: &UnixStream) -> (u32, UnixStream) {
        let mut cmd_buf = [0u8; 4];
        let mut iov = [IoSliceMut::new(&mut cmd_buf)];
        let mut cmsg_buf = cmsg_space!([RawFd; 1]);
        let msg = recvmsg::<()>(
            ctrl.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::empty(),
        )
        .unwrap();
        assert_eq!(msg.bytes, 4);
        let mut received_fd = None;
        for cmsg in msg.cmsgs().unwrap() {
            if let ControlMessageOwned::ScmRights(fds) = cmsg {
                received_fd = Some(fds[0]);
            }
        }
        let fd = received_fd.expect("missing SCM_RIGHTS fd");
        let stream = unsafe { UnixStream::from(OwnedFd::from_raw_fd(fd)) };
        (u32::from_be_bytes(cmd_buf), stream)
    }

    fn spawn_mock_swtpm(
        cfg: MockConfig,
    ) -> (
        OwnedFd,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let (client, mut ctrl) = UnixStream::pair().unwrap();
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let reset_est_seen = Arc::new(AtomicBool::new(false));
        let shutdown_count_c = shutdown_count.clone();
        let reset_est_seen_c = reset_est_seen.clone();

        let handle = thread::spawn(move || {
            let (cmd, mut data) = recv_data_fd(&ctrl);
            assert_eq!(cmd, CMD_SET_DATAFD);
            ctrl.write_all(&0u32.to_be_bytes()).unwrap();

            // Handle TPM version probe on data channel before control loop.
            let mut probe = [0u8; TPM_RESP_HDR_SIZE];
            if data.read_exact(&mut probe).is_err() {
                return;
            }
            let mut probe_resp = [0u8; TPM_RESP_HDR_SIZE];
            probe_resp[0..2].copy_from_slice(&cfg.probe_tag.to_be_bytes());
            probe_resp[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
            probe_resp[6..10].copy_from_slice(&0x100u32.to_be_bytes());
            data.write_all(&probe_resp).unwrap();

            // Serve data commands on a dedicated thread so ctrl commands can interleave.
            let data_thread = thread::spawn(move || {
                let mut hdr = [0u8; TPM_RESP_HDR_SIZE];
                while data.read_exact(&mut hdr).is_ok() {
                    let len = u32::from_be_bytes(hdr[2..6].try_into().unwrap()) as usize;
                    let cc = u32::from_be_bytes(hdr[6..10].try_into().unwrap());
                    let mut body = vec![0u8; len.saturating_sub(TPM_RESP_HDR_SIZE)];
                    if !body.is_empty() && data.read_exact(&mut body).is_err() {
                        break;
                    }
                    let mut out = [0u8; TPM_RESP_HDR_SIZE];
                    out[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
                    out[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
                    let rc = if cc == TPM2_CC_SELF_TEST { 0u32 } else { 0u32 };
                    out[6..10].copy_from_slice(&rc.to_be_bytes());
                    if data.write_all(&out).is_err() {
                        break;
                    }
                }
            });

            let mut cur_buf_size = cfg.initial_buffer_size;
            let mut established = cfg.established;
            let mut cmd_buf = [0u8; 4];
            while ctrl.read_exact(&mut cmd_buf).is_ok() {
                match u32::from_be_bytes(cmd_buf) {
                    CMD_GET_CAPABILITY => {
                        let mut resp = [0u8; 8];
                        resp[4..8].copy_from_slice(&cfg.caps.to_be_bytes());
                        ctrl.write_all(&resp).unwrap();
                    }
                    CMD_STOP => {
                        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
                    }
                    CMD_SET_BUFFERSIZE => {
                        let mut arg = [0u8; 4];
                        ctrl.read_exact(&mut arg).unwrap();
                        let wanted = u32::from_be_bytes(arg);
                        if wanted != 0 {
                            cur_buf_size = wanted;
                        }
                        let mut resp = [0u8; 16];
                        resp[4..8].copy_from_slice(&cur_buf_size.to_be_bytes());
                        resp[8..12].copy_from_slice(&1024u32.to_be_bytes());
                        resp[12..16].copy_from_slice(&4096u32.to_be_bytes());
                        ctrl.write_all(&resp).unwrap();
                    }
                    CMD_INIT => {
                        let mut arg = [0u8; 4];
                        ctrl.read_exact(&mut arg).unwrap();
                        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
                    }
                    CMD_SET_LOCALITY => {
                        let mut arg = [0u8; 4];
                        ctrl.read_exact(&mut arg).unwrap();
                        assert_eq!(&arg[1..4], &[0, 0, 0]);
                        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
                    }
                    CMD_GET_TPMESTABLISHED => {
                        let mut resp = [0u8; 8];
                        resp[4] = u8::from(established);
                        ctrl.write_all(&resp).unwrap();
                    }
                    CMD_RESET_TPMESTABLISHED => {
                        let mut arg = [0u8; 4];
                        ctrl.read_exact(&mut arg).unwrap();
                        assert!(arg[0] == 3 || arg[0] == 4);
                        established = false;
                        reset_est_seen_c.store(true, Ordering::SeqCst);
                        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
                    }
                    CMD_SHUTDOWN => {
                        shutdown_count_c.fetch_add(1, Ordering::SeqCst);
                        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
                    }
                    other => panic!("unexpected swtpm control cmd {other:#x}"),
                }
            }
            let _ = data_thread.join();
        });

        (client.into(), shutdown_count, reset_est_seen, handle)
    }

    #[test]
    fn handshake_commands_and_idempotent_shutdown() {
        let (fd, shutdown_count, reset_est_seen, server) = spawn_mock_swtpm(MockConfig {
            initial_buffer_size: 8192,
            established: true,
            ..Default::default()
        });

        let mut client = SwtpmClient::new(TpmBackend::UnixstreamFd(fd)).unwrap();
        assert_eq!(client.buffer_size(), TPM_TIS_BUFFER_MAX);
        assert!(client.get_established());
        client.reset_established(3);
        assert!(reset_est_seen.load(Ordering::SeqCst));
        assert!(!client.get_established());

        let mut req = [0u8; TPM_RESP_HDR_SIZE];
        req[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        req[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
        req[6..10].copy_from_slice(&TPM2_CC_SELF_TEST.to_be_bytes());

        let mut resp = [0u8; TPM_TIS_BUFFER_MAX];
        assert!(client.execute_command(0, &req, &mut resp));
        assert_eq!(
            u16::from_be_bytes(resp[0..2].try_into().unwrap()),
            TPM2_ST_NO_SESSIONS
        );
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);

        client.shutdown();
        drop(client);
        server.join().unwrap();
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_tpm12_backend() {
        let (fd, _, _, server) = spawn_mock_swtpm(MockConfig {
            probe_tag: TPM_TAG_RSP_COMMAND,
            ..Default::default()
        });
        let err = SwtpmClient::new(TpmBackend::UnixstreamFd(fd))
            .err()
            .expect("TPM 1.2 must be rejected");
        assert!(matches!(err, TpmError::UnsupportedVersion(_)));
        server.join().unwrap();
    }

    #[test]
    fn rejects_missing_capabilities() {
        let (fd, _, _, server) = spawn_mock_swtpm(MockConfig {
            caps: PTM_CAP_INIT,
            ..Default::default()
        });
        let err = SwtpmClient::new(TpmBackend::UnixstreamFd(fd))
            .err()
            .expect("missing capabilities must be rejected");
        assert!(matches!(err, TpmError::Protocol(_)));
        server.join().unwrap();
    }

    #[test]
    fn disconnected_swtpm_returns_fatal_tpm_error_without_panicking() {
        let (fd, _, _, server) = spawn_mock_swtpm(MockConfig::default());
        let mut client = SwtpmClient::new(TpmBackend::UnixstreamFd(fd)).unwrap();

        // Force-close our data socket's peer by sending shutdown and dropping server.
        let _ = client.ctrl.shutdown(Shutdown::Both);
        let _ = client.data.shutdown(Shutdown::Both);
        server.join().unwrap();

        let mut req = [0u8; TPM_RESP_HDR_SIZE];
        req[0..2].copy_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        req[2..6].copy_from_slice(&(TPM_RESP_HDR_SIZE as u32).to_be_bytes());
        req[6..10].copy_from_slice(&TPM2_CC_READ_CLOCK.to_be_bytes());

        let mut resp = [0u8; TPM_TIS_BUFFER_MAX];
        assert!(!client.execute_command(0, &req, &mut resp));
        assert_eq!(
            u16::from_be_bytes(resp[0..2].try_into().unwrap()),
            TPM2_ST_NO_SESSIONS
        );
        assert_eq!(
            u32::from_be_bytes(resp[2..6].try_into().unwrap()),
            TPM_RESP_HDR_SIZE as u32
        );
        assert_eq!(
            u32::from_be_bytes(resp[6..10].try_into().unwrap()),
            TPM_RC_FAILURE
        );
    }
}
