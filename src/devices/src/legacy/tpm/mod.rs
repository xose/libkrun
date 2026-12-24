// Copyright 2026 The libkrun Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

mod swtpm;
mod tis;

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

pub use self::tis::{TPM_TIS_MMIO_SIZE, TpmTis};

#[derive(Debug)]
pub enum TpmError {
    Connect(io::Error),
    Io(io::Error),
    Protocol(String),
    UnsupportedVersion(String),
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TpmError::Connect(e) => write!(f, "failed to connect to swtpm control socket: {e}"),
            TpmError::Io(e) => write!(f, "swtpm socket I/O error: {e}"),
            TpmError::Protocol(msg) => write!(f, "swtpm protocol error: {msg}"),
            TpmError::UnsupportedVersion(msg) => write!(f, "unsupported TPM version: {msg}"),
        }
    }
}

impl std::error::Error for TpmError {}

pub enum TpmBackend {
    UnixstreamPath(PathBuf),
    UnixstreamFd(OwnedFd),
}
