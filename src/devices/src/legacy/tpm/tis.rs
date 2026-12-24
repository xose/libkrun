// Copyright 2026 The libkrun Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::BusDevice;
use crate::virtio::VmmExitObserver;

use super::swtpm::{
    SwtpmClient, TPM_RESP_HDR_SIZE, TPM_TIS_BUFFER_MAX, TpmEmulator, write_fatal_error_response,
};
use super::{TpmBackend, TpmError};

const TPM_TIS_NUM_LOCALITIES: usize = 5;
const TPM_TIS_LOCALITY_SHIFT: u64 = 12;
const TPM_TIS_NO_LOCALITY: u8 = 0xff;

pub const TPM_TIS_MMIO_SIZE: u64 = (TPM_TIS_NUM_LOCALITIES as u64) << TPM_TIS_LOCALITY_SHIFT;

const REG_ACCESS: u16 = 0x00;
const REG_INT_ENABLE: u16 = 0x08;
const REG_INT_VECTOR: u16 = 0x0c;
const REG_INT_STATUS: u16 = 0x10;
const REG_INTF_CAPABILITY: u16 = 0x14;
const REG_STS: u16 = 0x18;
const REG_DATA_FIFO: u16 = 0x24;
const REG_INTERFACE_ID: u16 = 0x30;
const REG_DATA_XFIFO: u16 = 0x80;
const REG_DATA_XFIFO_END: u16 = 0xbc;
const REG_DID_VID: u16 = 0xf00;
const REG_RID: u16 = 0xf04;

const STS_TPM_FAMILY_MASK: u32 = 0x3 << 26;
const STS_TPM_FAMILY2_0: u32 = 1 << 26;
const STS_RESET_ESTABLISHMENT_BIT: u32 = 1 << 25;
const STS_COMMAND_CANCEL: u32 = 1 << 24;
const STS_VALID: u32 = 1 << 7;
const STS_COMMAND_READY: u32 = 1 << 6;
const STS_TPM_GO: u32 = 1 << 5;
const STS_DATA_AVAILABLE: u32 = 1 << 4;
const STS_EXPECT: u32 = 1 << 3;
const STS_SELFTEST_DONE: u32 = 1 << 2;
const STS_RESPONSE_RETRY: u32 = 1 << 1;

const BURST_COUNT_SHIFT: u32 = 8;

const ACCESS_TPM_REG_VALID_STS: u8 = 1 << 7;
const ACCESS_ACTIVE_LOCALITY: u8 = 1 << 5;
const ACCESS_BEEN_SEIZED: u8 = 1 << 4;
const ACCESS_SEIZE: u8 = 1 << 3;
const ACCESS_PENDING_REQUEST: u8 = 1 << 2;
const ACCESS_REQUEST_USE: u8 = 1 << 1;
const ACCESS_TPM_ESTABLISHMENT: u8 = 1 << 0;

const INT_ENABLED: u32 = 1 << 31;
const INT_DATA_AVAILABLE: u32 = 1 << 0;
const INT_STS_VALID: u32 = 1 << 1;
const INT_LOCALITY_CHANGED: u32 = 1 << 2;
const INT_COMMAND_READY: u32 = 1 << 7;
const INT_POLARITY_MASK: u32 = 3 << 3;
const INT_POLARITY_LOW_LEVEL: u32 = 1 << 3;

const INTERRUPTS_SUPPORTED: u32 =
    INT_LOCALITY_CHANGED | INT_DATA_AVAILABLE | INT_STS_VALID | INT_COMMAND_READY;

const CAP_INTERFACE_VERSION1_3_FOR_TPM2_0: u32 = 3 << 28;
const CAP_DATA_TRANSFER_64B: u32 = 3 << 9;
const CAP_BURST_COUNT_DYNAMIC: u32 = 0 << 8;
const CAP_INTERRUPT_LOW_LEVEL: u32 = 1 << 4;
const CAPABILITIES_SUPPORTED2_0: u32 = CAP_INTERRUPT_LOW_LEVEL
    | CAP_BURST_COUNT_DYNAMIC
    | CAP_DATA_TRANSFER_64B
    | CAP_INTERFACE_VERSION1_3_FOR_TPM2_0
    | INTERRUPTS_SUPPORTED;

const IFACE_ID_INTERFACE_FIFO: u32 = 0x0;
const IFACE_ID_INTERFACE_VER_FIFO: u32 = 0 << 4;
const IFACE_ID_CAP_5_LOCALITIES: u32 = 1 << 8;
const IFACE_ID_CAP_TIS_SUPPORTED: u32 = 1 << 13;
const IFACE_ID_INT_SEL_LOCK: u32 = 1 << 19;
const IFACE_ID_SUPPORTED_FLAGS2_0: u32 = IFACE_ID_INTERFACE_FIFO
    | IFACE_ID_INTERFACE_VER_FIFO
    | IFACE_ID_CAP_5_LOCALITIES
    | IFACE_ID_CAP_TIS_SUPPORTED;

const TPM_TIS_TPM_DID: u32 = 0x0001;
const TPM_TIS_TPM_VID: u32 = 0x1014;
const TPM_TIS_TPM_RID: u32 = 0x0001;
const TPM_TIS_NO_DATA_BYTE: u8 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TisState {
    Idle,
    Ready,
    Completion,
    Execution,
    Reception,
}

#[derive(Clone, Copy)]
struct Locality {
    state: TisState,
    access: u8,
    sts: u32,
    iface_id: u32,
    inte: u32,
    ints: u32,
}

impl Locality {
    fn new() -> Self {
        Self {
            state: TisState::Idle,
            access: ACCESS_TPM_REG_VALID_STS,
            sts: STS_TPM_FAMILY2_0,
            iface_id: IFACE_ID_SUPPORTED_FLAGS2_0,
            inte: INT_POLARITY_LOW_LEVEL,
            ints: 0,
        }
    }

    fn set_sts(&mut self, flags: u32) {
        self.sts &= STS_SELFTEST_DONE | STS_TPM_FAMILY_MASK;
        self.sts |= flags;
    }
}

pub struct TpmTis {
    backend: Box<dyn TpmEmulator>,
    be_buffer_size: usize,
    buffer: [u8; TPM_TIS_BUFFER_MAX],
    rw_offset: usize,
    active_locty: u8,
    aborting_locty: u8,
    next_locty: u8,
    loc: [Locality; TPM_TIS_NUM_LOCALITIES],
}

impl TpmTis {
    pub fn new(backend: TpmBackend) -> Result<Self, TpmError> {
        let client = SwtpmClient::new(backend)?;
        Ok(Self::from_emulator(Box::new(client)))
    }

    fn from_emulator(backend: Box<dyn TpmEmulator>) -> Self {
        let be_buffer_size = backend.buffer_size().min(TPM_TIS_BUFFER_MAX);
        Self {
            backend,
            be_buffer_size,
            buffer: [0u8; TPM_TIS_BUFFER_MAX],
            rw_offset: 0,
            active_locty: TPM_TIS_NO_LOCALITY,
            aborting_locty: TPM_TIS_NO_LOCALITY,
            next_locty: TPM_TIS_NO_LOCALITY,
            loc: [Locality::new(); TPM_TIS_NUM_LOCALITIES],
        }
    }

    fn is_valid_locty(locty: u8) -> bool {
        (locty as usize) < TPM_TIS_NUM_LOCALITIES
    }

    fn locality_from_offset(offset: u64) -> Option<usize> {
        let locty = ((offset >> TPM_TIS_LOCALITY_SHIFT) & 0x7) as usize;
        (locty < TPM_TIS_NUM_LOCALITIES).then_some(locty)
    }

    fn cmd_size(&self) -> usize {
        u32::from_be_bytes(self.buffer[2..6].try_into().unwrap()) as usize
    }

    fn check_request_use_except(&self, locty: usize) -> bool {
        self.loc
            .iter()
            .enumerate()
            .any(|(i, l)| i != locty && (l.access & ACCESS_REQUEST_USE) != 0)
    }

    fn record_irq(&mut self, locty: u8, irqmask: u32) {
        if !Self::is_valid_locty(locty) {
            return;
        }
        let l = &mut self.loc[locty as usize];
        if (l.inte & INT_ENABLED) != 0 && (l.inte & irqmask) != 0 {
            l.ints |= irqmask;
        }
    }

    fn set_active_locality(&mut self, new_active: u8) {
        let changed = self.active_locty != new_active;

        if changed && Self::is_valid_locty(self.active_locty) {
            let old = self.active_locty as usize;
            let is_seize = Self::is_valid_locty(new_active)
                && (self.loc[new_active as usize].access & ACCESS_SEIZE) != 0;

            if is_seize {
                self.loc[old].access &= !ACCESS_ACTIVE_LOCALITY;
                self.loc[old].access |= ACCESS_BEEN_SEIZED;
            } else {
                self.loc[old].access &= !(ACCESS_ACTIVE_LOCALITY | ACCESS_REQUEST_USE);
            }
        }

        self.active_locty = new_active;

        if Self::is_valid_locty(new_active) {
            let new = &mut self.loc[new_active as usize];
            new.access |= ACCESS_ACTIVE_LOCALITY;
            new.access &= !(ACCESS_REQUEST_USE | ACCESS_SEIZE);
        }

        if changed {
            self.record_irq(self.active_locty, INT_LOCALITY_CHANGED);
        }
    }

    fn abort(&mut self) {
        self.rw_offset = 0;

        if self.aborting_locty == self.next_locty && Self::is_valid_locty(self.aborting_locty) {
            let locty = self.aborting_locty as usize;
            self.loc[locty].state = TisState::Ready;
            self.loc[locty].set_sts(STS_COMMAND_READY);
            self.record_irq(self.aborting_locty, INT_COMMAND_READY);
        }

        let next = self.next_locty;
        self.set_active_locality(next);
        self.next_locty = TPM_TIS_NO_LOCALITY;
        self.aborting_locty = TPM_TIS_NO_LOCALITY;
    }

    fn prep_abort(&mut self, locty: u8, new_locty: u8) {
        self.aborting_locty = locty;
        self.next_locty = new_locty;

        if self.loc.iter().any(|l| l.state == TisState::Execution) {
            self.backend.cancel_cmd();
            return;
        }

        self.abort();
    }

    fn execute_tpm_command(&mut self, locty: usize) {
        self.loc[locty].state = TisState::Execution;

        let req = self.buffer[..self.rw_offset].to_vec();
        let resp = &mut self.buffer[..self.be_buffer_size];
        let selftest_done = self.backend.execute_command(locty as u8, &req, resp);

        if selftest_done {
            for l in &mut self.loc {
                l.sts |= STS_SELFTEST_DONE;
            }
        }

        if self.cmd_size() < TPM_RESP_HDR_SIZE || self.cmd_size() > self.be_buffer_size {
            write_fatal_error_response(&mut self.buffer[..self.be_buffer_size]);
        }

        self.loc[locty].set_sts(STS_VALID | STS_DATA_AVAILABLE);
        self.loc[locty].state = TisState::Completion;
        self.rw_offset = 0;

        if Self::is_valid_locty(self.next_locty) {
            self.abort();
        }

        self.record_irq(locty as u8, INT_DATA_AVAILABLE | INT_STS_VALID);
    }

    fn data_read(&mut self, locty: usize) -> u8 {
        if (self.loc[locty].sts & STS_DATA_AVAILABLE) == 0 {
            return TPM_TIS_NO_DATA_BYTE;
        }
        let len = self.cmd_size().min(self.be_buffer_size);
        let ret = if self.rw_offset < len {
            let b = self.buffer[self.rw_offset];
            self.rw_offset += 1;
            b
        } else {
            TPM_TIS_NO_DATA_BYTE
        };
        if self.rw_offset >= len {
            self.loc[locty].set_sts(STS_VALID);
            self.record_irq(locty as u8, INT_STS_VALID);
        }
        ret
    }

    fn handle_access_write(&mut self, locty: usize, mut val: u8) {
        if (val & ACCESS_SEIZE) != 0 {
            val &= !(ACCESS_REQUEST_USE | ACCESS_ACTIVE_LOCALITY);
        }

        let mut active_locty = self.active_locty;
        let mut set_new_locty = true;

        if (val & ACCESS_ACTIVE_LOCALITY) != 0 {
            if self.active_locty == locty as u8 {
                let new_locty = (0..TPM_TIS_NUM_LOCALITIES)
                    .rev()
                    .find(|&c| (self.loc[c].access & ACCESS_REQUEST_USE) != 0)
                    .map_or(TPM_TIS_NO_LOCALITY, |c| c as u8);

                if Self::is_valid_locty(new_locty) {
                    set_new_locty = false;
                    self.prep_abort(locty as u8, new_locty);
                } else {
                    active_locty = TPM_TIS_NO_LOCALITY;
                }
            } else {
                self.loc[locty].access &= !ACCESS_REQUEST_USE;
            }
        }

        if (val & ACCESS_BEEN_SEIZED) != 0 {
            self.loc[locty].access &= !ACCESS_BEEN_SEIZED;
        }

        if (val & ACCESS_SEIZE) != 0 {
            let can_seize = !Self::is_valid_locty(self.active_locty)
                || (locty as u8) > self.active_locty;
            let already_seizing = (self.loc[locty].access & ACCESS_SEIZE) != 0;
            let higher_seize = ((locty + 1)..TPM_TIS_NUM_LOCALITIES)
                .any(|l| (self.loc[l].access & ACCESS_SEIZE) != 0);

            if can_seize && !already_seizing && !higher_seize {
                for l in 0..locty {
                    self.loc[l].access &= !ACCESS_SEIZE;
                }
                self.loc[locty].access |= ACCESS_SEIZE;
                set_new_locty = false;
                let prev = self.active_locty;
                self.prep_abort(prev, locty as u8);
            }
        }

        if (val & ACCESS_REQUEST_USE) != 0 && self.active_locty != locty as u8 {
            if Self::is_valid_locty(self.active_locty) {
                self.loc[locty].access |= ACCESS_REQUEST_USE;
            } else {
                active_locty = locty as u8;
            }
        }

        if set_new_locty {
            self.set_active_locality(active_locty);
        }
    }

    fn handle_sts_write(&mut self, locty: usize, val: u32) {
        if self.active_locty != locty as u8 {
            return;
        }

        if (val & STS_COMMAND_CANCEL) != 0 && self.loc[locty].state == TisState::Execution {
            self.backend.cancel_cmd();
        }

        if (val & STS_RESET_ESTABLISHMENT_BIT) != 0 && (locty == 3 || locty == 4) {
            self.backend.reset_established(locty as u8);
        }

        match val & (STS_COMMAND_READY | STS_TPM_GO | STS_RESPONSE_RETRY) {
            STS_COMMAND_READY => match self.loc[locty].state {
                TisState::Ready => {
                    self.rw_offset = 0;
                }
                TisState::Idle => {
                    self.loc[locty].set_sts(STS_COMMAND_READY);
                    self.loc[locty].state = TisState::Ready;
                    self.record_irq(locty as u8, INT_COMMAND_READY);
                }
                TisState::Execution | TisState::Reception => {
                    self.prep_abort(locty as u8, locty as u8);
                }
                TisState::Completion => {
                    self.rw_offset = 0;
                    self.loc[locty].state = TisState::Ready;
                    if (self.loc[locty].sts & STS_COMMAND_READY) == 0 {
                        self.loc[locty].set_sts(STS_COMMAND_READY);
                        self.record_irq(locty as u8, INT_COMMAND_READY);
                    }
                    self.loc[locty].sts &= !STS_DATA_AVAILABLE;
                }
            },
            STS_TPM_GO => {
                if self.loc[locty].state == TisState::Reception
                    && (self.loc[locty].sts & STS_EXPECT) == 0
                {
                    self.execute_tpm_command(locty);
                }
            }
            STS_RESPONSE_RETRY => {
                if self.loc[locty].state == TisState::Completion {
                    self.rw_offset = 0;
                    self.loc[locty].set_sts(STS_VALID | STS_DATA_AVAILABLE);
                }
            }
            _ => {}
        }
    }

    fn handle_fifo_write(&mut self, locty: usize, offset: u64, data: &[u8]) {
        if self.active_locty != locty as u8 {
            return;
        }
        match self.loc[locty].state {
            TisState::Idle | TisState::Execution | TisState::Completion => return,
            TisState::Ready => {
                self.loc[locty].state = TisState::Reception;
                self.loc[locty].set_sts(STS_EXPECT | STS_VALID);
            }
            TisState::Reception => {}
        }

        let max_bytes = (4 - (offset & 0x3)) as usize;
        let count = data.len().min(max_bytes);
        for &byte in &data[..count] {
            if (self.loc[locty].sts & STS_EXPECT) == 0 {
                break;
            }
            if self.rw_offset < self.be_buffer_size {
                self.buffer[self.rw_offset] = byte;
                self.rw_offset += 1;
            } else {
                self.loc[locty].set_sts(STS_VALID);
            }
        }

        if self.rw_offset > 5 && (self.loc[locty].sts & STS_EXPECT) != 0 {
            let need_irq = (self.loc[locty].sts & STS_VALID) == 0;
            if self.cmd_size() > self.rw_offset {
                self.loc[locty].set_sts(STS_EXPECT | STS_VALID);
            } else {
                self.loc[locty].set_sts(STS_VALID);
            }
            if need_irq {
                self.record_irq(locty as u8, INT_STS_VALID);
            }
        }
    }
}

impl VmmExitObserver for TpmTis {
    fn on_vmm_exit(&mut self) {
        self.backend.shutdown();
    }
}

impl BusDevice for TpmTis {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        let Some(locty) = Self::locality_from_offset(offset) else {
            data.fill(0xff);
            return;
        };

        let reg = (offset & 0xffc) as u16;
        let shift = ((offset & 0x3) * 8) as u32;

        if reg == REG_DATA_FIFO || (REG_DATA_XFIFO..=REG_DATA_XFIFO_END).contains(&reg) {
            if self.active_locty != locty as u8 {
                data.fill(0xff);
                return;
            }
            let max_bytes = (4 - (offset & 0x3)) as usize;
            let count = data.len().min(max_bytes);
            for slot in &mut data[..count] {
                *slot = match self.loc[locty].state {
                    TisState::Completion => self.data_read(locty),
                    _ => TPM_TIS_NO_DATA_BYTE,
                };
            }
            if data.len() > count {
                data[count..].fill(0);
            }
            return;
        }

        let val: u32 = match reg {
            REG_ACCESS => {
                let mut v = u32::from(self.loc[locty].access & !ACCESS_SEIZE);
                if self.check_request_use_except(locty) {
                    v |= u32::from(ACCESS_PENDING_REQUEST);
                }
                if !self.backend.get_established() {
                    v |= u32::from(ACCESS_TPM_ESTABLISHMENT);
                }
                v
            }
            REG_INT_ENABLE => self.loc[locty].inte,
            REG_INT_VECTOR => 0,
            REG_INT_STATUS => self.loc[locty].ints,
            REG_INTF_CAPABILITY => CAPABILITIES_SUPPORTED2_0,
            REG_STS => {
                if self.active_locty == locty as u8 {
                    if (self.loc[locty].sts & STS_DATA_AVAILABLE) != 0 {
                        let len = self.cmd_size().min(self.be_buffer_size);
                        let avail = len.saturating_sub(self.rw_offset) as u32;
                        (avail << BURST_COUNT_SHIFT) | self.loc[locty].sts
                    } else {
                        let mut avail = self.be_buffer_size.saturating_sub(self.rw_offset) as u32;
                        // Avoid returning 0x00 on a 1-byte BurstCount read when avail is a multiple of 0x100.
                        if data.len() == 1 && avail > 0xff {
                            avail = 0xff;
                        }
                        (avail << BURST_COUNT_SHIFT) | self.loc[locty].sts
                    }
                } else {
                    u32::MAX
                }
            }
            REG_INTERFACE_ID => self.loc[locty].iface_id,
            REG_DID_VID => (TPM_TIS_TPM_DID << 16) | TPM_TIS_TPM_VID,
            REG_RID => TPM_TIS_TPM_RID,
            _ => u32::MAX,
        };

        let shifted = val.checked_shr(shift).unwrap_or(0);
        let bytes = shifted.to_le_bytes();
        let copy_len = data.len().min(bytes.len());
        data[..copy_len].copy_from_slice(&bytes[..copy_len]);
        if data.len() > copy_len {
            data[copy_len..].fill(0);
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        let Some(locty) = Self::locality_from_offset(offset) else {
            return;
        };
        if locty == 4 {
            return;
        }

        let reg = (offset & 0xffc) as u16;
        if reg == REG_DATA_FIFO || (REG_DATA_XFIFO..=REG_DATA_XFIFO_END).contains(&reg) {
            self.handle_fifo_write(locty, offset, data);
            return;
        }

        let shift = ((offset & 0x3) * 8) as u32;
        let size = data.len().min(4);
        let mut raw = [0u8; 4];
        raw[..size].copy_from_slice(&data[..size]);
        let size_mask = match size {
            0 => return,
            1 => 0xffu32,
            2 => 0xffffu32,
            3 => 0x00ff_ffffu32,
            _ => u32::MAX,
        };
        let val = (u32::from_le_bytes(raw) & size_mask).wrapping_shl(shift);
        let keep_mask = !(size_mask.wrapping_shl(shift));

        match reg {
            REG_ACCESS => {
                self.handle_access_write(locty, val as u8);
            }
            REG_INT_ENABLE => {
                self.loc[locty].inte &= keep_mask;
                self.loc[locty].inte |=
                    val & (INT_ENABLED | INT_POLARITY_MASK | INTERRUPTS_SUPPORTED);
            }
            REG_INT_VECTOR => {}
            REG_INT_STATUS => {
                self.loc[locty].ints &= !(val & INTERRUPTS_SUPPORTED);
            }
            REG_STS => {
                self.handle_sts_write(locty, val);
            }
            REG_INTERFACE_ID => {
                if (val & IFACE_ID_INT_SEL_LOCK) != 0 {
                    for l in &mut self.loc {
                        l.iface_id |= IFACE_ID_INT_SEL_LOCK;
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    struct MockEmulator {
        established: bool,
        shutdown_called: bool,
        last_locty: Option<u8>,
        handler: Box<dyn FnMut(u8, &[u8], &mut [u8]) -> bool + Send>,
    }

    impl MockEmulator {
        fn new(handler: impl FnMut(u8, &[u8], &mut [u8]) -> bool + Send + 'static) -> Self {
            Self {
                established: false,
                shutdown_called: false,
                last_locty: None,
                handler: Box::new(handler),
            }
        }
    }

    impl TpmEmulator for MockEmulator {
        fn buffer_size(&self) -> usize {
            TPM_TIS_BUFFER_MAX
        }
        fn get_established(&mut self) -> bool {
            self.established
        }
        fn reset_established(&mut self, _locty: u8) {
            self.established = false;
        }
        fn cancel_cmd(&mut self) {}
        fn execute_command(&mut self, locty: u8, req: &[u8], resp: &mut [u8]) -> bool {
            self.last_locty = Some(locty);
            (self.handler)(locty, req, resp)
        }
        fn shutdown(&mut self) {
            self.shutdown_called = true;
        }
    }

    fn read_u8(dev: &mut TpmTis, offset: u64) -> u8 {
        let mut buf = [0u8; 1];
        dev.read(0, offset, &mut buf);
        buf[0]
    }

    fn read_u16(dev: &mut TpmTis, offset: u64) -> u16 {
        let mut buf = [0u8; 2];
        dev.read(0, offset, &mut buf);
        u16::from_le_bytes(buf)
    }

    fn read_u32(dev: &mut TpmTis, offset: u64) -> u32 {
        let mut buf = [0u8; 4];
        dev.read(0, offset, &mut buf);
        u32::from_le_bytes(buf)
    }

    fn write_u8(dev: &mut TpmTis, offset: u64, val: u8) {
        dev.write(0, offset, &[val]);
    }

    fn write_u32(dev: &mut TpmTis, offset: u64, val: u32) {
        dev.write(0, offset, &val.to_le_bytes());
    }

    fn submit_tis_command(dev: &mut TpmTis, locty: u64, cmd: &[u8]) -> Vec<u8> {
        let base = locty << TPM_TIS_LOCALITY_SHIFT;
        write_u8(dev, base + u64::from(REG_STS), STS_COMMAND_READY as u8);
        assert_ne!(
            read_u8(dev, base + u64::from(REG_STS)) & (STS_COMMAND_READY as u8),
            0
        );

        let mut i = 0;
        while i < cmd.len() {
            // Match EDK2's unaligned 1-byte BurstCount reads at 0x19 and 0x1a.
            let bc0 = read_u8(dev, base + u64::from(REG_STS) + 1);
            let bc1 = read_u8(dev, base + u64::from(REG_STS) + 2);
            let burst = (usize::from(bc1) << 8) | usize::from(bc0);
            assert!(burst > 0);
            let chunk = burst.min(cmd.len() - i);
            for &b in &cmd[i..i + chunk] {
                write_u8(dev, base + u64::from(REG_DATA_FIFO), b);
            }
            i += chunk;
        }

        let sts = read_u8(dev, base + u64::from(REG_STS));
        assert_ne!(sts & (STS_VALID as u8), 0);
        assert_eq!(sts & (STS_EXPECT as u8), 0);

        write_u8(dev, base + u64::from(REG_STS), STS_TPM_GO as u8);

        let sts = read_u8(dev, base + u64::from(REG_STS));
        assert_eq!(
            sts & ((STS_VALID | STS_DATA_AVAILABLE) as u8),
            (STS_VALID | STS_DATA_AVAILABLE) as u8
        );

        let mut out = vec![0u8; TPM_RESP_HDR_SIZE];
        for slot in &mut out {
            *slot = read_u8(dev, base + u64::from(REG_DATA_FIFO));
        }
        let resp_len = u32::from_be_bytes(out[2..6].try_into().unwrap()) as usize;
        assert!(resp_len >= TPM_RESP_HDR_SIZE);
        out.resize(resp_len, 0);
        for slot in &mut out[TPM_RESP_HDR_SIZE..] {
            *slot = read_u8(dev, base + u64::from(REG_DATA_FIFO));
        }

        let sts = read_u8(dev, base + u64::from(REG_STS));
        assert_ne!(sts & (STS_VALID as u8), 0);
        assert_eq!(sts & (STS_DATA_AVAILABLE as u8), 0);
        out
    }

    #[test]
    fn edk2_ptp_identification_and_register_probing() {
        let mut dev = TpmTis::from_emulator(Box::new(MockEmulator::new(|_, _, _| false)));

        assert_eq!(
            read_u8(&mut dev, u64::from(REG_ACCESS)),
            ACCESS_TPM_REG_VALID_STS | ACCESS_TPM_ESTABLISHMENT
        );
        assert_eq!(
            read_u32(&mut dev, u64::from(REG_INTERFACE_ID)),
            IFACE_ID_SUPPORTED_FLAGS2_0
        );
        assert_eq!(
            read_u32(&mut dev, u64::from(REG_INTF_CAPABILITY)),
            CAPABILITIES_SUPPORTED2_0
        );
        // VID at 0xf00, DID at 0xf02, RID at 0xf04 (exact widths used by EDK2 DumpPtpInfo).
        assert_eq!(read_u16(&mut dev, u64::from(REG_DID_VID)), 0x1014);
        assert_eq!(read_u16(&mut dev, u64::from(REG_DID_VID) + 2), 0x0001);
        assert_eq!(read_u8(&mut dev, u64::from(REG_RID)), 0x01);

        // Inactive locality returns all-ones for STS.
        assert_eq!(read_u32(&mut dev, u64::from(REG_STS)), u32::MAX);

        // Claim locality 0 and check StatusEx (0x1b) reports TPM 2.0 family (bits 27:26 = 1).
        write_u8(&mut dev, u64::from(REG_ACCESS), ACCESS_REQUEST_USE);
        assert_ne!(
            read_u8(&mut dev, u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );
        assert_eq!((read_u8(&mut dev, u64::from(REG_STS) + 3) >> 2) & 0x3, 1);
    }

    #[test]
    fn locality_arbitration_seize_and_locality4_ignored() {
        let mut dev = TpmTis::from_emulator(Box::new(MockEmulator::new(|_, _, _| false)));
        let loc0 = 0u64;
        let loc1 = 1u64 << TPM_TIS_LOCALITY_SHIFT;
        let loc2 = 2u64 << TPM_TIS_LOCALITY_SHIFT;
        let loc4 = 4u64 << TPM_TIS_LOCALITY_SHIFT;

        write_u8(&mut dev, loc0 + u64::from(REG_ACCESS), ACCESS_REQUEST_USE);
        assert_ne!(
            read_u8(&mut dev, loc0 + u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );

        // Requesting locality 1 while 0 is active marks pending on locality 0.
        write_u8(&mut dev, loc1 + u64::from(REG_ACCESS), ACCESS_REQUEST_USE);
        assert_ne!(
            read_u8(&mut dev, loc0 + u64::from(REG_ACCESS)) & ACCESS_PENDING_REQUEST,
            0
        );
        assert_eq!(
            read_u8(&mut dev, loc1 + u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );

        // Locality 2 seizes from locality 0.
        write_u8(&mut dev, loc2 + u64::from(REG_ACCESS), ACCESS_SEIZE);
        assert_ne!(
            read_u8(&mut dev, loc2 + u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );
        assert_ne!(
            read_u8(&mut dev, loc0 + u64::from(REG_ACCESS)) & ACCESS_BEEN_SEIZED,
            0
        );

        // Clearing BEEN_SEIZED on locality 0 works.
        write_u8(&mut dev, loc0 + u64::from(REG_ACCESS), ACCESS_BEEN_SEIZED);
        assert_eq!(
            read_u8(&mut dev, loc0 + u64::from(REG_ACCESS)) & ACCESS_BEEN_SEIZED,
            0
        );

        // Releasing locality 2 hands off to waiting locality 1.
        write_u8(
            &mut dev,
            loc2 + u64::from(REG_ACCESS),
            ACCESS_ACTIVE_LOCALITY,
        );
        assert_ne!(
            read_u8(&mut dev, loc1 + u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );

        // Writes to locality 4 are ignored.
        write_u8(&mut dev, loc4 + u64::from(REG_ACCESS), ACCESS_SEIZE);
        assert_ne!(
            read_u8(&mut dev, loc1 + u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );
    }

    #[test]
    fn fifo_command_response_retry_and_int_status() {
        let mut dev = TpmTis::from_emulator(Box::new(MockEmulator::new(|locty, req, resp| {
            assert_eq!(locty, 0);
            assert_eq!(req.len(), 12);
            resp[0..2].copy_from_slice(&0x8001u16.to_be_bytes());
            resp[2..6].copy_from_slice(&14u32.to_be_bytes());
            resp[6..10].copy_from_slice(&0u32.to_be_bytes());
            resp[10..14].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            true
        })));

        write_u32(
            &mut dev,
            u64::from(REG_INT_ENABLE),
            INT_ENABLED | INTERRUPTS_SUPPORTED,
        );
        write_u8(&mut dev, u64::from(REG_ACCESS), ACCESS_REQUEST_USE);
        assert_ne!(
            read_u32(&mut dev, u64::from(REG_INT_STATUS)) & INT_LOCALITY_CHANGED,
            0
        );
        write_u32(&mut dev, u64::from(REG_INT_STATUS), INT_LOCALITY_CHANGED);
        assert_eq!(
            read_u32(&mut dev, u64::from(REG_INT_STATUS)) & INT_LOCALITY_CHANGED,
            0
        );

        let mut cmd = [0u8; 12];
        cmd[0..2].copy_from_slice(&0x8001u16.to_be_bytes());
        cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&0x0000_0143u32.to_be_bytes());
        cmd[10..12].copy_from_slice(&[0x01, 0x00]);

        let resp = submit_tis_command(&mut dev, 0, &cmd);
        assert_eq!(&resp[10..14], &[0xde, 0xad, 0xbe, 0xef]);
        assert_ne!(
            read_u8(&mut dev, u64::from(REG_STS)) & (STS_SELFTEST_DONE as u8),
            0
        );

        // RESPONSE_RETRY rewinds rw_offset so the guest can re-read the response.
        write_u8(&mut dev, u64::from(REG_STS), STS_RESPONSE_RETRY as u8);
        assert_ne!(
            read_u8(&mut dev, u64::from(REG_STS)) & (STS_DATA_AVAILABLE as u8),
            0
        );
        let mut retry_resp = [0u8; 14];
        dev.read(0, u64::from(REG_DATA_FIFO), &mut retry_resp[0..4]);
        dev.read(0, u64::from(REG_DATA_FIFO), &mut retry_resp[4..8]);
        dev.read(0, u64::from(REG_DATA_FIFO), &mut retry_resp[8..12]);
        dev.read(0, u64::from(REG_DATA_FIFO), &mut retry_resp[12..14]);
        assert_eq!(&retry_resp[..], &resp[..]);
    }

    struct SwtpmGuard(Child);

    impl Drop for SwtpmGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_for_socket(path: &Path, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if path.exists() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn real_swtpm_tpm2_commands_over_tis_mmio() {
        let Ok(status) = Command::new("swtpm")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        else {
            return;
        };
        if !status.success() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("swtpm.sock");
        let child = Command::new("swtpm")
            .args([
                "socket",
                "--tpmstate",
                &format!("dir={}", dir.path().display()),
                "--ctrl",
                &format!("type=unixio,path={}", sock_path.display()),
                "--tpm2",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn swtpm");
        let _guard = SwtpmGuard(child);
        assert!(
            wait_for_socket(&sock_path, Duration::from_secs(5)),
            "swtpm control socket did not appear"
        );

        let mut dev = TpmTis::new(TpmBackend::UnixstreamPath(sock_path)).unwrap();

        write_u8(&mut dev, u64::from(REG_ACCESS), ACCESS_REQUEST_USE);
        assert_ne!(
            read_u8(&mut dev, u64::from(REG_ACCESS)) & ACCESS_ACTIVE_LOCALITY,
            0
        );

        // TPM2_Startup(TPM_SU_CLEAR = 0x0000)
        let startup = [
            0x80, 0x01, // TPM_ST_NO_SESSIONS
            0x00, 0x00, 0x00, 0x0c, // size = 12
            0x00, 0x00, 0x01, 0x44, // TPM_CC_Startup
            0x00, 0x00, // TPM_SU_CLEAR
        ];
        let resp = submit_tis_command(&mut dev, 0, &startup);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);

        // TPM2_SelfTest(fullTest = YES)
        let selftest = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x01, 0x43, 0x01,
        ];
        let resp = submit_tis_command(&mut dev, 0, &selftest);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);
        assert_ne!(
            read_u8(&mut dev, u64::from(REG_STS)) & (STS_SELFTEST_DONE as u8),
            0
        );

        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES = 6, TPM_PT_FAMILY_INDICATOR = 0x100, count = 1)
        let get_cap = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x01, 0x7a, 0x00, 0x00, 0x00, 0x06,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        let resp = submit_tis_command(&mut dev, 0, &get_cap);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);
        // TPM_PT_FAMILY_INDICATOR for TPM 2.0 is ASCII "2.0\0".
        assert_eq!(&resp[resp.len() - 4..], b"2.0\0");

        // TPM2_GetRandom(bytesRequested = 16)
        let get_random = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x7b, 0x00, 0x10,
        ];
        let resp = submit_tis_command(&mut dev, 0, &get_random);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);
        assert_eq!(u16::from_be_bytes(resp[10..12].try_into().unwrap()), 16);
        assert_eq!(resp.len(), 12 + 16);

        // TPM2_PCR_Extend on PCR 0 (SHA-256) followed by TPM2_PCR_Read.
        let mut pcr_extend = vec![
            0x80, 0x02, // TPM_ST_SESSIONS
            0x00, 0x00, 0x00, 0x45, // size = 69
            0x00, 0x00, 0x01, 0x82, // TPM_CC_PCR_Extend
            0x00, 0x00, 0x00, 0x00, // pcrHandle = PCR 0
            0x00, 0x00, 0x00, 0x09, // authorizationSize = 9
            0x40, 0x00, 0x00, 0x09, // TPM_RS_PW
            0x00, 0x00, // nonceCaller (empty)
            0x00, // sessionAttributes
            0x00, 0x00, // hmac (empty)
            0x00, 0x00, 0x00, 0x01, // TPML_DIGEST_VALUES count = 1
            0x00, 0x0b, // TPM_ALG_SHA256
        ];
        pcr_extend.extend_from_slice(&[0x42u8; 32]);
        let extend_len = pcr_extend.len() as u32;
        pcr_extend[2..6].copy_from_slice(&extend_len.to_be_bytes());
        let resp = submit_tis_command(&mut dev, 0, &pcr_extend);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);

        let pcr_read = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x14, // size = 20
            0x00, 0x00, 0x01, 0x7e, // TPM_CC_PCR_Read
            0x00, 0x00, 0x00, 0x01, // count = 1
            0x00, 0x0b, // TPM_ALG_SHA256
            0x03, // sizeofSelect = 3
            0x01, 0x00, 0x00, // PCR 0 selected
        ];
        let resp = submit_tis_command(&mut dev, 0, &pcr_read);
        assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);
        // Extended PCR 0 digest must no longer be all zeroes.
        let pcr_digest = &resp[resp.len() - 32..];
        assert!(pcr_digest.iter().any(|&b| b != 0));

        dev.on_vmm_exit();
    }
}
