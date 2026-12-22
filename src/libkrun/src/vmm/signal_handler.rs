// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

use libc::{_exit, SIGWINCH, c_int, c_void, siginfo_t};
#[cfg(target_os = "linux")]
use utils::signal::register_signal_handler;

static CONSOLE_SIGWINCH_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn sigwinch_handler(num: c_int, info: *mut siginfo_t, _unused: *mut c_void) {
    // Safe because we're just reading some fields from a supposedly valid argument.
    let si_signo = unsafe { (*info).si_signo };

    // Sanity check. The condition should never be true.
    if num != si_signo || num != SIGWINCH {
        // Safe because we're terminating the process anyway.
        unsafe { _exit(i32::from(super::FC_EXIT_CODE_UNEXPECTED_ERROR)) };
    }

    let val: u64 = 1;
    let console_fd = CONSOLE_SIGWINCH_FD.load(Ordering::Relaxed);
    if console_fd >= 0 {
        let _ = unsafe { libc::write(console_fd, &val as *const _ as *const c_void, 8) };
    }
}

#[cfg(not(target_os = "linux"))]
fn register_signal_handler(
    num: c_int,
    handler: extern "C" fn(c_int, *mut siginfo_t, *mut c_void),
) -> utils::errno::Result<()> {
    // SAFETY: `sa` is zero-initialized and `handler` is a valid C signal handler function.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(num, &sa, std::ptr::null_mut()) != 0 {
            return Err(utils::errno::Error::last());
        }
    }
    Ok(())
}

pub fn register_sigwinch_handler(console_fd: RawFd) -> utils::errno::Result<()> {
    CONSOLE_SIGWINCH_FD.store(console_fd, Ordering::Relaxed);

    register_signal_handler(SIGWINCH, sigwinch_handler)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "macos"))]
    use std::os::unix::io::AsRawFd;
    use utils::eventfd::{EFD_NONBLOCK, EventFd};

    #[test]
    fn sigwinch_signals_eventfd() {
        let evt = EventFd::new(EFD_NONBLOCK).unwrap();
        #[cfg(target_os = "macos")]
        let write_fd = evt.get_write_fd();
        #[cfg(not(target_os = "macos"))]
        let write_fd = evt.as_raw_fd();

        register_sigwinch_handler(write_fd).unwrap();
        assert_eq!(unsafe { libc::raise(SIGWINCH) }, 0);
        assert_eq!(evt.read().unwrap(), 1);
    }
}
