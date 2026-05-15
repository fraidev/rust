//! Stdio for Horizon. Both stdout/stderr funnel through svcOutputDebugString
//! (SVC 0x27): `(const char* buf, u64 len)`. The kernel debug-log buffer caps
//! at 0x100 bytes per call, so we chunk.
//!
//! On Ryujinx: visible under the "Guest" channel with `--enable-debug-logs`.
//! On hardware: routable via nxlink (USB) when launched from hbloader.

#![forbid(unsafe_op_in_unsafe_fn)]

use crate::io;

const MAX_CHUNK: usize = 0x100;

#[inline(always)]
fn svc_output_debug_string(ptr: *const u8, len: usize) {
    // SVC 0x27. Result is in x0 but we ignore it — logging is best-effort.
    unsafe {
        core::arch::asm!(
            "svc #0x27",
            in("x0") ptr,
            in("x1") len,
            clobber_abi("C"),
        );
    }
}

fn write_chunked(buf: &[u8]) -> io::Result<usize> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = core::cmp::min(MAX_CHUNK, buf.len() - offset);
        svc_output_debug_string(unsafe { buf.as_ptr().add(offset) }, n);
        offset += n;
    }
    Ok(buf.len())
}

pub struct Stdin;
pub struct Stdout;
pub struct Stderr;

impl Stdin {
    pub const fn new() -> Stdin {
        Stdin
    }
}

impl io::Read for Stdin {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        // No stdin source today. Returning Ok(0) signals EOF cleanly to
        // std::io::stdin() consumers.
        Ok(0)
    }
}

impl Stdout {
    pub const fn new() -> Stdout {
        Stdout
    }
}

impl io::Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_chunked(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stderr {
    pub const fn new() -> Stderr {
        Stderr
    }
}

impl io::Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_chunked(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub const STDIN_BUF_SIZE: usize = 0;

pub fn is_ebadf(_err: &io::Error) -> bool {
    false
}

pub fn panic_output() -> Option<impl io::Write> {
    Some(Stderr::new())
}
