//! Filesystem PAL for Horizon (Nintendo Switch).
//!
//! Bridges `std::fs` to `fsp-srv` via a thin set of `extern "Rust"` symbols
//! that the user crate (typically `nx::fs` with the SD card mounted as
//! `sdmc:`) provides at link time. Std stays free of the IPC marshalling
//! while still exposing read/write/seek/metadata/dir ops to higher layers.
//!
//! Path translation: paths are converted to Horizon mount-prefixed strings
//! (`sdmc:/foo/bar`) before being handed to the bridge. Absolute paths
//! without a `<mount>:` prefix are interpreted relative to the SD card.

#![allow(unsafe_op_in_unsafe_fn)]

use crate::ffi::OsString;
use crate::fmt;
use crate::fs::TryLockError;
use crate::hash::{Hash, Hasher};
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut, SeekFrom};
use crate::path::{Path, PathBuf};
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::sys::time::SystemTime;
use crate::sys::unsupported;
pub use crate::sys::fs::common::Dir;

// ---------------------------------------------------------------------------
// Bridge ABI
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct SwitchFileAttr {
    pub size: u64,
    pub is_dir: u8,
    _pad: [u8; 7],
}

// OpenOptions flag bits (kept here so the user crate doesn't need to depend
// on std internals).
const OPEN_READ: u32 = 1 << 0;
const OPEN_WRITE: u32 = 1 << 1;
const OPEN_APPEND: u32 = 1 << 2;
const OPEN_TRUNCATE: u32 = 1 << 3;
const OPEN_CREATE: u32 = 1 << 4;
const OPEN_CREATE_NEW: u32 = 1 << 5;

// Seek whence values mirror POSIX semantics.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

// Error codes returned by the bridge. Negative values signal failure;
// non-negative values signal success or a successful counted return
// (e.g. bytes read).
const ERR_NOT_FOUND: i32 = -1;
const ERR_ALREADY_EXISTS: i32 = -2;
const ERR_PERMISSION_DENIED: i32 = -3;
const ERR_INVALID_INPUT: i32 = -4;
const ERR_INVALID_FILENAME: i32 = -5;
const ERR_UNSUPPORTED: i32 = -6;
const ERR_OUT_OF_MEMORY: i32 = -7;
const ERR_UNEXPECTED_EOF: i32 = -8;

const DIR_NAME_MAX: usize = 769;

#[repr(C)]
pub struct SwitchDirEntry {
    pub name: [u8; DIR_NAME_MAX],
    pub name_len: u32,
    pub is_dir: u8,
    _pad: [u8; 3],
    pub size: u64,
}

unsafe extern "Rust" {
    fn __switch_fs_open(path: &[u8], flags: u32) -> isize;
    fn __switch_fs_close(handle: usize);
    fn __switch_fs_read(handle: usize, buf: &mut [u8]) -> isize;
    fn __switch_fs_write(handle: usize, buf: &[u8]) -> isize;
    fn __switch_fs_seek(handle: usize, whence: i32, offset: i64) -> i64;
    fn __switch_fs_flush(handle: usize) -> i32;
    fn __switch_fs_set_len(handle: usize, size: u64) -> i32;
    fn __switch_fs_file_attr(handle: usize, out: &mut SwitchFileAttr) -> i32;
    fn __switch_fs_stat(path: &[u8], out: &mut SwitchFileAttr) -> i32;
    fn __switch_fs_unlink(path: &[u8]) -> i32;
    fn __switch_fs_rmdir(path: &[u8]) -> i32;
    fn __switch_fs_mkdir(path: &[u8]) -> i32;
    fn __switch_fs_rename(old: &[u8], new: &[u8]) -> i32;
    fn __switch_fs_opendir(path: &[u8]) -> isize;
    fn __switch_fs_readdir(handle: usize, out: &mut SwitchDirEntry) -> i32;
    fn __switch_fs_closedir(handle: usize);
}

// ---------------------------------------------------------------------------
// Path translation
// ---------------------------------------------------------------------------

fn path_bytes(path: &Path) -> io::Result<crate::vec::Vec<u8>> {
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidFilename))?;
    // If a Horizon mount prefix is already present (e.g. "sdmc:/..."), pass
    // through; otherwise re-anchor against `sdmc:`.
    let has_mount = s
        .split('/')
        .next()
        .map(|seg| seg.ends_with(':'))
        .unwrap_or(false);
    let mut out = crate::vec::Vec::new();
    if has_mount {
        out.extend_from_slice(s.as_bytes());
    } else {
        out.extend_from_slice(b"sdmc:");
        if !s.starts_with('/') {
            out.push(b'/');
        }
        out.extend_from_slice(s.as_bytes());
    }
    Ok(out)
}

fn map_err(code: i32) -> io::Error {
    let kind = match code {
        ERR_NOT_FOUND => io::ErrorKind::NotFound,
        ERR_ALREADY_EXISTS => io::ErrorKind::AlreadyExists,
        ERR_PERMISSION_DENIED => io::ErrorKind::PermissionDenied,
        ERR_INVALID_INPUT => io::ErrorKind::InvalidInput,
        ERR_INVALID_FILENAME => io::ErrorKind::InvalidFilename,
        ERR_UNSUPPORTED => io::ErrorKind::Unsupported,
        ERR_OUT_OF_MEMORY => io::ErrorKind::OutOfMemory,
        ERR_UNEXPECTED_EOF => io::ErrorKind::UnexpectedEof,
        _ => io::ErrorKind::Other,
    };
    io::Error::from(kind)
}

// ---------------------------------------------------------------------------
// FileType / Permissions / Times / Attr
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileType {
    is_dir: bool,
}

impl FileType {
    pub fn is_dir(&self) -> bool { self.is_dir }
    pub fn is_file(&self) -> bool { !self.is_dir }
    pub fn is_symlink(&self) -> bool { false }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FilePermissions {
    readonly: bool,
}

impl FilePermissions {
    pub fn readonly(&self) -> bool { self.readonly }
    pub fn set_readonly(&mut self, readonly: bool) { self.readonly = readonly; }
}

#[derive(Copy, Clone, Debug, Default)]
pub struct FileTimes;

impl FileTimes {
    pub fn set_accessed(&mut self, _t: SystemTime) {}
    pub fn set_modified(&mut self, _t: SystemTime) {}
}

#[derive(Clone)]
pub struct FileAttr {
    size: u64,
    file_type: FileType,
}

impl FileAttr {
    pub fn size(&self) -> u64 { self.size }
    pub fn perm(&self) -> FilePermissions { FilePermissions { readonly: false } }
    pub fn file_type(&self) -> FileType { self.file_type }
    pub fn modified(&self) -> io::Result<SystemTime> { unsupported() }
    pub fn accessed(&self) -> io::Result<SystemTime> { unsupported() }
    pub fn created(&self) -> io::Result<SystemTime> { unsupported() }
}

// ---------------------------------------------------------------------------
// OpenOptions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}

impl OpenOptions {
    pub fn new() -> OpenOptions {
        OpenOptions {
            read: false,
            write: false,
            append: false,
            truncate: false,
            create: false,
            create_new: false,
        }
    }

    pub fn read(&mut self, read: bool) { self.read = read; }
    pub fn write(&mut self, write: bool) { self.write = write; }
    pub fn append(&mut self, append: bool) { self.append = append; }
    pub fn truncate(&mut self, truncate: bool) { self.truncate = truncate; }
    pub fn create(&mut self, create: bool) { self.create = create; }
    pub fn create_new(&mut self, create_new: bool) { self.create_new = create_new; }

    fn flags(&self) -> u32 {
        let mut f = 0;
        if self.read { f |= OPEN_READ; }
        if self.write { f |= OPEN_WRITE; }
        if self.append { f |= OPEN_APPEND; }
        if self.truncate { f |= OPEN_TRUNCATE; }
        if self.create { f |= OPEN_CREATE; }
        if self.create_new { f |= OPEN_CREATE_NEW; }
        f
    }
}

// ---------------------------------------------------------------------------
// File
// ---------------------------------------------------------------------------

pub struct File {
    handle: usize,
    offset: AtomicU64,
}

unsafe impl Send for File {}
unsafe impl Sync for File {}

impl File {
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<File> {
        let bytes = path_bytes(path)?;
        let raw = unsafe { __switch_fs_open(&bytes, opts.flags()) };
        if raw < 0 {
            return Err(map_err(raw as i32));
        }
        let initial = if opts.append {
            // Position the logical cursor at end-of-file so `tell` and
            // subsequent reads after seek behave consistently. Writes via the
            // bridge always honour the underlying append semantics.
            let mut attr = SwitchFileAttr { size: 0, is_dir: 0, _pad: [0; 7] };
            let rc = unsafe { __switch_fs_file_attr(raw as usize, &mut attr) };
            if rc < 0 { 0 } else { attr.size }
        } else {
            0
        };
        Ok(File { handle: raw as usize, offset: AtomicU64::new(initial) })
    }

    pub fn file_attr(&self) -> io::Result<FileAttr> {
        let mut attr = SwitchFileAttr { size: 0, is_dir: 0, _pad: [0; 7] };
        let rc = unsafe { __switch_fs_file_attr(self.handle, &mut attr) };
        if rc < 0 {
            Err(map_err(rc))
        } else {
            Ok(FileAttr {
                size: attr.size,
                file_type: FileType { is_dir: attr.is_dir != 0 },
            })
        }
    }

    pub fn fsync(&self) -> io::Result<()> {
        let rc = unsafe { __switch_fs_flush(self.handle) };
        if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
    }

    pub fn datasync(&self) -> io::Result<()> { self.fsync() }

    pub fn lock(&self) -> io::Result<()> { unsupported() }
    pub fn lock_shared(&self) -> io::Result<()> { unsupported() }

    pub fn try_lock(&self) -> Result<(), TryLockError> {
        Err(TryLockError::Error(io::Error::from(io::ErrorKind::Unsupported)))
    }

    pub fn try_lock_shared(&self) -> Result<(), TryLockError> {
        Err(TryLockError::Error(io::Error::from(io::ErrorKind::Unsupported)))
    }

    pub fn unlock(&self) -> io::Result<()> { unsupported() }

    pub fn truncate(&self, size: u64) -> io::Result<()> {
        let rc = unsafe { __switch_fs_set_len(self.handle, size) };
        if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { __switch_fs_read(self.handle, buf) };
        if n < 0 {
            Err(map_err(n as i32))
        } else {
            self.offset.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n as usize)
        }
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        crate::io::default_read_vectored(|b| self.read(b), bufs)
    }

    pub fn is_read_vectored(&self) -> bool { false }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_>) -> io::Result<()> {
        crate::io::default_read_buf(|b| self.read(b), cursor)
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { __switch_fs_write(self.handle, buf) };
        if n < 0 {
            Err(map_err(n as i32))
        } else {
            self.offset.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n as usize)
        }
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        crate::io::default_write_vectored(|b| self.write(b), bufs)
    }

    pub fn is_write_vectored(&self) -> bool { false }

    pub fn flush(&self) -> io::Result<()> {
        let rc = unsafe { __switch_fs_flush(self.handle) };
        if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
    }

    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        let (whence, offset) = match pos {
            SeekFrom::Start(o) => (SEEK_SET, o as i64),
            SeekFrom::End(o) => (SEEK_END, o),
            SeekFrom::Current(o) => (SEEK_CUR, o),
        };
        let new_pos = unsafe { __switch_fs_seek(self.handle, whence, offset) };
        if new_pos < 0 {
            Err(map_err(new_pos as i32))
        } else {
            self.offset.store(new_pos as u64, Ordering::Relaxed);
            Ok(new_pos as u64)
        }
    }

    pub fn size(&self) -> Option<io::Result<u64>> { None }

    pub fn tell(&self) -> io::Result<u64> {
        Ok(self.offset.load(Ordering::Relaxed))
    }

    pub fn duplicate(&self) -> io::Result<File> { unsupported() }

    pub fn set_permissions(&self, _perm: FilePermissions) -> io::Result<()> { unsupported() }

    pub fn set_times(&self, _times: FileTimes) -> io::Result<()> { unsupported() }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe { __switch_fs_close(self.handle) }
    }
}

impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File").field("handle", &self.handle).finish()
    }
}

// ---------------------------------------------------------------------------
// DirBuilder, ReadDir, DirEntry
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct DirBuilder {}

impl DirBuilder {
    pub fn new() -> DirBuilder { DirBuilder {} }

    pub fn mkdir(&self, path: &Path) -> io::Result<()> {
        let bytes = path_bytes(path)?;
        let rc = unsafe { __switch_fs_mkdir(&bytes) };
        if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
    }
}

pub struct ReadDir {
    handle: usize,
    parent: PathBuf,
}

impl fmt::Debug for ReadDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadDir").field("parent", &self.parent).finish()
    }
}

impl Drop for ReadDir {
    fn drop(&mut self) {
        unsafe { __switch_fs_closedir(self.handle) }
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<io::Result<DirEntry>> {
        let mut entry = SwitchDirEntry {
            name: [0u8; DIR_NAME_MAX],
            name_len: 0,
            is_dir: 0,
            _pad: [0; 3],
            size: 0,
        };
        let rc = unsafe { __switch_fs_readdir(self.handle, &mut entry) };
        if rc < 0 {
            return Some(Err(map_err(rc)));
        }
        if rc == 1 {
            return None; // end of directory
        }
        let name_len = entry.name_len as usize;
        if name_len > DIR_NAME_MAX {
            return Some(Err(io::Error::from(io::ErrorKind::InvalidData)));
        }
        let name_str = match crate::str::from_utf8(&entry.name[..name_len]) {
            Ok(s) => s,
            Err(_) => return Some(Err(io::Error::from(io::ErrorKind::InvalidData))),
        };
        let path = self.parent.join(name_str);
        Some(Ok(DirEntry {
            path,
            file_name: OsString::from(name_str),
            attr: FileAttr {
                size: entry.size,
                file_type: FileType { is_dir: entry.is_dir != 0 },
            },
        }))
    }
}

pub struct DirEntry {
    path: PathBuf,
    file_name: OsString,
    attr: FileAttr,
}

impl DirEntry {
    pub fn path(&self) -> PathBuf { self.path.clone() }
    pub fn file_name(&self) -> OsString { self.file_name.clone() }
    pub fn metadata(&self) -> io::Result<FileAttr> { Ok(self.attr.clone()) }
    pub fn file_type(&self) -> io::Result<FileType> { Ok(self.attr.file_type) }
}

// ---------------------------------------------------------------------------
// Free functions consumed by sys/fs/mod.rs
// ---------------------------------------------------------------------------

pub fn readdir(path: &Path) -> io::Result<ReadDir> {
    let bytes = path_bytes(path)?;
    let raw = unsafe { __switch_fs_opendir(&bytes) };
    if raw < 0 {
        return Err(map_err(raw as i32));
    }
    Ok(ReadDir { handle: raw as usize, parent: path.to_path_buf() })
}

pub fn unlink(path: &Path) -> io::Result<()> {
    let bytes = path_bytes(path)?;
    let rc = unsafe { __switch_fs_unlink(&bytes) };
    if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
}

pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
    let a = path_bytes(old)?;
    let b = path_bytes(new)?;
    let rc = unsafe { __switch_fs_rename(&a, &b) };
    if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
}

pub fn rmdir(path: &Path) -> io::Result<()> {
    let bytes = path_bytes(path)?;
    let rc = unsafe { __switch_fs_rmdir(&bytes) };
    if rc < 0 { Err(map_err(rc)) } else { Ok(()) }
}

pub fn remove_dir_all(path: &Path) -> io::Result<()> {
    crate::sys::fs::common::remove_dir_all(path)
}

pub fn exists(path: &Path) -> io::Result<bool> {
    match stat(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn readlink(_p: &Path) -> io::Result<PathBuf> { unsupported() }
pub fn symlink(_o: &Path, _l: &Path) -> io::Result<()> { unsupported() }
pub fn link(_src: &Path, _dst: &Path) -> io::Result<()> { unsupported() }

pub fn stat(path: &Path) -> io::Result<FileAttr> {
    let bytes = path_bytes(path)?;
    let mut attr = SwitchFileAttr { size: 0, is_dir: 0, _pad: [0; 7] };
    let rc = unsafe { __switch_fs_stat(&bytes, &mut attr) };
    if rc < 0 {
        Err(map_err(rc))
    } else {
        Ok(FileAttr {
            size: attr.size,
            file_type: FileType { is_dir: attr.is_dir != 0 },
        })
    }
}

pub fn lstat(path: &Path) -> io::Result<FileAttr> { stat(path) }

pub fn set_perm(_p: &Path, _perm: FilePermissions) -> io::Result<()> { unsupported() }
pub fn set_times(_p: &Path, _times: FileTimes) -> io::Result<()> { unsupported() }
pub fn set_times_nofollow(_p: &Path, _times: FileTimes) -> io::Result<()> { unsupported() }

pub fn canonicalize(path: &Path) -> io::Result<PathBuf> { Ok(path.to_path_buf()) }

pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    crate::sys::fs::common::copy(from, to)
}
