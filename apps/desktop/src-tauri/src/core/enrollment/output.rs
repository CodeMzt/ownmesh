//! Exclusive output handle. Open and validate it before issuing credentials.
//! An incomplete write truncates the original handle before cleanup.
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

pub(super) struct Output {
    file: File,
    #[cfg(target_os = "linux")]
    path: PathBuf,
    committed: bool,
    #[cfg(test)]
    fail_commit: bool,
}

impl Output {
    pub(super) fn reserve(path: PathBuf) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        if !path.is_absolute()
            || !name.ends_with(".json")
            || name.starts_with('.')
            || name.contains(':')
            || name.chars().any(char::is_control)
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        #[cfg(windows)]
        {
            use std::path::Prefix;
            use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
            let Component::Prefix(prefix) = path.components().next()? else {
                return None;
            };
            let Prefix::Disk(letter) = prefix.kind() else {
                return None;
            };
            let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
            // SAFETY: root is a complete NUL-terminated drive root. Reject
            // mapped network drives as well as UNC and NT namespace paths.
            if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
                return None;
            } // DRIVE_FIXED
        }
        for ancestor in path.parent()?.ancestors() {
            let meta = fs::symlink_metadata(ancestor).ok()?;
            if !meta.is_dir() || meta.is_symlink() {
                return None;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return None;
                }
            }
        }
        let file = create_private(&path)?;
        let output = Self {
            file,
            #[cfg(target_os = "linux")]
            path,
            committed: false,
            #[cfg(test)]
            fail_commit: false,
        };
        output.valid().then_some(output)
    }

    #[cfg(test)]
    pub(super) fn fail_commit_for_test(&mut self) {
        self.fail_commit = true;
    }

    #[cfg(target_os = "linux")]
    fn valid(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(current) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        let Ok(open) = self.file.metadata() else {
            return false;
        };
        current.is_file()
            && current.dev() == open.dev()
            && current.ino() == open.ino()
            && open.nlink() == 1
            && open.mode() & 0o777 == 0o600
    }

    #[cfg(windows)]
    fn valid(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
        let mut flags = 0;
        // SAFETY: the output owns this handle and flags is a valid DWORD.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                self.file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                null_mut(),
                0,
            )
        };
        ok != 0 && flags & 0x00000008 != 0 // FILE_PERSISTENT_ACLS
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    fn valid(&self) -> bool {
        false
    }

    pub(super) fn commit(mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_commit {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !self.valid() || bytes.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.file.write_all(bytes)?;
        self.file.sync_all()?;
        if !self.valid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let _ = self.file.set_len(0);
        #[cfg(target_os = "linux")]
        if self.valid() {
            let _ = fs::remove_file(&self.path);
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
            };
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: use the original exclusive handle, never a reopened path.
            unsafe {
                SetFileInformationByHandle(
                    self.file.as_raw_handle(),
                    FileDispositionInfo,
                    std::ptr::from_ref(&disposition).cast(),
                    std::mem::size_of_val(&disposition) as u32,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn create_private(path: &Path) -> Option<File> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
    use std::os::unix::fs::MetadataExt;
    let parent = fs::symlink_metadata(path.parent()?).ok()?;
    if parent.uid() != rustix::process::geteuid().as_raw() || parent.mode() & 0o022 != 0 {
        return None;
    }
    let fd = openat2(
        CWD,
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        ResolveFlags::NO_SYMLINKS,
    )
    .ok()?;
    Some(File::from(fd))
}

#[cfg(windows)]
fn create_private(path: &Path) -> Option<File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateFileW, CREATE_NEW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT},
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    if wide[..wide.len() - 1].contains(&0) {
        return None;
    }
    // Protected DACL with an Owner Rights ACE. Never create a briefly public file.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)\0".encode_utf16().collect();
    let mut descriptor = null_mut();
    // SAFETY: both strings are NUL terminated, descriptor lives through
    // CreateFileW, and ownership of a successful handle passes to File once.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return None;
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | DELETE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        LocalFree(descriptor);
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(File::from_raw_handle(handle))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn create_private(_: &Path) -> Option<File> {
    None
}

#[test]
fn destination_is_private_exclusive_and_incomplete_writes_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("export.json");
    assert!(Output::reserve(dir.path().join("export.txt")).is_none());
    let mut out = Output::reserve(dest.clone()).unwrap();
    assert!(Output::reserve(dest.clone()).is_none());
    out.file.write_all(b"partial fixture").unwrap();
    drop(out);
    assert!(!dest.exists());
    Output::reserve(dest.clone())
        .unwrap()
        .commit(b"complete fixture")
        .unwrap();
    assert!(Output::reserve(dest.clone()).is_none());
    assert_eq!(fs::read(&dest).unwrap(), b"complete fixture");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{symlink, MetadataExt};
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
        let link = dir.path().join("link");
        symlink(dir.path(), &link).unwrap();
        assert!(Output::reserve(link.join("other.json")).is_none());
    }
}
