use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFullPathNameW, GetVolumeInformationByHandleW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the pointer was allocated with LocalAlloc and is freed only here.
        unsafe { LocalFree(self.0) };
    }
}

pub(super) fn create_new_owner_only(path: &Path) -> io::Result<File> {
    let wide_path = long_path(path)?;
    let sddl = owner_only_sddl()?;

    let mut descriptor = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and `descriptor` is a valid out pointer.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalAllocation(descriptor);

    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `wide_path` is NUL-terminated; `attributes` and its descriptor outlive the call.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is an open file handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

// FAT, exFAT and some network shares accept the security descriptor and discard it. A failed
// query counts as unprotected because the protection cannot be confirmed.
pub(super) fn volume_enforces_acls(file: &File) -> bool {
    let mut flags = 0u32;
    // SAFETY: `file` is open, `flags` is a valid out pointer and null name buffers have length 0.
    let queried = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut flags,
            ptr::null_mut(),
            0,
        )
    };
    queried != 0 && flags & FILE_PERSISTENT_ACLS != 0
}

fn owner_only_sddl() -> io::Result<Vec<u16>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `token` is a valid out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is an open handle that nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    // u64 aligns the buffer for TOKEN_USER; 128 bytes hold it and the largest SID (68 bytes).
    let mut user = [0u64; 16];
    let mut returned = 0u32;
    // SAFETY: the buffer pointer and its byte length describe `user`.
    let queried = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut returned,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetTokenInformation wrote a TOKEN_USER at the start of the aligned buffer.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut sid_string = ptr::null_mut();
    // SAFETY: `sid` points into `user`, which is still alive; `sid_string` is a valid out pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid_string = LocalAllocation(sid_string.cast());
    // SAFETY: the string is NUL-terminated UTF-16 and stays allocated until `sid_string` drops.
    let sid_units = unsafe {
        let start = sid_string.0.cast::<u16>();
        let mut len = 0;
        while *start.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(start, len)
    };

    let mut sddl = Vec::with_capacity(2 * sid_units.len() + 16);
    sddl.extend("O:".encode_utf16());
    sddl.extend_from_slice(sid_units);
    sddl.extend("D:P(A;;FA;;;".encode_utf16());
    sddl.extend_from_slice(sid_units);
    sddl.extend(")\0".encode_utf16());
    Ok(sddl)
}

// std::fs rewrites long paths to verbatim form before calling CreateFileW, but that helper is
// private to std; without the same rewrite a destination std::fs can open would fail here.
fn long_path(path: &Path) -> io::Result<Vec<u16>> {
    const LEGACY_MAX_PATH: usize = 248;
    const SEP: u16 = b'\\' as u16;
    const QUERY: u16 = b'?' as u16;
    const COLON: u16 = b':' as u16;
    const DOT: u16 = b'.' as u16;
    const VERBATIM_PREFIX: &[u16] = &[SEP, SEP, QUERY, SEP];
    const NT_PREFIX: &[u16] = &[SEP, QUERY, QUERY, SEP];
    const UNC_PREFIX: &[u16] = &[
        SEP,
        SEP,
        QUERY,
        SEP,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        SEP,
    ];

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    wide.push(0);
    if wide.starts_with(VERBATIM_PREFIX) || wide.starts_with(NT_PREFIX) {
        return Ok(wide);
    }

    let mut absolute = vec![0u16; wide.len().max(LEGACY_MAX_PATH)];
    let len = loop {
        // SAFETY: `wide` is NUL-terminated and the buffer pointer and length describe `absolute`.
        let written = unsafe {
            GetFullPathNameW(
                wide.as_ptr(),
                absolute.len() as u32,
                absolute.as_mut_ptr(),
                ptr::null_mut(),
            )
        } as usize;
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written < absolute.len() {
            break written;
        }
        absolute.resize(written + 1, 0);
    };
    let absolute = &absolute[..len];
    let resolved_is_short = absolute.len() + 1 < LEGACY_MAX_PATH;
    if resolved_is_short && wide.len() < LEGACY_MAX_PATH {
        return Ok(wide);
    }

    let (prefix, rest): (&[u16], &[u16]) = match absolute {
        _ if resolved_is_short => (&[], absolute),
        [_, COLON, SEP, ..] => (VERBATIM_PREFIX, absolute),
        [SEP, SEP, DOT, SEP, rest @ ..] => (VERBATIM_PREFIX, rest),
        [SEP, SEP, QUERY, SEP, ..] | [SEP, QUERY, QUERY, SEP, ..] => (&[], absolute),
        [SEP, SEP, rest @ ..] => (UNC_PREFIX, rest),
        _ => (&[], absolute),
    };
    let mut resolved = Vec::with_capacity(prefix.len() + rest.len() + 1);
    resolved.extend_from_slice(prefix);
    resolved.extend_from_slice(rest);
    resolved.push(0);
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passed_to_create_file(path: &str) -> String {
        let mut wide = long_path(Path::new(path)).unwrap();
        assert_eq!(wide.pop(), Some(0));
        String::from_utf16(&wide).unwrap()
    }

    #[test]
    fn long_path_is_verbatim_only_when_the_resolved_path_is_long() {
        let detour = format!(r"C:\kylix{}\key.sec", r"\..\kylix".repeat(30));
        assert!(detour.len() >= 248);
        assert_eq!(passed_to_create_file(&detour), r"C:\kylix\key.sec");

        let deep = format!(r"C:\{}key.sec", r"kylix\".repeat(50));
        assert_eq!(passed_to_create_file(&deep), format!(r"\\?\{deep}"));

        assert_eq!(passed_to_create_file(r"dir\..\key.sec"), r"dir\..\key.sec");
    }
}
