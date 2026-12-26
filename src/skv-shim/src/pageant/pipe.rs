use std::ptr;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};
use windows_sys::Win32::Security::Authentication::Identity::{GetUserNameExA, NameUserPrincipal};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_CROSS_PROCESS, CryptProtectMemory,
};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameA;

// PuTTY's windows/utils/get_username.c uses ANSI APIs, then the pipe client
// passes the resulting name to CreateFileA. Tokio needs the UTF-16 equivalent.
fn username() -> Result<String, String> {
    let mut size = 0;
    unsafe { GetUserNameExA(NameUserPrincipal, ptr::null_mut(), &mut size) };
    let mut bytes = vec![0u8; size as usize];
    let principal =
        size > 0 && unsafe { GetUserNameExA(NameUserPrincipal, bytes.as_mut_ptr(), &mut size) };
    if !principal {
        size = 256;
        bytes.resize(size as usize, 0);
        if unsafe { GetUserNameA(bytes.as_mut_ptr(), &mut size) } == 0 {
            return Err("could not read Pageant user name".into());
        }
    }
    let end = bytes
        .iter()
        .position(|&b| b == 0 || (principal && b == b'@'))
        .ok_or("invalid Pageant user name")?;
    let bytes = &bytes[..end];
    let mut wide = vec![0u16; bytes.len()];
    let len = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            wide.len() as i32,
        )
    };
    if len == 0 {
        return Err("could not decode Pageant user name".into());
    }
    String::from_utf16(&wide[..len as usize]).map_err(|_| "invalid Pageant user name".into())
}

pub(super) fn name() -> Result<String, String> {
    let user = username()?;
    // Match PuTTY's capi_obfuscate_string("Pageant") in windows/utils/cryptoapi.c.
    // It hashes the block as an SSH string even if CryptProtectMemory fails.
    let mut block = [0u8; CRYPTPROTECTMEMORY_BLOCK_SIZE as usize];
    block[..7].copy_from_slice(b"Pageant");
    unsafe {
        CryptProtectMemory(
            block.as_mut_ptr().cast(),
            CRYPTPROTECTMEMORY_BLOCK_SIZE,
            CRYPTPROTECTMEMORY_CROSS_PROCESS,
        );
    }
    let suffix = Sha256::new()
        .chain_update(CRYPTPROTECTMEMORY_BLOCK_SIZE.to_be_bytes())
        .chain_update(block)
        .finalize();
    Ok(format!(r"\\.\pipe\pageant.{user}.{suffix:x}"))
}
