use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::ptr;
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingA, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READWRITE,
    UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::w;

use super::{pipe, protocol, until};

const PAGEANT: *const u16 = w!("Pageant");

pub(super) fn window() -> HWND {
    unsafe { FindWindowW(PAGEANT, PAGEANT) }
}

pub(super) struct Conflict(HWND);
impl Conflict {
    pub fn new() -> Self {
        assert!(window().is_null());
        unsafe {
            let module = GetModuleHandleW(ptr::null());
            let class = WNDCLASSW {
                hInstance: module,
                lpszClassName: PAGEANT,
                lpfnWndProc: Some(DefWindowProcW),
                ..Default::default()
            };
            assert_ne!(RegisterClassW(&class), 0);
            let handle = CreateWindowExW(
                0,
                PAGEANT,
                PAGEANT,
                WS_POPUP,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                module,
                ptr::null(),
            );
            assert!(!handle.is_null() && window() == handle);
            Self(handle)
        }
    }
    pub fn assert_owned(&self) {
        assert_eq!(window(), self.0);
    }
}

impl Drop for Conflict {
    fn drop(&mut self) {
        unsafe {
            DestroyWindow(self.0);
            UnregisterClassW(PAGEANT, GetModuleHandleW(ptr::null()));
        }
    }
}

pub(super) struct Mapping {
    handle: HANDLE,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    size: usize,
    pub name: Vec<u8>,
}
impl Mapping {
    pub fn new(size: usize) -> Self {
        unsafe {
            let name = format!("PageantRequest{:08x}\0", GetCurrentThreadId()).into_bytes();
            let handle = CreateFileMappingA(
                INVALID_HANDLE_VALUE,
                ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                name.as_ptr(),
            );
            assert!(!handle.is_null() && GetLastError() != ERROR_ALREADY_EXISTS);
            let view = MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, size);
            assert!(!view.Value.is_null());
            Self {
                handle,
                view,
                size,
                name,
            }
        }
    }
    // Never retain this borrow across a SendMessage to another process.
    pub fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.view.Value.cast(), self.size) }
    }
    pub fn descriptor(&self) -> COPYDATASTRUCT {
        COPYDATASTRUCT {
            dwData: 0x804e50ba,
            cbData: self.name.len() as u32,
            lpData: self.name.as_ptr().cast_mut().cast(),
        }
    }
    fn exchange(pid: u32, request: &[u8]) -> Option<Vec<u8>> {
        let mut map = Self::new(8192);
        let data = map.bytes();
        data[..4].copy_from_slice(&(request.len() as u32).to_be_bytes());
        data[4..][..request.len()].copy_from_slice(request);
        let message = map.descriptor();
        let mut owner = 0;
        let hwnd = window();
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut owner);
            assert_eq!(pid, owner);
            let mut result = 0;
            let sent = SendMessageTimeoutW(
                hwnd,
                WM_COPYDATA,
                0,
                ptr::from_ref(&message) as isize,
                SMTO_ABORTIFHUNG,
                15000,
                &mut result,
            );
            if sent == 0 || result == 0 {
                return None;
            }
        }
        let data = map.bytes();
        let size = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        Some(data[4..][..size].to_vec())
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(self.view);
            CloseHandle(self.handle);
        }
    }
}

pub(super) fn connect(name: &str) -> File {
    let mut file = None;
    until(|| {
        match OpenOptions::new().read(true).write(true).open(name) {
            Ok(f) => file = Some(f),
            Err(e) if e.raw_os_error() == Some(231) => return false,
            Err(e) => panic!("pipe unavailable: {e}"),
        }
        true
    });
    file.unwrap()
}

pub(super) fn exchange(mut file: &File, request: &[u8]) -> Option<Vec<u8>> {
    let mut frame = vec![];
    protocol::push_string(&mut frame, request);
    file.write_all(&frame).ok()?;
    let mut length = [0; 4];
    file.read_exact(&mut length).ok()?;
    let n = u32::from_be_bytes(length) as usize;
    assert!((1..=protocol::MAX_FRAME).contains(&n));
    let mut response = vec![0; n];
    file.read_exact(&mut response).unwrap();
    Some(response)
}

#[derive(Clone, Copy)]
pub(super) enum Transport {
    Pipe,
    Window(u32),
}
impl Transport {
    pub fn request(self, request: &[u8]) -> JoinHandle<Option<Vec<u8>>> {
        let request = request.to_vec();
        thread::spawn(move || match self {
            Self::Pipe => exchange(&connect(&pipe::name().unwrap()), &request),
            Self::Window(pid) => Mapping::exchange(pid, &request),
        })
    }
}
