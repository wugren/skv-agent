use std::cell::OnceCell;
use std::ptr;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use tokio::runtime::Handle;
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, LRESULT, LocalFree, WPARAM};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{EqualSid, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, MemoryRegionInfo, OpenFileMappingA,
    PAGE_READWRITE, QueryVirtualMemoryInformation, UnmapViewOfFile, WIN32_MEMORY_REGION_INFORMATION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, FindWindowExW, FindWindowW, GetMessageW, MSG,
    PostThreadMessageW, RegisterClassW, UnregisterClassW, WM_CLOSE, WM_COPYDATA, WM_NULL, WM_SETTEXT,
    WM_SYSCOMMAND, WNDCLASSW, WS_POPUP,
};
use windows_sys::core::w;

use crate::agent::pageant_request;
use crate::client::AgentClient;
use crate::protocol::{MAX_FRAME, SSH_AGENT_FAILURE};
use crate::win::{UserSid, current_user_sid};

const PAGEANT: *const u16 = w!("Pageant");
const COPYDATA_ID: usize = 0x804e50ba;
const NAME_PREFIX: &[u8] = b"PageantRequest";
const NAME_SIZE: usize = NAME_PREFIX.len() + 8 + 1;
const CONFLICT: &str = "Pageant window is already in use";

pub(super) struct Window {
    stop: watch::Sender<bool>,
    thread_id: u32,
    thread: Option<JoinHandle<Result<(), String>>>,
}

impl Window {
    pub(super) fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|thread| !thread.is_finished())
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // Wake both an in-flight HTTP request and the idle Win32 message loop.
        let _ = self.stop.send(true);
        if let Some(thread) = self.thread.take() {
            unsafe { PostThreadMessageW(self.thread_id, WM_NULL, 0, 0) };
            let _ = thread.join();
        }
    }
}

struct Handler {
    runtime: Handle,
    client: Arc<AgentClient>,
    user: UserSid,
    stop: watch::Receiver<bool>,
}

thread_local! {
    static HANDLER: OnceCell<Handler> = const { OnceCell::new() };
}

pub(super) fn start(client: Arc<AgentClient>) -> Result<Window, String> {
    let (stop, receiver) = watch::channel(false);
    let handler = Handler {
        runtime: Handle::current(),
        client,
        user: current_user_sid()?,
        stop: receiver,
    };
    let (ready, started) = mpsc::channel();
    let thread = thread::Builder::new()
        .name("pageant-window".into())
        .spawn(move || run(handler, ready))
        .map_err(|_| "could not start Pageant window thread")?;
    match started.recv() {
        Ok(thread_id) => Ok(Window { stop, thread_id, thread: Some(thread) }),
        Err(_) => match thread.join() {
            Ok(Err(error)) => Err(error),
            _ => Err("Pageant window thread exited during startup".into()),
        },
    }
}

fn run(handler: Handler, ready: mpsc::Sender<u32>) -> Result<(), String> {
    unsafe {
        if !FindWindowW(PAGEANT, PAGEANT).is_null() {
            return Err(CONFLICT.into());
        }
        let instance = GetModuleHandleW(ptr::null());
        let class = WNDCLASSW {
            hInstance: instance,
            lpszClassName: PAGEANT,
            lpfnWndProc: Some(window_proc),
            ..Default::default()
        };
        if instance.is_null() || RegisterClassW(&class) == 0 {
            return Err("could not register Pageant window class".into());
        }
        // FindWindow requires a top-level window, so leave WS_VISIBLE unset.
        let hwnd = CreateWindowExW(
            0, PAGEANT, PAGEANT, WS_POPUP, 0, 0, 0, 0,
            ptr::null_mut(), ptr::null_mut(), instance, ptr::null(),
        );
        let result = if hwnd.is_null() {
            Err("could not create Pageant window".into())
        } else if FindWindowW(PAGEANT, PAGEANT) != hwnd
            || !FindWindowExW(ptr::null_mut(), hwnd, PAGEANT, PAGEANT).is_null()
        {
            Err(CONFLICT.into())
        } else {
            let stop = handler.stop.clone();
            HANDLER.with(|slot| {
                let _ = slot.set(handler);
            });
            if ready.send(GetCurrentThreadId()).is_ok() {
                let mut msg = MSG::default();
                // GetMessage dispatches synchronous SendMessage calls itself.
                // The only queued message we need is the wakeup from Drop.
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    if GetMessageW(&mut msg, ptr::null_mut(), 0, 0) <= 0 {
                        break;
                    }
                }
            }
            Ok(())
        };
        if !hwnd.is_null() {
            DestroyWindow(hwnd);
        }
        UnregisterClassW(PAGEANT, instance);
        result
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_CLOSE | WM_SETTEXT | WM_SYSCOMMAND => 0,
        WM_COPYDATA => std::panic::catch_unwind(|| {
            HANDLER.with(|slot| {
                let handler = slot.get()?;
                if *handler.stop.borrow() {
                    return None;
                }
                // WM_COPYDATA supplies a system-marshalled descriptor valid
                // for this call. Its payload still needs full validation.
                let data = unsafe { (lparam as *const COPYDATASTRUCT).as_ref()? };
                handler.exchange(data)
            })
        })
        .ok()
        .flatten()
        .is_some() as LRESULT,
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

impl Handler {
    fn exchange(&self, data: &COPYDATASTRUCT) -> Option<()> {
        if data.dwData != COPYDATA_ID || data.cbData as usize != NAME_SIZE || data.lpData.is_null() {
            return None;
        }
        let mut name = [0u8; NAME_SIZE];
        unsafe { ptr::copy_nonoverlapping(data.lpData.cast(), name.as_mut_ptr(), NAME_SIZE) };
        if !name.starts_with(NAME_PREFIX)
            || !name[NAME_PREFIX.len()..NAME_SIZE - 1].iter().all(u8::is_ascii_hexdigit)
            || name[NAME_SIZE - 1] != 0
        {
            return None;
        }
        let view = View::open(&name, &self.user)?;
        let mut frame = view.snapshot()?;
        let len = u32::from_be_bytes(frame[..4].try_into().ok()?) as usize;
        if !(1..=frame.len() - 4).contains(&len) {
            return None;
        }
        let mut stop = self.stop.clone();
        // AgentClient already enforces the configured HTTP timeout. Dropping
        // this future on shutdown does not resubmit a pending signature.
        let reply = self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = stop.changed() => None,
                reply = pageant_request(&frame[4..4 + len], self.client.clone()) => Some(reply),
            }
        })?;
        let payload = if reply.is_empty() || reply.len() > frame.len() - 4 {
            &[SSH_AGENT_FAILURE][..]
        } else {
            &reply
        };
        frame[..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        frame[4..4 + payload.len()].copy_from_slice(payload);
        view.write(&frame[..4 + payload.len()])
    }
}

fn owned_by_user(mapping: HANDLE, user: &UserSid) -> bool {
    unsafe {
        let mut owner = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let status = GetSecurityInfo(
            mapping, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner,
            ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut descriptor,
        );
        let matches = status == 0 && !owner.is_null()
            && EqualSid(owner, user.bytes.as_ptr().cast_mut().cast()) != 0;
        if !descriptor.is_null() {
            LocalFree(descriptor);
        }
        matches
    }
}

struct View(MEMORY_MAPPED_VIEW_ADDRESS);

impl Drop for View {
    fn drop(&mut self) {
        unsafe { UnmapViewOfFile(self.0) };
    }
}

impl View {
    fn open(name: &[u8; NAME_SIZE], user: &UserSid) -> Option<Self> {
        unsafe {
            let mapping = OpenFileMappingA(FILE_MAP_WRITE | READ_CONTROL, 0, name.as_ptr());
            if mapping.is_null() {
                return None;
            }
            // Inspect and map the same handle even if the caller replaces its name.
            let view = if owned_by_user(mapping, user) {
                let address = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
                (!address.Value.is_null()).then(|| View(address))
            } else {
                None
            };
            CloseHandle(mapping);
            view
        }
    }

    fn snapshot(&self) -> Option<Vec<u8>> {
        // WIN32_MEMORY_REGION_INFORMATION.MappedPageFile is bit 3. Reject
        // file-backed mappings and images before touching their contents.
        const MAPPED_PAGE_FILE: u32 = 1 << 3;
        unsafe {
            let mut info = WIN32_MEMORY_REGION_INFORMATION::default();
            if QueryVirtualMemoryInformation(
                GetCurrentProcess(), self.0.Value, MemoryRegionInfo,
                ptr::from_mut(&mut info).cast(), size_of::<WIN32_MEMORY_REGION_INFORMATION>(),
                ptr::null_mut(),
            ) == 0
                || info.AllocationBase != self.0.Value
                || info.Anonymous.Flags & MAPPED_PAGE_FILE == 0
                || info.AllocationProtect != PAGE_READWRITE
                || !(8192..=MAX_FRAME).contains(&info.RegionSize)
            {
                return None;
            }
            // Paramiko uses 8 KiB and PuTTY uses 256 KiB. Copy once through
            // Win32 so uncommitted pages fail cleanly and parsing never
            // borrows bytes that another process can still modify.
            let mut bytes = vec![0; info.RegionSize];
            let mut read = 0;
            if ReadProcessMemory(
                GetCurrentProcess(), self.0.Value, bytes.as_mut_ptr().cast(), bytes.len(), &mut read,
            ) == 0 || read != bytes.len() {
                return None;
            }
            Some(bytes)
        }
    }

    fn write(&self, frame: &[u8]) -> Option<()> {
        let mut written = 0;
        let result = unsafe {
            WriteProcessMemory(
                GetCurrentProcess(), self.0.Value, frame.as_ptr().cast(), frame.len(), &mut written,
            )
        };
        (result != 0 && written == frame.len()).then_some(())
    }
}
