use anyhow::{anyhow, Context, Result};
use libloading::Library;
use std::ffi::{c_char, c_void, CString};
use std::path::PathBuf;

use crate::bypass;

type Handle = *mut c_void;

type OpenFn = unsafe extern "system" fn(
    *const c_char, i32, i16, u64
) -> Handle;

type RecvFn = unsafe extern "system" fn(
    Handle, *mut c_void, u32, *mut u32, *mut c_void
) -> i32;

type SendFn = unsafe extern "system" fn(
    Handle, *const c_void, u32, *mut u32, *const c_void
) -> i32;

type CloseFn = unsafe extern "system" fn(Handle) -> i32;

/// Only outgoing TCP packets that carry data to HTTP / HTTPS.
/// Everything else never reaches us and flows untouched.
const FILTER: &str =
    "outbound and tcp.PayloadLength > 0 and (tcp.DstPort == 80 or tcp.DstPort == 443)";

struct WinDivert {
    recv: RecvFn,
    send: SendFn,
    handle: Handle,
}

/// Finds WinDivert.dll: first in `driver/` next to the exe (release layout),
/// then in the project's `driver/` folder (cargo run).
fn windivert_dll() -> PathBuf {
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from))
    {
        let beside_exe = dir.join("driver").join("WinDivert.dll");
        if beside_exe.exists() {
            return beside_exe;
        }
    }

    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("driver")
        .join("WinDivert.dll")
}

pub fn start(fake_ttl: u8) -> Result<()> {
    let dll_path = windivert_dll();

    let library = unsafe { Library::new(&dll_path) }
        .context("WinDivert DLL yüklenemedi")?;

    let (open, close, recv, send) = unsafe {
        let open: OpenFn = *library.get(b"WinDivertOpen\0")?;
        let recv: RecvFn = *library.get(b"WinDivertRecv\0")?;
        let send: SendFn = *library.get(b"WinDivertSend\0")?;
        let close: CloseFn = *library.get(b"WinDivertClose\0")?;
        (open, close, recv, send)
    };

    let filter = CString::new(FILTER)?;
    let handle = unsafe { open(filter.as_ptr(), 0, 0, 0) };

    if handle.is_null() || handle as isize == -1 {
        return Err(anyhow!(
            "WinDivert açılamadı (yönetici olarak çalıştırın): {}",
            std::io::Error::last_os_error()
        ));
    }

    println!("\n========== RustDPI v0.3 ==========");
    println!("DPI bypass aktif: TLS SNI / HTTP Host bölünüyor.");
    println!("Çıkmak için CTRL+C.");
    println!("==================================\n");

    let divert = WinDivert { recv, send, handle };
    let result = run(&divert, fake_ttl);

    unsafe { close(handle) };
    result
}

fn run(divert: &WinDivert, fake_ttl: u8) -> Result<()> {
    let mut buffer = vec![0u8; 65535];
    let mut address = [0u64; 8];
    let mut count: u64 = 0;

    loop {
        let mut received = 0u32;

        let ok = unsafe {
            (divert.recv)(
                divert.handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut received,
                address.as_mut_ptr() as *mut c_void,
            )
        };

        if ok == 0 {
            return Err(anyhow!(
                "Paket alınamadı: {}",
                std::io::Error::last_os_error()
            ));
        }

        count += 1;
        let packet = &buffer[..received as usize];

        match bypass::split_packet(packet, fake_ttl) {
            Some(split) => {
                println!(
                    "[#{count}] {} bölündü: {} + {} bayt",
                    split.reason,
                    split.head.len(),
                    split.tail.len(),
                );

                // Decoy first, then the tail, then the head (reverse frag).
                send_packet(divert, &split.fake, &address)?;
                send_packet(divert, &split.tail, &address)?;
                send_packet(divert, &split.head, &address)?;
            }
            None => {
                send_packet(divert, packet, &address)?;
            }
        }
    }
}

fn send_packet(
    divert: &WinDivert,
    data: &[u8],
    address: &[u64; 8],
) -> Result<()> {
    let mut sent = 0u32;

    let ok = unsafe {
        (divert.send)(
            divert.handle,
            data.as_ptr() as *const c_void,
            data.len() as u32,
            &mut sent,
            address.as_ptr() as *const c_void,
        )
    };

    if ok == 0 || sent as usize != data.len() {
        return Err(anyhow!(
            "Paket gönderilemedi: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}
