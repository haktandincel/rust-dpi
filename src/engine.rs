
use anyhow::{anyhow, Context, Result};
use libloading::Library;
use std::ffi::{c_char, c_void, CString};
use std::path::PathBuf;

use crate::packet;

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

pub fn start() -> Result<()> {
    let dll_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("driver")
        .join("WinDivert.dll");

    let library = unsafe { Library::new(&dll_path) }
        .context("WinDivert DLL yüklenemedi")?;

    unsafe {
        let open: OpenFn = *library.get(b"WinDivertOpen\0")?;
        let recv: RecvFn = *library.get(b"WinDivertRecv\0")?;
        let send: SendFn = *library.get(b"WinDivertSend\0")?;
        let close: CloseFn = *library.get(b"WinDivertClose\0")?;

        let filter = CString::new("true")?;

        let handle = open(filter.as_ptr(), 0, 0, 0);

        if handle.is_null() || handle as isize == -1 {
            return Err(anyhow!(
                "WinDivert açılamadı: {}",
                std::io::Error::last_os_error()
            ));
        }

        println!("\n========== RustDPI v0.2 ==========");
        println!("Packet Analyzer aktif.");
        println!("Çıkmak için CTRL+C.");
        println!("==================================\n");

        let mut buffer = vec![0u8; 65535];
        let mut address = [0u64; 8];
        let mut count: u64 = 0;

        loop {
            let mut received = 0u32;

            let result = recv(
                handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut received,
                address.as_mut_ptr() as *mut c_void,
            );

            if result == 0 {
                let error = std::io::Error::last_os_error();
                let _ = close(handle);
                return Err(anyhow!("Paket alınamadı: {error}"));
            }

            count += 1;

            let outbound = (address[1] & (1 << 17)) != 0;
            let direction = if outbound { "OUT" } else { "IN " };

            if let Some(info) =
                packet::analyze(&buffer[..received as usize])
            {
                println!(
                    "\n[{}] #{} {}",
                    direction, count, info.protocol
                );

                match (info.source_port, info.destination_port) {
                    (Some(src), Some(dst)) => {
                        println!("  Source      : {}:{}", info.source, src);
                        println!("  Destination : {}:{}", info.destination, dst);
                    }
                    _ => {
                        println!("  Source      : {}", info.source);
                        println!("  Destination : {}", info.destination);
                    }
                }

                println!("  Size        : {} bytes", info.size);

                if let Some(sni) = info.tls_sni {
                    println!("  TLS SNI     : {}", sni);
                }
            }

            let mut sent = 0u32;

            let send_result = send(
                handle,
                buffer.as_ptr() as *const c_void,
                received,
                &mut sent,
                address.as_ptr() as *const c_void,
            );

            if send_result == 0 || sent != received {
                let error = std::io::Error::last_os_error();
                let _ = close(handle);
                return Err(anyhow!("Paket gönderilemedi: {error}"));
            }
        }
    }
}
