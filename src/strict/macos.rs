use super::*;
use std::{
    ffi::CStr,
    mem::{size_of, zeroed},
    ptr,
};

#[link(name = "sandbox")]
extern "C" {
    fn sandbox_init(profile: *const libc::c_char, flags: u64, error: *mut *mut libc::c_char)
        -> i32;
    fn sandbox_free_error(error: *mut libc::c_char);
}

pub(super) unsafe fn check_threads() -> io::Result<()> {
    let mut info: libc::proc_taskinfo = zeroed();
    let size = size_of::<libc::proc_taskinfo>() as i32;
    let got = libc::proc_pidinfo(
        libc::getpid(),
        libc::PROC_PIDTASKINFO,
        0,
        (&mut info as *mut libc::proc_taskinfo).cast(),
        size,
    );
    if got != size {
        return check(-1, "inspect worker threads with proc_pidinfo");
    }
    single(info.pti_threadnum as usize)
}

pub(super) unsafe fn close_extra() -> io::Result<()> {
    // Inspect actual open descriptors, including those above a lowered soft limit.
    let mut slots = vec![zeroed::<libc::proc_fdinfo>(); 64];
    loop {
        let size = (slots.len() * size_of::<libc::proc_fdinfo>()) as i32;
        let got = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            slots.as_mut_ptr().cast(),
            size,
        );
        if got <= 0 {
            return check(-1, "list worker descriptors");
        }
        if got == size {
            slots.resize(slots.len() * 2, zeroed());
            continue;
        }
        for entry in &slots[..got as usize / size_of::<libc::proc_fdinfo>()] {
            if entry.proc_fd > 2 {
                check(
                    libc::close(entry.proc_fd) as i64,
                    "close inherited descriptor",
                )?;
            }
        }
        return Ok(());
    }
}

pub(super) unsafe fn restrict() -> io::Result<()> {
    let mut error = ptr::null_mut();
    let result = sandbox_init(c"(version 1)(deny default)".as_ptr(), 0, &mut error);
    if result == 0 {
        return Ok(());
    }
    let reason = if error.is_null() {
        io::Error::last_os_error().to_string()
    } else {
        let text = CStr::from_ptr(error).to_string_lossy().into_owned();
        sandbox_free_error(error);
        text
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied,format!("Seatbelt initialization failed: {reason}; verify the worker can install a sandbox profile on this macOS version")))
}
