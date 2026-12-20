//! Irreversible isolation for a dedicated in-memory worker with only piped stdio.
//! The command wrappers and proxy settings of SandboxManager do not apply here.
#[cfg(any(target_os = "macos", target_os = "linux"))]
use nix::libc;
use std::io;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Copy, Clone)]
pub struct Limits {
    pub cpu_seconds: u64,
    /// Address-space ceiling on Linux. Darwin aliases RLIMIT_AS to RLIMIT_RSS
    /// and does not enforce a virtual memory ceiling. Bound the engine heap too.
    pub memory_bytes: u64,
}

/// Enter before reading any untrusted input. Start with a clean environment
/// and three trusted pipes. On error exit immediately, even partial changes
/// cannot be undone. The parent must enforce wall time and bound output.
///
/// # Safety
/// Call in a fresh worker with no concurrent descriptor access or thread
/// creation during entry. There must be no live owners or
/// borrowers of descriptors above 2. All such inherited descriptors are closed.
pub unsafe fn enter(limits: Limits) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        #[cfg(target_os = "linux")]
        use linux as platform;
        #[cfg(target_os = "macos")]
        use macos as platform;
        if [limits.cpu_seconds, limits.memory_bytes]
            .iter()
            .any(|&v| v == 0 || v >= libc::RLIM_INFINITY)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "strict entry requires positive finite CPU seconds and memory bytes",
            ));
        }
        platform::check_threads()?;
        for fd in 0..3 {
            let mut stat = std::mem::zeroed();
            check(libc::fstat(fd, &mut stat) as i64, "inspect stdio")?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("strict entry needs a pipe on fd {fd}; pipe stdin, stdout and stderr"),
                ));
            }
        }
        platform::close_extra()?;
        for (resource, value, name) in [
            (libc::RLIMIT_CPU, limits.cpu_seconds, "limit CPU"),
            #[cfg(target_os = "linux")]
            (libc::RLIMIT_AS, limits.memory_bytes, "limit memory"),
            (libc::RLIMIT_NPROC, 1, "limit processes"),
            (libc::RLIMIT_CORE, 0, "disable core dumps"),
        ] {
            let bounds = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            check(libc::setrlimit(resource, &bounds) as i64, name)?;
        }
        platform::restrict()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "strict sandbox requires macOS or Linux; use a supported worker",
    ))
}

fn check(result: i64, step: &str) -> io::Result<()> {
    if result < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!(
                "strict sandbox could not {step}: {e}; verify OS support and worker permissions"
            ),
        ));
    }
    Ok(())
}

fn single(count: usize) -> io::Result<()> {
    if count != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("strict sandbox found {count} threads; enter before starting worker threads"),
        ));
    }
    Ok(())
}
