use super::*;
use libc::*;
use std::mem::size_of;

pub(super) fn check_threads() -> io::Result<()> {
    let count = std::fs::read_dir("/proc/self/task")
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|_| ()))
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "strict thread inspection failed: {e}; mount procfs for worker initialization"
                ),
            )
        })?;
    single(count.len())
}

pub(super) unsafe fn close_extra() -> io::Result<()> {
    check(
        syscall(SYS_close_range, 3u32, u32::MAX, 0),
        "close inherited descriptors via close_range",
    )
}

pub(super) unsafe fn restrict() -> io::Result<()> {
    check(
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) as i64,
        "disable process inspection",
    )?;
    check(
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as i64,
        "enable no_new_privs",
    )?;
    landlock()?;
    seccomp()
}

unsafe fn landlock() -> io::Result<()> {
    // ABI 6 covers filesystem rights through IOCTL_DEV, TCP bind/connect,
    // and scoping of abstract Unix sockets and signals. No allow rules.
    #[repr(C)]
    struct Ruleset {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    let abi = syscall(
        SYS_landlock_create_ruleset,
        std::ptr::null::<Ruleset>(),
        0usize,
        1,
    );
    check(abi, "query Landlock ABI (requires ABI >= 6)")?;
    if abi < 6 {
        return Err(io::Error::new(io::ErrorKind::Unsupported,format!("strict sandbox found Landlock ABI {abi}; use a kernel with Landlock ABI 6 or higher")));
    }
    let rules = Ruleset {
        handled_access_fs: (1 << 16) - 1,
        handled_access_net: 3,
        scoped: 3,
    };
    let fd = syscall(SYS_landlock_create_ruleset, &rules, size_of::<Ruleset>(), 0);
    check(fd, "create deny-all Landlock ruleset")?;
    let result = check(
        syscall(SYS_landlock_restrict_self, fd, 0),
        "apply Landlock ruleset",
    );
    let closed = check(close(fd as i32) as i64, "close Landlock ruleset");
    result.and(closed)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe fn seccomp() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "strict seccomp requires an x86_64 or aarch64 Linux worker",
    ))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe fn seccomp() -> io::Result<()> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    fn load(offset: u32) -> sock_filter {
        sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }
    fn compare(value: u32, jt: u8, jf: u8) -> sock_filter {
        sock_filter {
            code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            jt,
            jf,
            k: value,
        }
    }
    fn verdict(value: u32) -> sock_filter {
        sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: value,
        }
    }
    // seccomp_data.arch is at byte 4 and nr at byte 0. Exact syscall
    // comparisons also reject x32 numbers with __X32_SYSCALL_BIT set.
    let mut program = vec![
        load(4),
        compare(ARCH, 1, 0),
        verdict(SECCOMP_RET_KILL_PROCESS),
        load(0),
    ];
    // Only pipes remain and no permitted operation can acquire another fd.
    for number in [
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_close,
        SYS_brk,
        SYS_mmap,
        SYS_munmap,
        SYS_mremap,
        SYS_mprotect,
        SYS_madvise,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_futex,
        SYS_sched_yield,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_gettimeofday,
        SYS_getrandom,
        SYS_getpid,
        SYS_gettid,
        SYS_exit,
        SYS_exit_group,
    ] {
        program.push(compare(number as u32, 0, 1));
        program.push(verdict(SECCOMP_RET_ALLOW));
    }
    program.push(verdict(SECCOMP_RET_ERRNO | EPERM as u32));
    let filter = sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    check(
        syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter),
        "install strict seccomp filter",
    )
}
