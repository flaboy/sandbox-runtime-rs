//! Run each irreversible probe in a fresh, single-threaded executable.
use nix::libc;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        io::IntoRawFd,
        net::{UnixListener, UnixStream},
        process::ExitStatusExt,
    },
    process::{Command, Stdio},
};

fn main() {
    if let Ok(mode) = std::env::var("SRT_STRICT_TEST_PROBE") {
        return probe(&mode);
    }
    let dir = tempfile::tempdir().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _unix = UnixListener::bind(dir.path().join("socket")).unwrap();
    for mode in ["null-stdin", "isolate", "threads", "cpu"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .current_dir(dir.path())
            .env_clear()
            .env("SRT_STRICT_TEST_PROBE", mode)
            .env("TCP", tcp.local_addr().unwrap().to_string())
            .stdin(if mode == "null-stdin" {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut input) = child.stdin.take() {
            input.write_all(b"hello").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let message = String::from_utf8_lossy(&out.stderr);
        if mode == "cpu" {
            assert!(
                matches!(out.status.signal(), Some(libc::SIGKILL | libc::SIGXCPU)),
                "{message}"
            );
        } else {
            assert!(out.status.success(), "{mode}: {} {message}", out.status);
            if mode == "isolate" {
                assert_eq!(out.stdout, b"hello");
                assert_eq!(message, "ok");
            }
        }
    }
}

fn probe(mode: &str) {
    if mode == "null-stdin" {
        let error = enter().expect_err("strict entry accepted non-pipe stdin");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("pipe on fd 0"), "{error}");
        return;
    }
    let tcp = std::env::var("TCP").unwrap();
    let parent = unsafe { libc::getppid() };
    fs::write("secret", "data").unwrap();
    let extra = fs::File::open("secret").unwrap().into_raw_fd();
    TcpStream::connect(&tcp).unwrap();
    UnixStream::connect("socket").unwrap();
    assert_eq!(unsafe { libc::kill(parent, 0) }, 0);
    assert!(Command::new("/usr/bin/true").status().unwrap().success());
    if mode == "threads" {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let b = barrier.clone();
        let worker = std::thread::spawn(move || {
            b.wait();
        });
        assert!(enter().is_err());
        barrier.wait();
        return worker.join().unwrap();
    }
    #[cfg(target_os = "linux")]
    let (addr, mut count) = {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let addr =
            SocketAddr::from_abstract_name(format!("srt-check-{}", std::process::id())).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        drop(UnixStream::connect_addr(&addr).unwrap());
        drop(listener.accept().unwrap());
        drop(listener);
        let mut count: libc::c_int = 0;
        assert_eq!(
            unsafe { libc::ioctl(0, libc::FIONREAD, &mut count as *mut libc::c_int) },
            0
        );
        (addr, count)
    };
    enter().unwrap();
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            unsafe { libc::ioctl(0, libc::FIONREAD, &mut count as *mut libc::c_int) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            UnixStream::connect_addr(&addr).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            UnixListener::bind_addr(&addr).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(unsafe { libc::kill(parent, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
    if mode == "cpu" {
        let started = std::time::Instant::now();
        while started.elapsed().as_secs() < 5 {
            std::hint::spin_loop();
        }
        panic!("CPU limit did not stop the process");
    }
    assert!(fs::read("secret").is_err());
    assert!(fs::metadata("secret").is_err());
    assert!(fs::write("secret", "bad").is_err());
    assert!(fs::write("new", "bad").is_err());
    assert!(unsafe { libc::read(extra, (&mut 0u8 as *mut u8).cast(), 1) } < 0);
    assert!(TcpStream::connect(&tcp).is_err());
    assert!(UnixStream::connect("socket").is_err());
    assert!(unsafe { libc::kill(parent, 0) } < 0);
    assert!(Command::new("/usr/bin/true").status().is_err());
    unsafe {
        match libc::fork() {
            0 => libc::_exit(1),
            -1 => (),
            _ => panic!("sandbox allowed fork"),
        }
    }
    #[cfg(target_os = "linux")]
    unsafe {
        for number in [
            libc::SYS_clone3,
            libc::SYS_process_vm_readv,
            libc::SYS_ptrace,
            libc::SYS_execve,
            libc::SYS_openat,
            libc::SYS_socket,
        ] {
            assert_eq!(libc::syscall(number, 0, 0, 0, 0, 0, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        assert_eq!(
            libc::mmap(
                std::ptr::null_mut(),
                1024 * 1024 * 1024,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0
            ),
            libc::MAP_FAILED
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOMEM)
        );
    }
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    print!("{input}");
    eprint!("ok");
}

fn enter() -> std::io::Result<()> {
    unsafe {
        sandbox_runtime::strict::enter(sandbox_runtime::strict::Limits {
            cpu_seconds: 1,
            memory_bytes: 512 * 1024 * 1024,
        })
    }
}
