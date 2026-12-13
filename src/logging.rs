use std::fmt::Write;
use std::os::unix::net::UnixDatagram;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use log::{Level, LevelFilter, Log, Metadata, Record};

pub const DEFAULT_LEVEL: u8 = 4;
static LOGGER: Logger = Logger {
    level: AtomicU8::new(DEFAULT_LEVEL),
    socket: OnceLock::new(),
};

pub fn init(foreground: bool) {
    if foreground {
        eprintln!("Logging to stderr");
    } else {
        let connect = || {
            let socket = UnixDatagram::unbound()?;
            socket.connect("/dev/log")?;
            socket.set_nonblocking(true)?;
            Ok::<_, std::io::Error>(socket)
        };
        match connect() {
            Ok(socket) => {
                let _ = LOGGER.socket.set(socket);
            }
            Err(err) => eprintln!("openlog: {err}"),
        }
    }
    log::set_logger(&LOGGER).expect("initialize logger once");
    log::set_max_level(LevelFilter::Debug);
}

pub fn set_level(level: i64) {
    let level = (level & 7) as u8;
    LOGGER.level.store(level, Ordering::Relaxed);
    eprintln!("Log level set to {level}");
}

struct Logger {
    level: AtomicU8,
    socket: OnceLock<UnixDatagram>,
}

fn priority(level: Level) -> u8 {
    match level {
        Level::Error => 3,
        Level::Warn => 4,
        Level::Info => 6,
        Level::Debug | Level::Trace => 7,
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("ipv6_relay")
            && priority(metadata.level()) <= self.level.load(Ordering::Relaxed)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Some(socket) = self.socket.get() {
            let mut message = format!(
                "<{}>ipv6-relay[{}]: ",
                24 + priority(record.level()),
                std::process::id()
            );
            let _ = write!(message, "{}", record.args());
            if socket.send(message.as_bytes()).is_ok() {
                return;
            }
        }
        eprintln!("{}", record.args());
    }

    fn flush(&self) {}
}
