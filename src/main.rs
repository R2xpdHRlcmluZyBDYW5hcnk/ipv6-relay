mod config;
mod daemon;
mod dhcp;
mod kernel;
mod logging;
mod mirror;
mod platform;
mod policy;
mod router;
mod sockets;

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use log::{error, warn};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use socket2::{Domain, Socket, Type};

#[derive(Default)]
struct Args {
    config: Option<PathBuf>,
    level: Option<i64>,
    foreground: bool,
    version: bool,
    help: bool,
}

impl Args {
    fn parse(mut values: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut args = Self::default();
        while let Some(value) = values.next() {
            let Some(option) = value.to_str() else {
                bail!("invalid option {:?}", value);
            };
            if option == "--" || option == "-" || !option.starts_with('-') {
                break;
            }
            let option = option.strip_prefix("--").unwrap_or(&option[1..]);
            let (name, inline) = option
                .split_once('=')
                .map_or((option, None), |(key, value)| (key, Some(value)));
            let mut argument = || {
                inline
                    .map(OsString::from)
                    .or_else(|| values.next())
                    .with_context(|| format!("flag needs an argument: -{name}"))
            };
            match name {
                "c" => args.config = Some(PathBuf::from(argument()?)),
                "l" => {
                    args.level = Some(
                        argument()?
                            .to_string_lossy()
                            .parse()
                            .context("invalid log level")?,
                    )
                }
                "f" => args.foreground = bool_arg(inline)?,
                "v" => args.version = bool_arg(inline)?,
                "h" | "help" => args.help = bool_arg(inline)?,
                _ => bail!("flag provided but not defined: -{name}"),
            }
        }
        Ok(args)
    }
}

fn bool_arg(inline: Option<&str>) -> Result<bool> {
    match inline {
        None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        Some(value) => bail!("invalid boolean {value:?}"),
    }
}

fn usage(program: &str) {
    eprintln!(
        "== {program} Usage ==\n\
        Lightweight IPv6 Relay Daemon (DHCPv6/RA/NDP relay)\n\n\
        \t-c <file>\tRead JSON configuration from <file>\n\
        \t-l <int>\tSpecify log level 0..7 (default {})\n\
        \t-f\t\tLog to stderr instead of syslog\n\
        \t-v\t\tPrint version and exit\n\
        \t-h\t\tPrint this help text and exit",
        logging::DEFAULT_LEVEL
    );
}

fn main() -> ExitCode {
    let mut values = env::args_os();
    let program = values.next().unwrap_or_else(|| "ipv6-relay".into());
    let program = program.to_string_lossy();
    let mut values = values.peekable();
    if values.peek().is_none() {
        usage(&program);
        return ExitCode::from(1);
    }
    let args = match Args::parse(values) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("{err:#}");
            usage(&program);
            return ExitCode::from(2);
        }
    };
    if args.version {
        println!("{program} v{}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.help {
        usage(&program);
        return ExitCode::SUCCESS;
    }
    logging::init(args.foreground);
    if let Some(level) = args.level {
        logging::set_level(level);
    }
    if !nix::unistd::geteuid().is_root() {
        eprintln!(
            "Not running as root - relying on CAP_NET_RAW/CAP_NET_ADMIN/CAP_NET_BIND_SERVICE"
        );
    }
    let Some(config) = args.config.filter(|path| !path.as_os_str().is_empty()) else {
        error!("No configuration file specified. Use -c <file>");
        return ExitCode::from(2);
    };
    if Socket::new(Domain::IPV6, Type::DGRAM, None).is_err() {
        error!("IPv6 is not enabled on this system");
        return ExitCode::from(4);
    }
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding") {
        Ok(value) if value.trim() != "1" => {
            warn!("Enable net.ipv6.conf.all.forwarding to forward IPv6 data traffic")
        }
        Err(err) => warn!("Cannot read net.ipv6.conf.all.forwarding: {err}"),
        _ => {}
    }
    let signals = match relay_signals() {
        Ok(signals) => signals,
        Err(err) => {
            error!("Unable to set up signals: {err:#}");
            return ExitCode::from(4);
        }
    };
    let mut relay = match daemon::Daemon::new(config, args.level.is_some(), signals) {
        Ok(relay) => relay,
        Err(err) => {
            error!("Unable to start netlink monitor: {err:#}");
            return ExitCode::from(4);
        }
    };
    if let Err(err) = relay.reload() {
        error!("Unable to load relay configuration: {err:#}");
        return ExitCode::from(2);
    }
    if let Err(err) = relay.run() {
        error!("Relay event loop failed: {err:#}");
        return ExitCode::from(4);
    }
    ExitCode::SUCCESS
}

fn relay_signals() -> Result<SignalFd> {
    let mut mask = SigSet::empty();
    for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM] {
        mask.add(signal);
    }
    mask.thread_block().context("block relay signals")?;
    SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        .context("create signal fd")
}
