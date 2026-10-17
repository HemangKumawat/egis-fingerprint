// SPDX-License-Identifier: LGPL-2.1-or-later
//! systemd liveness only. The timer never polls or arms the fingerprint device.
use std::{
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    },
    time::Duration,
};

fn socket(address: &str) -> io::Result<UnixDatagram> {
    let address = if let Some(name) = address.strip_prefix('@') {
        SocketAddr::from_abstract_name(name.as_bytes())?
    } else {
        SocketAddr::from_pathname(address)?
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_write_timeout(Some(Duration::from_millis(250)))?;
    socket.connect_addr(&address)?;
    Ok(socket)
}

fn start(address: &str, interval: Duration) -> io::Result<tokio::task::JoinHandle<()>> {
    let socket = socket(address)?;
    // A successful send means a responsive daemon event loop, not a claim of
    // device readiness or a successful biometric operation.
    Ok(tokio::spawn(async move {
        let mut ticks = tokio::time::interval(interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if let Err(error) = socket.send(b"WATCHDOG=1") {
                eprintln!("Egis systemd watchdog notification failed: {error}");
                break;
            }
        }
    }))
}

pub fn start_from_environment() -> io::Result<Option<tokio::task::JoinHandle<()>>> {
    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(None);
    };
    let Some(micros) = std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return Ok(None);
    };
    if micros < 1_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watchdog interval must be at least one second",
        ));
    }
    if let Ok(pid) = std::env::var("WATCHDOG_PID")
        && pid.parse::<u32>().ok() != Some(std::process::id())
    {
        return Ok(None);
    }
    let address = address
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid notify socket"))?;
    // Three heartbeat opportunities before WatchdogSec. No extra daemon/thread.
    start(address, Duration::from_micros(micros / 3)).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "current_thread")]
    async fn native_notify_datagram_is_sent_without_any_usb_backend() {
        let name = format!("egis-watchdog-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let receiver = UnixDatagram::bind_addr(&address).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let task = start(&format!("@{name}"), Duration::from_millis(10)).unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        let mut bytes = [0; 64];
        let length = receiver.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], b"WATCHDOG=1");
        task.abort();
    }
}
