// SPDX-License-Identifier: LGPL-2.1-or-later
//! Tiny wire oracle for the private test compositor, never the desktop.
//! Protocol declarations credit Maximilian Seidler (see the retained XML).
use std::{
    io::{self, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

fn frame(id: u32, opcode: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(body.len() + 8);
    bytes.extend_from_slice(&id.to_ne_bytes());
    bytes.extend_from_slice(&(((body.len() + 8) as u32) << 16 | u32::from(opcode)).to_ne_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn number(body: &[u8], offset: usize) -> io::Result<u32> {
    body.get(offset..offset + 4)
        .and_then(|v| <[u8; 4]>::try_from(v).ok())
        .map(u32::from_ne_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short Wayland argument"))
}

fn string(value: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(value.len() as u32 + 1).to_ne_bytes());
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn status(path: &Path) -> io::Result<bool> {
    match std::fs::read_to_string(path)?.trim() {
        "locked" => Ok(true),
        "unlocked" => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "fixture disconnected",
        )),
    }
}

fn refresh(
    stream: &mut UnixStream,
    path: &Path,
    notification: Option<u32>,
    old: &mut bool,
) -> io::Result<()> {
    let now = status(path)?;
    if now != *old {
        if let Some(id) = notification {
            stream.write_all(&frame(id, if now { 0 } else { 1 }, &[]))?;
        }
        *old = now;
    }
    Ok(())
}

fn connection(mut stream: UnixStream, state: PathBuf) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let mut input = Vec::new();
    let mut registry = None;
    let mut notifier = None;
    let mut notification = None;
    let mut locked = status(&state)?;
    loop {
        refresh(&mut stream, &state, notification, &mut locked)?;
        let mut chunk = [0; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(count) => input.extend_from_slice(&chunk[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        if input.len() > 262144 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized Wayland fixture request",
            ));
        }
        while input.len() >= 8 {
            let object = number(&input, 0)?;
            let header = number(&input, 4)?;
            let size = (header >> 16) as usize;
            let opcode = (header & 0xffff) as u16;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Wayland fixture frame",
                ));
            }
            if input.len() < size {
                break;
            }
            let bytes: Vec<u8> = input.drain(..size).collect();
            let body = &bytes[8..];
            // A sync fence observes the latest fixture state before done.
            refresh(&mut stream, &state, notification, &mut locked)?;
            if object == 1 && opcode == 1 {
                let id = number(body, 0)?;
                registry = Some(id);
                let mut global = 1_u32.to_ne_bytes().to_vec();
                global.extend_from_slice(&string("hyprland_lock_notifier_v1"));
                global.extend_from_slice(&1_u32.to_ne_bytes());
                stream.write_all(&frame(id, 0, &global))?;
            } else if object == 1 && opcode == 0 {
                let callback = number(body, 0)?;
                stream.write_all(&frame(callback, 0, &1_u32.to_ne_bytes()))?;
                stream.write_all(&frame(1, 1, &callback.to_ne_bytes()))?;
            } else if registry == Some(object) && opcode == 0 {
                if number(body, 0)? != 1 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let length = number(body, 4)? as usize;
                let interface = body.get(8..8 + length).ok_or(io::ErrorKind::InvalidData)?;
                if interface != b"hyprland_lock_notifier_v1\0" {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let version_offset = 8 + length.div_ceil(4) * 4;
                if number(body, version_offset)? != 1 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                notifier = Some(number(body, version_offset + 4)?);
            } else if notifier == Some(object) && opcode == 1 {
                let id = number(body, 0)?;
                notification = Some(id);
                if locked {
                    stream.write_all(&frame(id, 0, &[]))?;
                }
            } else if notifier == Some(object) && opcode == 0 {
                notifier = None;
            } else if notification == Some(object) && opcode == 0 {
                notification = None;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected Wayland fixture request",
                ));
            }
        }
    }
}

/// Run only from a child test process copied to /usr/bin/Hyprland inside the
/// private namespace, so SO_PEERCRED and immutable-executable guards stay real.
pub fn serve(path: &Path, state_path: &Path) -> ! {
    std::fs::create_dir_all(path.parent().expect("fixture socket parent")).unwrap();
    let listener = UnixListener::bind(path).unwrap();
    for stream in listener.incoming() {
        let stream = stream.unwrap();
        let state = state_path.to_owned();
        std::thread::spawn(move || {
            let _ = connection(stream, state);
        });
    }
    unreachable!("fixture compositor listener ended")
}
