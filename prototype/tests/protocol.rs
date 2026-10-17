// SPDX-License-Identifier: LGPL-2.1-or-later
// Upstream USB traffic and protocol credited to Joshua Grisham and libfprint.
use egis_offline_core::{
    Error,
    protocol::{self, ConnectResponse},
};
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn response(body: &[u8], status: u16) -> Vec<u8> {
    let mut bytes = protocol::command(&[body, &status.to_be_bytes()].concat()).unwrap();
    bytes[..4].copy_from_slice(b"SIGE");
    bytes[8..10].fill(0);
    let sum = bytes
        .chunks(2)
        .map(|w| u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>()
        % 65535;
    bytes[8..10].copy_from_slice(&((65535 - sum) as u16).to_be_bytes());
    bytes
}

#[test]
fn replay_all_four_upstream_usb_recordings() {
    let mut counts = [0; 3];
    for line in include_str!("../fixtures/recorded-frames.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let frame = hex(fields[2]);
        match fields[1] {
            "command" => {
                assert_eq!(
                    protocol::command(&frame[14..]).unwrap(),
                    frame,
                    "{}",
                    fields[0]
                );
                counts[0] += 1;
            }
            "response" => {
                protocol::response(&frame).unwrap_or_else(|e| panic!("{}: {e:?}", fields[0]));
                counts[1] += 1;
            }
            "list" => {
                let response = protocol::response(&frame).unwrap();
                if response.status == 0x9000 {
                    let ids = protocol::list(&frame).unwrap();
                    assert!(ids.len() <= 10);
                } else {
                    assert_eq!(protocol::list(&frame), Err(Error::Status(response.status)));
                }
                counts[2] += 1;
            }
            _ => panic!("unknown record"),
        }
    }
    assert!(counts[0] > 100 && counts[1] > 100 && counts[2] > 10);
    println!("recorded commands/responses/lists: {counts:?}");
}
#[test]
fn list_status_failure_never_becomes_empty_success() {
    assert_eq!(
        protocol::list(&response(&[], 0x65fe)),
        Err(Error::Status(0x65fe))
    );
    assert_eq!(protocol::list(&response(&[], 0x9000)), Ok(vec![]));
}
#[test]
fn preserves_all_32_binary_id_bytes_and_ten_slots() {
    for zero_position in 0..32 {
        let mut id = [0x7f; 32];
        id[zero_position] = 0;
        assert_eq!(protocol::list(&response(&id, 0x9000)), Ok(vec![id]));
    }
    let mut id = [0x7f; 32];
    id[0] = 0;
    id[12] = 0;
    id[31] = 0;
    let frame = response(&[id; 10].concat(), 0x9000);
    assert_eq!(protocol::list(&frame).unwrap(), vec![id; 10]);
    assert_eq!(
        protocol::list(&response(&[id; 11].concat(), 0x9000)),
        Err(Error::Slots)
    );
}
#[test]
fn rejects_bad_checksum_declared_length_prefix_and_fragment() {
    let frame = response(&[1; 32], 0x9000);
    for len in 0..frame.len() {
        assert!(protocol::list(&frame[..len]).is_err());
    }
    let mut bad = frame.clone();
    bad[0] ^= 1;
    assert_eq!(protocol::list(&bad), Err(Error::Prefix));
    let mut bad = frame.clone();
    bad[8] ^= 1;
    assert_eq!(protocol::list(&bad), Err(Error::Checksum));
    let mut bad = frame.clone();
    bad[13] ^= 1;
    assert_eq!(protocol::list(&bad), Err(Error::Length));
    assert_eq!(
        protocol::list(&response(&[1; 33], 0x9000)),
        Err(Error::Length)
    );
    assert_eq!(protocol::list(&vec![0; 4097]), Err(Error::Oversize));
}
#[test]
fn connect_declared_certificate_size_is_bounded_before_copy() {
    let mut body = vec![0; 35 + 322];
    body[0] = 0x20;
    body[33..35].copy_from_slice(&65535u16.to_be_bytes());
    assert!(matches!(
        ConnectResponse::parse(&response(&body, 0x9000)),
        Err(Error::Length)
    ));
    for len in 0..35 {
        assert!(ConnectResponse::parse(&response(&body[..len], 0x9000)).is_err());
    }
    assert!(matches!(
        ConnectResponse::parse(&response(&body, 0x9004)),
        Err(Error::Status(0x9004))
    ));
}
