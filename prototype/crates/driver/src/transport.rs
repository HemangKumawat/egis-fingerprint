// SPDX-License-Identifier: LGPL-2.1-or-later
// Egis USB control requests/endpoints from Joshua Grisham's LGPL !547 driver.
// Copyright (C) 2026 Hemang Kumawat. WITHOUT ANY WARRANTY.
use crate::{Cancellation, Error, Result, bounded};
use nusb::{
    Device, Interface,
    transfer::{Buffer, Bulk, ControlIn, ControlType, In, Interrupt, Out, Recipient},
};
use std::{future::Future, time::Duration};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    pub vendor: bool,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}
/// The same actor uses usbfs and offline test transports. No production replay
/// backend is compiled into the daemon; transport errors never become matches.
pub trait Transport: Send {
    fn open(
        &mut self,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> impl Future<Output = Result<()>> + Send;
    fn control(
        &mut self,
        setup: Control,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
    fn exchange(
        &mut self,
        frame: &[u8],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
    fn interrupt(
        &mut self,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
    /// Drop interface/device ownership, cancelling queued nusb endpoints. A new
    /// full init/connect is required after every aborted transfer, never a stale
    /// completion in a new attempt.
    fn close(&mut self);
}

/// Creation is inert. Only Transport::open enumerates or opens real USB.
#[derive(Default)]
pub struct UsbTransport {
    device: Option<Device>,
    interface: Option<Interface>,
}
impl UsbTransport {
    pub fn new() -> Self {
        Self::default()
    }
}
impl Transport for UsbTransport {
    async fn open(&mut self, deadline: Instant, cancel: &Cancellation) -> Result<()> {
        if self.interface.is_some() {
            return Ok(());
        }
        let matches = bounded(cancel, deadline, async {
            let devices = nusb::list_devices()
                .await
                .map_err(|e| Error::Usb(e.to_string()))?;
            Ok(devices
                .filter(|d| d.vendor_id() == 0x1c7a && d.product_id() == 0x0582)
                .collect::<Vec<_>>())
        })
        .await?;
        if matches.is_empty() {
            return Err(Error::NoDevice);
        }
        if matches.len() != 1 {
            return Err(Error::AmbiguousDevice);
        }
        let device = bounded(cancel, deadline, async {
            matches[0]
                .open()
                .await
                .map_err(|e| Error::Usb(e.to_string()))
        })
        .await?;
        // Joshua Grisham's egismoc open resets before claiming. Cold opens,
        // resume and actor replacement must clear sensor-side queued replies;
        // cancelling host URBs alone does not clear that device queue.
        let bus_id = matches[0].bus_id().to_owned();
        let port_chain = matches[0].port_chain().to_vec();
        bounded(cancel, deadline, async {
            device.reset().await.map_err(|e| Error::Usb(e.to_string()))
        })
        .await?;
        // nusb documents the old handle as unusable after reset. Re-enumerate
        // once, bounded by the same open deadline, and reopen only this port.
        drop(device);
        let device = bounded(cancel, deadline, async {
            let mut devices = nusb::list_devices()
                .await
                .map_err(|e| Error::Usb(e.to_string()))?
                .filter(|d| {
                    d.vendor_id() == 0x1c7a
                        && d.product_id() == 0x0582
                        && d.bus_id() == bus_id
                        && d.port_chain() == port_chain
                });
            let info = devices.next().ok_or(Error::NoDevice)?;
            if devices.next().is_some() {
                return Err(Error::AmbiguousDevice);
            }
            info.open().await.map_err(|e| Error::Usb(e.to_string()))
        })
        .await?;
        let interface = bounded(cancel, deadline, async {
            device
                .claim_interface(0)
                .await
                .map_err(|e| Error::Usb(e.to_string()))
        })
        .await?;
        // Descriptor validation happens before any Egis command is sent.
        interface
            .endpoint::<Bulk, Out>(0x02)
            .map_err(|e| Error::Usb(e.to_string()))?;
        interface
            .endpoint::<Bulk, In>(0x81)
            .map_err(|e| Error::Usb(e.to_string()))?;
        interface
            .endpoint::<Interrupt, In>(0x83)
            .map_err(|e| Error::Usb(e.to_string()))?;
        self.device = Some(device);
        self.interface = Some(interface);
        Ok(())
    }
    async fn control(
        &mut self,
        setup: Control,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<Vec<u8>> {
        let device = self.device.as_ref().ok_or(Error::NotReady)?;
        bounded(cancel, deadline, async {
            device
                .control_in(
                    ControlIn {
                        control_type: if setup.vendor {
                            ControlType::Vendor
                        } else {
                            ControlType::Standard
                        },
                        recipient: Recipient::Device,
                        request: setup.request,
                        value: setup.value,
                        index: setup.index,
                        length: setup.length,
                    },
                    Duration::from_secs(5),
                )
                .await
                .map_err(|e| Error::Usb(e.to_string()))
        })
        .await
    }
    async fn exchange(
        &mut self,
        frame: &[u8],
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<Vec<u8>> {
        if frame.len() < 14 || frame.len() > egis_offline_core::protocol::MAX_FRAME {
            return Err(Error::Protocol("outgoing frame bounds"));
        }
        let interface = self.interface.as_ref().ok_or(Error::NotReady)?;
        // Per-command endpoint objects guarantee pending URBs are cancelled on
        // drop. No read queue or transfer buffer crosses attempt generations.
        let mut output = interface
            .endpoint::<Bulk, Out>(0x02)
            .map_err(|e| Error::Usb(e.to_string()))?;
        let mut input = interface
            .endpoint::<Bulk, In>(0x81)
            .map_err(|e| Error::Usb(e.to_string()))?;
        output.submit(frame.to_vec().into());
        let send_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        let complete = bounded(cancel, send_deadline, async {
            Ok(output.next_complete().await)
        })
        .await?;
        complete.status.map_err(|e| Error::Usb(e.to_string()))?;
        if complete.actual_len != frame.len() {
            return Err(Error::Protocol("short command write"));
        }
        input.submit(Buffer::new(egis_offline_core::protocol::MAX_FRAME));
        let read_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        let complete = bounded(cancel, read_deadline, async {
            Ok(input.next_complete().await)
        })
        .await?;
        let data = complete
            .into_result()
            .map_err(|e| Error::Usb(e.to_string()))?;
        Ok(data.to_vec())
    }
    async fn interrupt(&mut self, deadline: Instant, cancel: &Cancellation) -> Result<Vec<u8>> {
        let interface = self.interface.as_ref().ok_or(Error::NotReady)?;
        let mut endpoint = interface
            .endpoint::<Interrupt, In>(0x83)
            .map_err(|e| Error::Usb(e.to_string()))?;
        endpoint.submit(Buffer::new(64));
        let complete = bounded(cancel, deadline, async {
            Ok(endpoint.next_complete().await)
        })
        .await?;
        Ok(complete
            .into_result()
            .map_err(|e| Error::Usb(e.to_string()))?
            .to_vec())
    }
    fn close(&mut self) {
        self.interface = None;
        self.device = None;
    }
}
