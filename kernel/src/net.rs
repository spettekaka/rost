use rost_core::{
    net::{self, EtherType, MacAddr, arp::ArpPacket},
    sync::spinlock::Mutex,
    virtio::net::{VirtIONet, frame::RxFrame},
};

use crate::plic::{self, InterruptId};

static VIRTIO_DEV: Mutex<Option<VirtIONet>> = Mutex::new(None);

pub fn init(irq: InterruptId, dev: VirtIONet) {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|d| {
            *d = Some(dev);
        })
    });

    plic::enable_irq(irq, handle_net_interrupt);
}

pub fn send_frame(frame: &[u8]) {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            let _ = dev.send_frame(frame);
        });
    });
}

pub fn try_recv(dst: &mut RxFrame) -> bool {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            dev.frame(dst)
        })
    })
}

pub fn handle_net_interrupt() {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            let _ = dev.recv_frame();
        });
    });
}

pub fn poll() {
    let mut rx_frame = RxFrame::EMPTY;
    loop {
        while try_recv(&mut rx_frame) {
            log::debug!("RX {} bytes: {:02x?}", rx_frame.len(), rx_frame.as_slice());
            let eth_frame = match rost_core::net::ethernet::EthFrame::new_checked(&rx_frame) {
                Ok(frame) => frame,
                Err(_) => {
                    log::warn!("Invalid ethernet frame received");
                    continue;
                }
            };

            log::debug!("{}", eth_frame);

            match eth_frame.ethertype() {
                EtherType::Arp => {
                    if let Ok(arp) = ArpPacket::new_checked(eth_frame.payload()) {
                        log::debug!("{}", arp);
                    } else {
                        log::warn!("Invalid arp packet received");
                    }
                }
                EtherType::Ipv4 => todo!(),
                EtherType::Ipv6 => todo!(),
                EtherType::Unknown(val) => log::warn!("Unknown ethernet frame received"),
            }
        }
        rost_core::arch::riscv::wait();
    }
}

pub fn mac_addr() -> MacAddr {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            dev.mac()
        })
    })
}
