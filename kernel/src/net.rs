use core::net::Ipv4Addr;

use rost_core::{
    consts::ARP_TTL_MS,
    net::{
        MacAddr,
        arp_cache::LookupResult,
        device::NetDevice,
        interface::{Interface, Ipv4Config},
    },
    sync::spinlock::Mutex,
    virtio::net::{VirtIONet, frame::RxFrame, proto::NetError},
};

use crate::plic::{self, InterruptId};

const ARP_TTL: u64 = 60_000;

static VIRTIO_DEV: Mutex<Option<VirtIONet>> = Mutex::new(None);
static NET_IFACE: Mutex<Option<Interface>> = Mutex::new(None);

struct KernelNetDevice;

impl NetDevice for KernelNetDevice {
    fn mac(&self) -> MacAddr {
        mac_addr()
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        crate::interrupt::free(|| {
            VIRTIO_DEV.with_lock(|dev| {
                let dev = dev.as_mut().expect("Device not initialized");
                dev.send_frame(frame)
            })
        })
    }

    fn recv_frame(&mut self, rx: &mut RxFrame) -> bool {
        crate::interrupt::free(|| {
            VIRTIO_DEV.with_lock(|dev| {
                if let Some(dev) = dev.as_mut() {
                    return dev.frame(rx);
                }
                return false;
            })
        })
    }
}

pub fn init(irq: InterruptId, dev: VirtIONet) {
    let mac = dev.mac();
    let iface = Interface::new(mac, None, ARP_TTL_MS);

    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|i| {
            *i = Some(iface);
        });
        VIRTIO_DEV.with_lock(|d| {
            *d = Some(dev);
        });
    });

    plic::enable_irq(irq, handle_net_interrupt);
}

pub fn configure_ipv4(cfg: Ipv4Config) -> Result<(), NetError> {
    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|i| {
            if let Some(iface) = i.as_mut() {
                iface.configure_ipv4(cfg);
                Ok(())
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}

pub fn send_arp_request(ip: Ipv4Addr) -> Result<(), NetError> {
    let mut dev = KernelNetDevice;
    let now = rost_core::arch::riscv::time_u64();

    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|i| {
            if let Some(iface) = i.as_mut() {
                iface.send_arp_request(&mut dev, ip, now)
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}

pub fn lookup_arp(ip: Ipv4Addr) -> LookupResult {
    let now = rost_core::arch::riscv::time_u64();

    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|i| {
            if let Some(iface) = i.as_mut() {
                iface.lookup_arp(ip, now)
            } else {
                LookupResult::Miss
            }
        })
    })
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
            let _ = dev.handle_interrupt();
        });
    });
}

pub fn poll() {
    let mut dev = KernelNetDevice;
    let now = rost_core::arch::riscv::time_u64();

    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|iface| {
            if let Some(iface) = iface.as_mut() {
                iface.poll(&mut dev, now);
            }
        });
    });
}

pub fn mac_addr() -> MacAddr {
    crate::interrupt::free(|| {
        NET_IFACE.with_lock(|iface| iface.as_ref().expect("Interface not initialized").hw_addr())
    })
}
