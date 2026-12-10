use core::net::Ipv4Addr;

use rost_core::{
    consts::ARP_TTL_MS,
    net::{
        MacAddr, NetError,
        arp_cache::LookupResult,
        device::NetDevice,
        interface::{Interface, Ipv4Config},
        socket::SocketSet,
    },
    sync::spinlock::Mutex,
    virtio::net::{VirtIONet, frame::RxFrame},
};

use crate::plic::{self, InterruptId};

static VIRTIO_DEV: Mutex<Option<VirtIONet>> = Mutex::new(None);
static NET_STACK: Mutex<Option<NetStack>> = Mutex::new(None);

struct NetStack {
    iface: Interface,
    sockets: SocketSet,
}

struct KernelNetDevice;

impl NetDevice for KernelNetDevice {
    fn mac(&self) -> MacAddr {
        mac_addr()
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        crate::interrupt::free(|| {
            VIRTIO_DEV.with_lock(|dev| {
                let dev = dev.as_mut().expect("Device not initialized");
                dev.send_frame(frame).map_err(Into::into)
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
        NET_STACK.with_lock(|ns| {
            *ns = Some(NetStack {
                iface: iface,
                sockets: SocketSet::default(),
            })
        });
        VIRTIO_DEV.with_lock(|d| {
            *d = Some(dev);
        });
    });

    plic::enable_irq(irq, handle_net_interrupt);
}

pub fn configure_ipv4(cfg: Ipv4Config) -> Result<(), NetError> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.iface.configure_ipv4(cfg);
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
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.iface.send_arp_request(&mut dev, ip, now)
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}

pub fn lookup_arp(ip: Ipv4Addr) -> LookupResult {
    let now = rost_core::arch::riscv::time_u64();

    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.iface.lookup_arp(ip, now)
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
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.iface.poll(&mut dev, &mut stack.sockets, now);
            }
        });
    });
}

pub fn mac_addr() -> MacAddr {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            let stack = ns.as_ref().expect("Interface not initialized");
            stack.iface.hw_addr()
        })
    })
}

pub fn ping(dst: Ipv4Addr) -> Result<(), NetError> {
    let mut dev = KernelNetDevice;
    let now = rost_core::arch::riscv::time_u64();

    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack
                    .iface
                    .send_icmp_echo_request(&mut dev, dst, 0, 0, &[0u8], now)
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}
