use core::{
    net::Ipv4Addr,
    sync::atomic::{AtomicU16, Ordering},
};

use rost_core::{
    consts::ARP_TTL_MS,
    net::{
        Ipv4Network, MacAddr, NetError,
        arp_cache::LookupResult,
        device::NetDevice,
        interface::{Interface, Ipv4Config},
        socket::{
            self, Socket, SocketHandle, SocketSet,
            dhcpv4::{DhcpEvent, DhcpSocket},
            icmp::{IcmpEndpoint, IcmpSocket},
        },
    },
    sync::spinlock::Mutex,
    virtio::net::{VirtIONet, frame::RxFrame},
};

use crate::{
    plic::{self, InterruptId},
    random,
};

static VIRTIO_DEV: Mutex<Option<VirtIONet>> = Mutex::new(None);
static NET_STACK: Mutex<Option<NetStack>> = Mutex::new(None);

static NEXT_ICMP_IDENT: AtomicU16 = AtomicU16::new(1);

const PING_RESPONSE_DEADLINE: u64 = 1_000;

static PING_PAYLOD: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

struct NetStack {
    iface: Interface,
    sockets: SocketSet,
    dhcp_socket: SocketHandle,
}

pub struct SocketGuard(SocketHandle);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        remove_socket(self.0);
    }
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

    let mut sockets = SocketSet::default();
    let xid = random::get_u32();
    let mut dhcp_socket = DhcpSocket::new(mac, xid);

    let now = rost_core::arch::riscv::uptime().as_millis() as u64;
    dhcp_socket.start(now);

    let dhcp_handler = sockets
        .add(Socket::Dhcp(dhcp_socket))
        .expect("Failed to add dhcp socket");

    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            *ns = Some(NetStack {
                iface: iface,
                sockets: sockets,
                dhcp_socket: dhcp_handler,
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
                stack.iface.configure_ipv4(cfg)
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}

pub fn ipv4_addr() -> Option<Ipv4Network> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| ns.as_ref().and_then(|stack| stack.iface.ipv4_addr()))
    })
}

pub fn ipv4_default_gw() -> Option<Ipv4Addr> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| ns.as_ref().and_then(|stack| stack.iface.ipv4_default_gw()))
    })
}

pub fn send_arp_request(ip: Ipv4Addr) -> Result<(), NetError> {
    let mut dev = KernelNetDevice;
    let now = rost_core::arch::riscv::uptime().as_millis() as u64;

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
    let now = rost_core::arch::riscv::uptime().as_millis() as u64;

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
    let now = rost_core::arch::riscv::uptime().as_millis() as u64;

    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.iface.poll(&mut dev, &mut stack.sockets, now);

                let dhcp_event = match stack.sockets.get_mut(stack.dhcp_socket) {
                    Some(Socket::Dhcp(dhcp)) => dhcp.poll(),
                    _ => None,
                };
                if let Some(event) = dhcp_event {
                    match event {
                        DhcpEvent::Configured(lease) => {
                            let netmask = lease
                                .subnet_mask
                                .map(|m| u32::from(m).leading_ones() as u8)
                                .unwrap_or(24);

                            log::info!("dhcp lease: {}", lease);
                            if let Err(e) = stack.iface.configure_ipv4(Ipv4Config {
                                addr: lease.ip,
                                netmask,
                                gw: lease.router,
                            }) {
                                log::error!("dhcp: Failed to apply lease. {:#?}", e);
                            }
                        }
                        DhcpEvent::Deconfigured => {
                            stack.iface.clear_ipv4();
                        }
                    }
                }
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
    let ident = NEXT_ICMP_IDENT.fetch_add(1, Ordering::Relaxed);

    let mut icmp_socket = IcmpSocket::new();
    icmp_socket.bind(IcmpEndpoint::Ident(ident));
    icmp_socket.send(dst, 0, &PING_PAYLOD)?;

    let socket = socket::Socket::Icmp(icmp_socket);
    let sg = add_socket(socket)?;

    let deadline = rost_core::arch::riscv::uptime()
        + core::time::Duration::from_millis(PING_RESPONSE_DEADLINE);

    while rost_core::arch::riscv::uptime() < deadline {
        poll();
        let reply = with_socket(sg.0, |s| match s {
            Socket::Icmp(icmp) => icmp.recv().is_some(),
            _ => false,
        })?;
        if reply {
            return Ok(());
        }
    }
    Err(NetError::Timeout)
}

pub fn add_socket(socket: Socket) -> Result<SocketGuard, NetError> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                Ok(SocketGuard(stack.sockets.add(socket)?))
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}

pub fn remove_socket(handle: SocketHandle) -> Option<Socket> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                stack.sockets.remove(handle)
            } else {
                None
            }
        })
    })
}

pub fn with_socket<R>(
    handle: SocketHandle,
    f: impl FnOnce(&mut Socket) -> R,
) -> Result<R, NetError> {
    crate::interrupt::free(|| {
        NET_STACK.with_lock(|ns| {
            if let Some(stack) = ns.as_mut() {
                let socket = stack
                    .sockets
                    .get_mut(handle)
                    .ok_or(NetError::NotInitialized)?;
                Ok(f(socket))
            } else {
                Err(NetError::NotInitialized)
            }
        })
    })
}
