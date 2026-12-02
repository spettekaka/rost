#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(kernel::testing::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::net::Ipv4Addr;

use riscv::register::mhartid;
use riscv_rt::entry;

use kernel::{boot, net, random};

use rost_core::{
    arch,
    net::{
        EtherType, MacAddr,
        arp::{self, ArpPacket, Operation},
        ethernet::{EthFrame, EthRepr},
    },
    virtio::net::frame::RxFrame,
};

#[entry]
unsafe fn kinit() -> ! {
    if mhartid::read() == 0 {
        boot::early_init(log::LevelFilter::Off);
    }
    unsafe { boot::enter_supervisor(kmain) }
}

/// Kernel main
///
/// Initiates each hart and the allocator.
///
/// Never returns.
#[unsafe(no_mangle)]
unsafe fn kmain() -> ! {
    if arch::riscv::thread_pointer() == 0 {
        log::info!("Initiating hart: {}", arch::riscv::thread_pointer());
        boot::primary_init();

        test_main();
        unreachable!()
    } else {
        boot::wait_for_primary();
        boot::init_hart();

        loop {
            arch::riscv::wait();
        }
    }
}

#[test_case]
fn test_entropy_read() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    random::get_random_bytes(&mut a);
    random::get_random_bytes(&mut b);
    assert_ne!(a, [0u8; 32]);
    assert_ne!(a, b);
}

#[test_case]
fn test_arp_request_gets_reply() {
    let buffer = [0u8; 42];
    let mut arp_frame = EthFrame::new_unchecked(buffer);
    let eth_repr = EthRepr {
        dst_mac: MacAddr::from_bytes(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        src_mac: MacAddr::from_bytes(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
        ethertype: EtherType::Arp,
    };
    let arp_repr = arp::Repr {
        operation: Operation::Request,
        src_hardware_addr: MacAddr::from_bytes(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
        src_protocol_addr: Ipv4Addr::from_octets([10u8, 0u8, 2u8, 25u8]),
        dst_hardware_addr: MacAddr::from_bytes(&[0x0, 0x0, 0x0, 0x0, 0x0, 0x0]),
        dst_protocol_addr: Ipv4Addr::from_octets([10u8, 0u8, 2u8, 2u8]),
    };

    eth_repr.emit(&mut arp_frame);
    let mut arp_pkt = ArpPacket::new_unchecked(arp_frame.payload_mut());
    arp_repr.emit(&mut arp_pkt);

    net::send_frame(&arp_frame.into_inner());

    let deadline = arch::riscv::uptime() + core::time::Duration::from_secs(2);
    let mut rx_frame = RxFrame::EMPTY;
    while arch::riscv::uptime() < deadline {
        if net::try_recv(&mut rx_frame) {
            let eth_frame =
                EthFrame::new_checked(&rx_frame).expect("Received invalid ethernet frame");
            if eth_frame.ethertype() == rost_core::net::EtherType::Arp {
                return;
            }
        }
    }
    panic!("Timed out waiting for ARP reply");
}
