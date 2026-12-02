#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(kernel::testing::test_runner)]
#![reexport_test_harness_main = "test_main"]

use riscv::register::mhartid;
use riscv_rt::entry;

use kernel::{boot, net, random};

use rost_core::{arch, net::ethernet::EthFrame, virtio::net::frame::RxFrame};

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
    let arp_frame: [u8; 42] = [
        // Ethernet II Header (14 bytes)
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Destination MAC (Broadcast)
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56, // Source MAC
        0x08, 0x06, // EtherType: ARP
        // ARP Payload (28 bytes)
        0x00, 0x01, // Hardware type: Ethernet (1)
        0x08, 0x00, // Protocol type: IPv4 (0x0800)
        0x06, // Hardware size: 6
        0x04, // Protocol size: 4
        0x00, 0x01, // Opcode: Request (1)
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56, // Sender MAC
        10, 0, 2, 25, // Sender IP
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Target MAC (00:00:00:00:00:00)
        10, 0, 2, 2, // Target IP
    ];
    net::send_frame(&arp_frame);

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
