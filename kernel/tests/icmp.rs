#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(kernel::testing::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::net::Ipv4Addr;

use riscv::register::mhartid;
use riscv_rt::entry;

use kernel::{boot, net};

use rost_core::{
    arch,
    net::{MacAddr, arp_cache::LookupResult, interface::Ipv4Config},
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
fn test_icmp_request_gets_reply() {
    let gw = Ipv4Addr::new(10, 0, 2, 2); // Default QEMU host IP

    net::configure_ipv4(Ipv4Config {
        addr: Ipv4Addr::new(10, 0, 2, 25), // Default QEMU target
        netmask: 24,
        gw: Some(gw),
    })
    .expect("Failed to set IPv4 configuration");

    net::send_arp_request(gw).expect("Failed to send ARP request");

    let deadline = arch::riscv::uptime() + core::time::Duration::from_secs(2);
    while arch::riscv::uptime() < deadline {
        net::poll();
        if let LookupResult::Hit(mac) = net::lookup_arp(gw) {
            assert_ne!(mac, MacAddr::EMPTY);
            break;
        }
    }
    if arch::riscv::uptime() > deadline {
        panic!("Timed out waiting for ARP reply");
    }

    net::ping(gw).expect("Failed to send ICMP request");
}
