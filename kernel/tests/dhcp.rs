#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(kernel::testing::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::time::Duration;

use riscv::register::mhartid;
use riscv_rt::entry;

use kernel::{boot, net};

use rost_core::arch;

const DHCP_LEASE_TIMEOUT_MS: u64 = 10_000;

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

fn wait_for_dhcp_lease() {
    let deadline = arch::riscv::uptime() + Duration::from_millis(DHCP_LEASE_TIMEOUT_MS);

    while arch::riscv::uptime() < deadline {
        net::poll();
        if net::ipv4_addr().is_some() {
            return;
        }
    }

    panic!("Timed out waiting for DHCP lease");
}

#[test_case]
fn test_dhcp_acquires_lease_and_configures_interface() {
    wait_for_dhcp_lease();

    let net = net::ipv4_addr().expect("Expected IPv4 address from DHCP");
    assert!(!net.addr().is_unspecified(), "DHCP assigned unspecified IP");
    assert!(net.prefix_len() > 0, "DHCP assigned zero prefix length");

    let gw = net::ipv4_default_gw().expect("Expected default gateway from DHCP");
    assert!(!gw.is_unspecified(), "DHCP assigned unspecified gateway");
}

#[test_case]
fn test_dhcp_lease_enables_icmp_ping() {
    wait_for_dhcp_lease();

    let gw = net::ipv4_default_gw().expect("Expected default gateway from DHCP");
    net::ping(gw).expect("Failed to ping DHCP-assigned gateway");
}
