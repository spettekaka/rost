#![no_std]
#![no_main]

use core::net::Ipv4Addr;

use kernel::boot;
use kernel::net;

use rost_core::arch;

use riscv::register::*;
use riscv_rt::entry;
use rost_core::net::interface::Ipv4Config;

/// Initiates the kernel
///
/// Go to supervised mode when initialization is done
#[entry]
unsafe fn kinit() -> ! {
    if mhartid::read() == 0 {
        boot::early_init(log::LevelFilter::Trace);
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
        boot::release_secondary_harts();

        log::info!("Network interface MAC address: {}", net::mac_addr());

        // TODO: Replace once DHCP is implemented
        net::configure_ipv4(Ipv4Config {
            addr: Ipv4Addr::new(10, 0, 2, 25),
            netmask: 24,
            gw: Some(Ipv4Addr::new(10, 0, 2, 2)),
        })
        .expect("Failed to set IPv4 configuration");

        loop {
            net::poll();
            rost_core::arch::riscv::wait();
        }
    } else {
        boot::wait_for_primary();
        log::info!("Initiating hart: {}", arch::riscv::thread_pointer());
        boot::init_hart();
    }

    log::info!("Hart #{} ready", arch::riscv::thread_pointer());
    loop {
        rost_core::arch::riscv::wait();
    }
}
