#![no_std]
#![no_main]

use kernel::boot;
use kernel::net;

use rost_core::arch;

use riscv::register::*;
use riscv_rt::entry;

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
