#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use kernel::boot;
use kernel::clint;
use kernel::drivers;
use kernel::klog;
use kernel::mem;
use kernel::net;
use kernel::plic;
use kernel::uart;

use rost_core::arch;

use log::{LevelFilter, info};

use riscv::register::*;
use riscv_rt::entry;

/// Initiates the kernel
///
/// Go to supervised mode when initialization is done
#[entry]
unsafe fn kinit() -> ! {
    if mhartid::read() == 0 {
        // Perform init that should only execute once
        klog::init(LevelFilter::Trace).expect("Failed to setup logger");
        uart::Uart::new(uart::UART_BASE_ADDR).init();

        info!("Booting Rost ...");
        info!("Current hart: {}", mhartid::read());

        unsafe {
            mem::init();
            plic::init();
        }
        clint::timer_init();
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
        info!("Initiating hart: {}", arch::riscv::thread_pointer());
        // Setup allocator by reserving dedicated pages from the page allocator
        kernel::alloc::init();
        boot::init_hart();
        drivers::init();

        boot::release_secondary_harts();

        let arp_frame: Vec<u8> = vec![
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
        loop {
            net::poll();
            rost_core::arch::riscv::wait();
        }
    } else {
        boot::wait_for_primary();
        info!("Initiating hart: {}", arch::riscv::thread_pointer());
        boot::init_hart();
    }

    info!("Hart #{} ready", arch::riscv::thread_pointer());

    let mut entropy = [0u8; 32];

    kernel::random::get_random_bytes(&mut entropy);

    info!("{:?}", entropy);
    loop {
        rost_core::arch::riscv::wait();
    }
}
