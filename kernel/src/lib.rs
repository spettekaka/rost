#![no_std]
#![feature(sync_unsafe_cell)]

pub mod alloc;
pub mod boot;
pub mod clint;
pub mod dma;
pub mod drivers;
pub mod interrupt;
pub mod klog;
pub mod mem;
pub mod net;
pub mod page;
pub mod plic;
pub mod random;
pub mod symbols;
#[cfg(feature = "test-harness")]
pub mod testing;
pub mod timer;
pub mod trap;
pub mod uart;

use rost_core::arch;

/// Panic handler
#[cfg(not(feature = "test-harness"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("hart {} aborting: ", arch::riscv::thread_pointer());
    if let Some(p) = info.location() {
        println!("line {}, file {}: {}", p.line(), p.file(), info.message());
    } else {
        println!("no information available.");
    }

    loop {
        riscv::asm::wfi();
    }
}
