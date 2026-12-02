use core::{
    arch::asm,
    sync::atomic::{AtomicBool, Ordering},
};

use log::LevelFilter;
use riscv::register::*;

use rost_core::arch;

use crate::{boot, clint, drivers, klog, mem, plic, trap, uart};

/// Blocks harts > 0 from booting, gets set to true when hart 0
/// is initated and interrupts are turned on
static BOOT: AtomicBool = AtomicBool::new(false);

/// Set next mode to supervisor
pub unsafe fn enter_supervisor(entry: unsafe extern "Rust" fn() -> !) -> ! {
    unsafe {
        mstatus::set_mpp(mstatus::MPP::Supervisor);
        mepc::write(entry as *const () as usize);

        // Handle interupts in supervisor mode
        let value = medeleg::Medeleg::from_bits(medeleg::Medeleg::BITMASK);
        medeleg::write(value);

        let value = mideleg::Mideleg::from_bits(mideleg::Mideleg::BITMASK);
        mideleg::write(value);

        // Provide access to rdcycles i s-mode
        arch::riscv::expose_cycles();

        // Give access to physical memory
        pmpaddr0::write(usize::MAX);
        pmpcfg0::set_pmp(0, Range::NAPOT, Permission::RWX, false);

        log::info!("Jumping to supervisor mode");
        // switch to supervisor mode and jump to kmain().
        asm!("mret");
    }

    unreachable!()
}

pub fn primary_init() {
    // Setup allocator by reserving dedicated pages from the page allocator
    crate::alloc::init();
    boot::init_hart();
    drivers::init();
}

pub fn early_init(log_level: LevelFilter) {
    // Perform init that should only execute once
    klog::init(log_level).expect("Failed to setup logger");
    uart::Uart::new(uart::UART_BASE_ADDR).init();

    log::info!("Booting Rost ...");
    log::info!("Current hart: {}", mhartid::read());

    unsafe {
        mem::init();
        plic::init();
    }
    clint::timer_init();
}

/// Initiate a hart
///
/// Called for each hart that is starting up.
/// Calls kmain
pub fn init_hart() {
    log::info!("Booting hart {}", arch::riscv::thread_pointer());
    mem::enable_mmu();
    plic::hartinit();
    unsafe {
        trap::hartinit();
        trap::enable_interrupts();
    }
}

pub fn release_secondary_harts() {
    BOOT.store(true, Ordering::Release);
}

pub fn wait_for_primary() {
    while !BOOT.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
}
