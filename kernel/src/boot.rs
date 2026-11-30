use core::{
    arch::asm,
    sync::atomic::{AtomicBool, Ordering},
};

use riscv::register::*;

use rost_core::arch;

use crate::{mem, plic, trap};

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
        rost_core::arch::riscv::wait();
    }
}
