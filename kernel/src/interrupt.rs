extern crate alloc;

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::riscv;
use crate::interrupt;
use crate::plic::{self, InterruptId};
use crate::timer::TIMER_QUEUE;
use crate::trap::{disable_interrupts, restore_interrupts};

use rost_core::timer::TimerAction;

use log::{debug, error};

const MAX_PLIC_IRQS: usize = 16; // Covers Virtio0..7 (1..=8) and Uart (10)
static IRQ_HANDLERS: [AtomicUsize; MAX_PLIC_IRQS] = [const { AtomicUsize::new(0) }; MAX_PLIC_IRQS];

struct InterruptGuard {
    was_enabled: bool,
}

impl InterruptGuard {
    pub fn new() -> Self {
        Self {
            was_enabled: disable_interrupts(),
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        restore_interrupts(self.was_enabled);
    }
}

/// Executes the closure `f` with local interrupts disabled on the current hart.
pub fn free<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    let _guard = InterruptGuard::new();
    f()
}

pub fn register_irq_handler(irq: InterruptId, handler: fn()) {
    let idx = irq as usize;

    assert!(idx > 0 && idx < MAX_PLIC_IRQS, "Invalid PLIC IRQ: {idx}");
    IRQ_HANDLERS[idx].store(handler as usize, Ordering::Release);
}

/// Handle an interrupt from PLIC
fn plic_interrupt() {
    let plic = plic::plic();
    if let Some(id) = plic.next_interrupt() {
        let handler_addr = IRQ_HANDLERS
            .get(id as usize)
            .map(|slot| slot.load(Ordering::Acquire))
            .unwrap_or(0);
        if handler_addr != 0 {
            let handler: fn() = unsafe { core::mem::transmute(handler_addr) };
            handler();
        } else {
            error!("Unhandled PLIC interrupt: {}", id as usize);
        }
        plic.complete(id as u32);
    }
}

/// Handle a software timer interrupt
fn timer_interrupt() {
    debug!("Tick");

    let mut expired = alloc::vec::Vec::new();
    let now = riscv::time_u64();

    interrupt::free(|| {
        TIMER_QUEUE.with_lock(|queue| {
            while let Some(entry) = queue.pop_expired(now) {
                expired.push(entry);
            }

            // Reprogram comparator to the next pending deadline
            let timestamp = queue.next_deadline().unwrap_or(u64::MAX);
            riscv::set_time(timestamp);
        });
    });

    for entry in expired {
        match entry.action {
            TimerAction::Callback(cb) => cb(),
            TimerAction::Periodic(_, ref cb) => {
                cb();
                crate::timer::register_timer_periodic(entry.action);
            }
        }
    }
}

/// Handle a external interrupt
///
/// Either a plic interrupt or a timer interrupt forwarded from
/// machine mode
#[unsafe(no_mangle)]
pub fn handle_interrupt(code: u32) {
    match code {
        9 => plic_interrupt(),
        5 => timer_interrupt(),
        _ => error!("Unknown Interrupt Code: {}", code),
    }
}
