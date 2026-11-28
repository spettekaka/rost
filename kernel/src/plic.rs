// Platform Level Interrupt Controller (PLIC)
// IRQS in qemu:
// VIRTIO: 1..8
// UART0: 10
// PCIE: 32..35
//

use core::ptr::addr_of_mut;

use crate::{arch::riscv::thread_pointer, interrupt::register_irq_handler, uart::uart_interrupt};

use log::info;

// PLIC mmio registers
pub const PLIC_BASE: usize = 0x0c00_0000;
const PLIC_PRIORITY_BASE: usize = PLIC_BASE;
const PLIC_STHRESHOLD_BASE: usize = PLIC_BASE + 0x20_1000;
const PLIC_PENDING: usize = PLIC_BASE + 0x1000;
const _PLIC_MENABLE_BASE: usize = PLIC_BASE + 0x2000;
const PLIC_SENABLE_BASE: usize = PLIC_BASE + 0x2080;
const _PLIC_MCLAIM_BASE: usize = PLIC_BASE + 0x200004;
const PLIC_SCLAIM_BASE: usize = PLIC_BASE + 0x201004;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Threshold {
    All,
    None,
    Level(Priority),
}

/// Interrupt priority.
///
/// One equals the highest priority
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Priority {
    Zero = 0,
    One,
    Two,
    Three,
    Four,
    Five,
    Six,
    Seven,
}

impl From<Threshold> for Priority {
    fn from(threshold: Threshold) -> Self {
        match threshold {
            Threshold::All => Self::Zero,
            Threshold::None => Self::Seven,
            Threshold::Level(priority) => priority,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InterruptId {
    Unknown = 0,
    Virtio0 = 1,
    Virtio1 = 2,
    Virtio2 = 3,
    Virtio3 = 4,
    Virtio4 = 5,
    Virtio5 = 6,
    Virtio6 = 7,
    Virtio7 = 8,
    Uart0 = 10,
}

impl From<u32> for InterruptId {
    fn from(irq: u32) -> Self {
        match irq {
            10 => Self::Uart0,
            8 => Self::Virtio7,
            7 => Self::Virtio6,
            6 => Self::Virtio5,
            5 => Self::Virtio4,
            4 => Self::Virtio3,
            3 => Self::Virtio2,
            2 => Self::Virtio1,
            1 => Self::Virtio0,
            _ => Self::Unknown,
        }
    }
}

pub struct Plic;

impl Default for Plic {
    fn default() -> Self {
        Self::new()
    }
}

impl Plic {
    /// Create a new Plic instance
    pub const fn new() -> Self {
        Self {}
    }

    /// Initialize the PLIC.
    /// Enables an interrupt id.
    ///
    /// # Safety
    ///
    /// Only valid for riscv targets
    pub unsafe fn init(&mut self, id: InterruptId) {
        let enabled = PLIC_BASE as *mut u32;
        unsafe { enabled.add(id as usize).write_volatile(1) };
    }

    /// Enable an interrupt id.
    pub fn enable(&mut self, id: InterruptId) {
        let id = id as usize;
        let reg_base = Self::senable(thread_pointer()) as *mut u32;

        // 32 interrupts per u32 register:
        // - `id / 32` selects which u32 word
        // - `id % 32` selects which bit inside that word
        let word_index = id / 32;
        let bit_mask = 1u32 << (id % 32);

        unsafe {
            let reg = reg_base.add(word_index);
            reg.write_volatile(reg.read_volatile() | bit_mask);
        }
    }

    /// Disable an interrupt id.
    pub fn disable(&mut self, id: InterruptId) {
        let disable = Self::senable(thread_pointer()) as *mut u32;
        // The plic enable register contains a bitmap over enabled interrupts.
        let id = !(1 << id as u32);
        unsafe {
            disable.write_volatile(disable.read_volatile() & id);
        }
    }

    /// Set priority for an interrupt
    ///
    /// Priority must be in range [0..7]
    pub fn set_priority(&mut self, id: InterruptId, priority: Priority) {
        let priority = priority as u32;
        let reg = PLIC_PRIORITY_BASE as *mut u32;
        unsafe {
            // Interrupt id offset is: PLIC_PRIORITY + 4 * id
            // Reg is u32, no neeed to multiply by 4
            reg.add(id as usize).write_volatile(priority);
        }
    }

    /// Set global interrupt threshold.
    ///
    /// Interrupt with priority equal to or below the threshlod will be masked.
    /// 7 will mask all interrupts and 0 will allow all interrupts.
    ///
    /// Threshold must be in [0..7]
    pub fn set_threshold(&mut self, threshold: Threshold) {
        let threshold = Priority::from(threshold) as u32;
        let reg = Self::sthreshold(thread_pointer()) as *mut u32;
        unsafe {
            reg.write_volatile(threshold);
        }
    }

    /// Check if a given interrupt is pending
    pub fn is_pending(&mut self, id: InterruptId) -> bool {
        let pending = PLIC_PENDING as *const u32;
        let id = 1 << id as u32;
        unsafe { pending.read_volatile() & id != 0 }
    }

    /// Complete an interrupt by id
    ///
    /// The id must be from `next`
    pub fn complete(&mut self, id: u32) {
        let reg = Self::sclaim(thread_pointer()) as *mut u32;
        unsafe {
            reg.write_volatile(id);
        }
    }

    /// Get the next available interrupt
    ///
    /// The PLIC will sort by priority and return the ID of the pending interrupt
    pub fn next_interrupt(&mut self) -> Option<InterruptId> {
        let reg = Self::sclaim(thread_pointer()) as *const u32;

        let id = unsafe { reg.read_volatile() };

        match id {
            0 => None,
            id => Some(InterruptId::from(id)),
        }
    }

    const fn sthreshold(hart: usize) -> usize {
        PLIC_STHRESHOLD_BASE + hart * 0x2000
    }

    const fn _menable(hart: usize) -> usize {
        _PLIC_MENABLE_BASE + hart * 0x100
    }

    const fn senable(hart: usize) -> usize {
        PLIC_SENABLE_BASE + hart * 0x100
    }

    const fn _mclaim(hart: usize) -> usize {
        _PLIC_MCLAIM_BASE + hart * 0x2000
    }

    const fn sclaim(hart: usize) -> usize {
        PLIC_SCLAIM_BASE + hart * 0x2000
    }
}

static mut _PLIC: Plic = Plic::new();

pub fn plic() -> &'static mut Plic {
    unsafe { addr_of_mut!(_PLIC).as_mut().unwrap() }
}

/// Initiate PLIC
///
/// # Safety
///
/// Only valid for riscv targets.
/// Should only be called once
pub unsafe fn init() {
    info!("Initating PLIC");
    let plic = plic();
    unsafe { plic.init(InterruptId::Uart0) };
}

/// Initiate the plic for the current HART
pub fn hartinit() {
    let plic = plic();
    plic.set_threshold(Threshold::All);
    enable_irq(InterruptId::Uart0, uart_interrupt);
}

pub fn enable_irq(irq: InterruptId, handler: fn()) {
    info!("Enabling PLIC IRQ: {}", irq as usize);
    register_irq_handler(irq, handler);
    let plic = plic();
    unsafe { plic.init(irq) };

    plic.enable(irq);
    plic.set_priority(irq, Priority::One);
}
