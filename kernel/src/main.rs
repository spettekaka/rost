#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use rost_core::virtio::net::frame::RxFrame;

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel::clint;
use kernel::dma::KernelDma;
use kernel::klog;
use kernel::mem;
use kernel::net;
use kernel::page;
use kernel::plic::{self, InterruptId};
use kernel::random::{self, get_random_bytes};
use kernel::trap;
use kernel::uart;

use rost_core::alloc::NUM_SLABS;
use rost_core::arch;
use rost_core::consts::PAGE_SIZE;
use rost_core::virtio;
use rost_core::virtio::rng;

use log::{LevelFilter, info};

use riscv::register::*;
use riscv_rt::entry;

/// Blocks harts > 0 from booting, gets set to true when hart 0
/// is initated and interrupts are turned on
static BOOT: AtomicBool = AtomicBool::new(false);

/// Initiates the kernel
///
/// Go to supervised mode when initialization is done
#[entry]
unsafe fn kinit() -> ! {
    unsafe {
        if mhartid::read() == 0 {
            // Perform init that should only execute once
            klog::init(LevelFilter::Trace).expect("Failed to setup logger");
            uart::Uart::new(uart::UART_BASE_ADDR).init();

            info!("Booting Rost ...");
            info!("Current hart: {}", mhartid::read());

            mem::init();
            plic::init();
            mem::enable_mmu();
            trap::hartinit();
            plic::hartinit();
            clint::timer_init();
        }

        info!("Preparing for supervisor mode");

        // Set next mode to supervisor
        mstatus::set_mpp(mstatus::MPP::Supervisor);
        mepc::write(kmain as *const () as usize);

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

        info!("Jumping to supervisor mode");
        // switch to supervisor mode and jump to kmain().
        asm!("mret");
    }

    loop {
        rost_core::arch::riscv::wait();
    }
}

/// Kernel main
///
/// Initiates each hart and the allocator.
///
/// Never returns.
#[unsafe(no_mangle)]
unsafe fn kmain() -> ! {
    info!("Initiating hart: {}", arch::riscv::thread_pointer());
    if arch::riscv::thread_pointer() == 0 {
        // Setup allocator by reserving dedicated pages from the page allocator
        const PAGES_PER_SLAB: usize = 1024;
        let heap_pages = PAGES_PER_SLAB * NUM_SLABS;
        let heap_start = page::alloc(heap_pages);
        assert!(!heap_start.is_null(), "Failed to allocate kernel heap");
        unsafe {
            kernel::alloc::LockedHeap::init(heap_start as usize, heap_pages * PAGE_SIZE);
            trap::enable_interrupts();
        };

        // Probe virtio
        virtio::init();
        // Init devices
        let mut kernel_dma = KernelDma;
        let (irq, mmio) = virtio::take_transport(virtio::VirtIODeviceType::EntropySource)
            .expect("Failed to get rng_device");
        let mut rng_device = rng::VirtIORng::new(mmio);
        rng_device.init(&mut kernel_dma);
        // If randomness fails to init, panic
        random::init(InterruptId::from(irq), rng_device);

        let (irq, mmio) = virtio::take_transport(virtio::VirtIODeviceType::NetworkCard)
            .expect("Failed to get network device");
        let mut net_device = virtio::net::VirtIONet::new(mmio);
        net_device
            .init(&mut kernel_dma)
            .expect("Failed ot init VirtIO net device");
        net_device.print_mac();
        net::init(InterruptId::from(irq), net_device);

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

        // Release the other HARTs
        BOOT.store(true, Ordering::Relaxed);
    } else {
        while !BOOT.load(Ordering::Acquire) {
            rost_core::arch::riscv::wait();
        }
        hartinit();
    }

    info!("Hart #{} ready", arch::riscv::thread_pointer());

    let mut entropy = [0u8; 32];

    get_random_bytes(&mut entropy);

    info!("{:?}", entropy);

    let mut rx_frame = RxFrame::EMPTY;
    loop {
        while net::try_recv(&mut rx_frame) {
            info!("RX {} bytes: {:02x?}", rx_frame.len(), rx_frame.as_slice());
            let eth_frame = rost_core::net::ethernet::EthFrame::new_checked(&rx_frame).unwrap();
            info!("{}", eth_frame);
        }
        rost_core::arch::riscv::wait();
    }
}

/// Initiate a hart
///
/// Called for each hart that is starting up.
/// Calls kmain
fn hartinit() {
    info!("Booting hart {}", arch::riscv::thread_pointer());
    mem::enable_mmu();
    plic::hartinit();
    unsafe {
        trap::hartinit();
        trap::enable_interrupts();
    }
}
