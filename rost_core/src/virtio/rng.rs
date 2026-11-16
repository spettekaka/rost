use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

use crate::virtio::common::{LegacyVirtqueue, QUEUE_SIZE};
use crate::virtio::virtio_mmio::{LegacyMmioTransport, PAGE_SIZE};
use crate::virtio::{DescFlags, DeviceStatus};

// TODO: Use page allocator to get memory, will require changes to legacy virtqueue
pub static mut RNG_QUEUE: LegacyVirtqueue = unsafe { core::mem::zeroed() };

pub struct VirtIORng {
    mmio: LegacyMmioTransport,
}

impl VirtIORng {
    pub fn new(mmio: LegacyMmioTransport) -> Self {
        Self { mmio }
    }

    pub fn ack_interrupt(&mut self) {
        let status = self.mmio.interrupt_status();
        self.mmio.ack_interrupt(status);
    }
    pub fn init(&mut self) {
        // Reset
        self.mmio.reset();

        // Ack and init driver
        self.mmio.set_status(DeviceStatus::ACK);
        self.mmio.add_status(DeviceStatus::DRIVER);

        // Setup queues
        self.mmio.set_guest_page_size(PAGE_SIZE);
        let max = self.mmio.max_queue_size(0);
        let queue_size = (QUEUE_SIZE as u32).min(max);

        let ring_paddr = core::ptr::addr_of_mut!(RNG_QUEUE) as usize;
        self.mmio.setup_queue(0, queue_size, ring_paddr);

        // Finalize
        self.mmio.add_status(DeviceStatus::DRIVER_OK);
    }

    /// Submits descriptor 0 to fill `buf[..len]` with entropy asynchronously.
    ///
    /// # Safety
    ///
    /// `buf` must point to `len` bytes of valid, writable physical memory that
    /// outlives the DMA transfer and is not accessed until completion IRQ.
    pub unsafe fn request_entropy(&mut self, buf: *mut u8, len: u32) {
        unsafe {
            // Ensure interrupts are NOT suppressed on the available ring
            write_volatile(&raw mut RNG_QUEUE.avail.flags, 0);

            // Populate descriptor 0
            write_volatile(&mut RNG_QUEUE.desc[0].addr, buf as u64);
            write_volatile(&mut RNG_QUEUE.desc[0].len, len);
            write_volatile(&mut RNG_QUEUE.desc[0].flags, DescFlags::WRITE.into());
            write_volatile(&mut RNG_QUEUE.desc[0].next, 0);

            // Make descriptor available
            let index = read_volatile(&raw const RNG_QUEUE.avail.index);
            let slot = index as usize % QUEUE_SIZE;
            write_volatile(&mut RNG_QUEUE.avail.ring[slot], 0); // Descriptor 0

            // Memory fence so the device sees descriptor updates before index increments
            fence(Ordering::SeqCst);

            // Increment Available index
            write_volatile(&raw mut RNG_QUEUE.avail.index, index.wrapping_add(1));

            fence(Ordering::SeqCst);

            //  Notify Queue 0
            self.mmio.notify_queue(0);
        }
    }
}
