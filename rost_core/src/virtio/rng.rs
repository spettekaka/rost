use crate::consts::PAGE_SIZE;
use crate::dma::DmaAllocator;
use crate::virtio::DeviceStatus;
use crate::virtio::common::{QUEUE_SIZE, VirtioQueueLayout};
use crate::virtio::queue::{QueueElement, QueueError, VirtioQueue};
use crate::virtio::virtio_mmio::LegacyMmioTransport;

pub struct VirtIORng {
    mmio: LegacyMmioTransport,
    queue: Option<VirtioQueue>,
}

impl VirtIORng {
    pub fn new(mmio: LegacyMmioTransport) -> Self {
        Self { mmio, queue: None }
    }

    pub fn init(&mut self, alloc: &mut impl DmaAllocator) {
        // Reset
        self.mmio.reset();

        // Ack and init driver
        self.mmio.set_status(DeviceStatus::ACK);
        self.mmio.add_status(DeviceStatus::DRIVER);

        // Setup queues
        self.mmio.set_guest_page_size(PAGE_SIZE as u32);
        let max = self.mmio.max_queue_size(0);
        let queue_size = (QUEUE_SIZE as u32).min(max);

        let layout = VirtioQueueLayout::new(queue_size as usize, PAGE_SIZE, PAGE_SIZE);
        let dma_buffer = alloc
            .alloc_pages(layout.pages(PAGE_SIZE))
            .expect("Failed to allocate VirtioQueue");

        let queue =
            VirtioQueue::new(queue_size as u16, dma_buffer).expect("Invalid VirtIORng queue");

        self.mmio.setup_queue(0, queue_size, queue.phy_addr());
        self.queue = Some(queue);

        // Finalize
        self.mmio.add_status(DeviceStatus::DRIVER_OK);
    }

    /// Submits descriptor 0 to fill `buf[..len]` with entropy asynchronously.
    ///
    /// # Safety
    ///
    /// `buf` must point to `len` bytes of valid, writable physical memory that
    /// outlives the DMA transfer and is not accessed until completion IRQ.
    pub unsafe fn request_entropy(&mut self, buf: *mut u8, len: u32) -> Result<(), QueueError> {
        let queue = self.queue.as_mut().expect("VirtIORng not initialized");
        queue.push(&[QueueElement {
            paddr: buf as u64,
            len,
            write: true,
        }])?;
        self.mmio.notify_queue(0);
        Ok(())
    }

    pub fn ack_interrupt(&mut self) {
        let status = self.mmio.interrupt_status();
        self.mmio.ack_interrupt(status);

        if let Some(ref mut queue) = self.queue {
            while queue.pop_used().is_some() {}
        }
    }
}
