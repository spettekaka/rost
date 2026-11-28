pub const QUEUE_SIZE: usize = 8;

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy)]
pub struct VirtqDesc {
    /// Address, guest physical
    pub addr: u64,
    /// Length
    pub len: u32,
    /// Flags
    pub flags: u16,
    /// Next descriptor
    pub next: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtqAvailHeader {
    pub flags: u16,
    pub index: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtqUsedElement {
    /// Index to start of used descriptor chain
    pub index: u32,
    /// Length of the descriptor chain whitch was written to
    pub len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtqUsedHeader {
    pub flags: u16,
    pub index: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct VirtioQueueLayout {
    pub size: usize,
    pub desc_offset: usize,
    pub avail_offset: usize,
    pub used_offset: usize,
    pub total_bytes: usize,
}

impl VirtioQueueLayout {
    pub const fn new(size: usize, align: usize, page_size: usize) -> Self {
        let desc_offset = size * core::mem::size_of::<VirtqDesc>();

        let desc_bytes = size * core::mem::size_of::<VirtqDesc>();

        // VirtqAvailHeader + ring[N] + index
        let avail_bytes = core::mem::size_of::<VirtqAvailHeader>()
            + size * core::mem::size_of::<u16>()
            + core::mem::size_of::<u16>();

        // VirtqUsedHeader + ring[N] + index
        let used_bytes = core::mem::size_of::<VirtqUsedHeader>()
            + size * core::mem::size_of::<VirtqUsedElement>()
            + core::mem::size_of::<u16>();

        let avail_offset = desc_bytes;
        let used_offset = (avail_offset + avail_bytes).next_multiple_of(align);
        let total_bytes = (used_offset + used_bytes).next_multiple_of(page_size);

        Self {
            size,
            desc_offset,
            avail_offset,
            used_offset,
            total_bytes,
        }
    }

    pub const fn pages(&self, page_size: usize) -> usize {
        self.total_bytes / page_size
    }
}
