extern crate alloc;
use alloc::{boxed::Box, vec::Vec};

use core::{
    ptr::{read_volatile, write_volatile},
    sync::atomic::{Ordering, fence},
};

use crate::{
    consts::PAGE_SIZE,
    dma::DmaBuffer,
    virtio::{
        DescFlags,
        common::{
            VirtioQueueLayout, VirtqAvailHeader, VirtqDesc, VirtqUsedElement, VirtqUsedHeader,
        },
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    InvalidSize,
    UnalignedBuffer,
    BufferToSmall,
    QueueFull,
    EmptyBuffers,
}

pub struct VirtioQueue {
    layout: VirtioQueueLayout,
    dma: DmaBuffer,
    free_head: u16,
    num_free: u16,
    next: Box<[u16]>,
    avail_idx: u16,
    last_used_idx: u16,
}

#[derive(Clone, Copy)]
pub struct QueueElement {
    pub paddr: u64,
    pub len: u32,
    pub write: bool,
}

const FREE_END: u16 = u16::MAX;

impl VirtioQueue {
    pub fn new(size: u16, dma: DmaBuffer) -> Result<Self, QueueError> {
        if size == 0 || !size.is_power_of_two() {
            return Err(QueueError::InvalidSize);
        }

        let layout = VirtioQueueLayout::new(size as usize, PAGE_SIZE, PAGE_SIZE);
        if !(dma.phys.is_multiple_of(PAGE_SIZE as u64)) {
            return Err(QueueError::UnalignedBuffer);
        }

        if dma.len * PAGE_SIZE < layout.total_bytes {
            return Err(QueueError::BufferToSmall);
        }

        let next: Box<[u16]> = (1..size)
            .chain(core::iter::once(FREE_END))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        // Ensure DMA region is zeroed
        unsafe { dma.virt.as_ptr().write_bytes(0, layout.total_bytes) }

        Ok(Self {
            layout,
            dma,
            free_head: 0,
            num_free: size,
            next,
            avail_idx: 0,
            last_used_idx: 0,
        })
    }

    pub fn phy_addr(&self) -> usize {
        self.dma.phys as usize
    }

    pub fn size(&self) -> usize {
        self.layout.size
    }

    pub fn available_descriptors(&self) -> u16 {
        self.num_free
    }

    pub fn into_dma(self) -> DmaBuffer {
        self.dma
    }

    pub fn desc_ptr(&self, idx: usize) -> *mut VirtqDesc {
        unsafe {
            self.dma
                .virt
                .byte_add(self.layout.desc_offset + idx * size_of::<VirtqDesc>())
                .cast::<VirtqDesc>()
                .as_ptr()
        }
    }

    pub fn avail_hdr_ptr(&self) -> *mut VirtqAvailHeader {
        unsafe {
            self.dma
                .virt
                .byte_add(self.layout.avail_offset)
                .cast::<VirtqAvailHeader>()
                .as_ptr()
        }
    }

    pub fn avail_ring_ptr(&self, slot: usize) -> *mut u16 {
        unsafe {
            self.dma
                .virt
                .byte_add(self.layout.desc_offset + size_of::<VirtqAvailHeader>() + slot * 2)
                .cast::<u16>()
                .as_ptr()
        }
    }

    pub fn used_hdr_ptr(&self) -> *const VirtqUsedHeader {
        unsafe {
            self.dma
                .virt
                .byte_add(self.layout.used_offset)
                .cast::<VirtqUsedHeader>()
                .as_ptr()
        }
    }

    pub fn used_ring_ptr(&self, slot: usize) -> *const VirtqUsedElement {
        unsafe {
            self.dma
                .virt
                .byte_add(
                    self.layout.used_offset
                        + size_of::<VirtqUsedHeader>()
                        + slot * size_of::<VirtqUsedElement>(),
                )
                .cast::<VirtqUsedElement>()
                .as_ptr()
        }
    }

    fn alloc_desc(&mut self) -> u16 {
        let idx = self.free_head;
        self.free_head = self.next[idx as usize];
        self.num_free -= 1;
        idx
    }

    fn free_desc(&mut self, idx: u16) {
        self.next[idx as usize] = self.free_head;
        self.free_head = idx;
        self.num_free += 1;
    }

    unsafe fn publish_avail(&mut self, head: u16) {
        let slot = (self.avail_idx as usize) & (self.layout.size - 1);
        unsafe { write_volatile(self.avail_ring_ptr(slot), head) };

        fence(Ordering::Release);

        self.avail_idx = self.avail_idx.wrapping_add(1);

        unsafe {
            let hdr = self.avail_hdr_ptr();
            write_volatile(&raw mut (*hdr).index, self.avail_idx);
        }
    }

    pub fn push(&mut self, buffers: &[QueueElement]) -> Result<u16, QueueError> {
        if self.num_free as usize > buffers.len() {
            return Err(QueueError::QueueFull);
        }

        let mut head: Option<u16> = None;

        for buffer in buffers.into_iter().rev() {
            let idx = self.alloc_desc();
            self.next[idx as usize] = head.unwrap_or(FREE_END);

            let rw = if buffer.write {
                DescFlags::WRITE
            } else {
                DescFlags::READ_ONLY
            };

            let (flags, next) = match head {
                Some(n) => (rw | DescFlags::NEXT, n),
                None => (rw, 0),
            };

            let desc = VirtqDesc {
                addr: buffer.paddr,
                len: buffer.len,
                flags: flags.into(),
                next,
            };

            unsafe { write_volatile(self.desc_ptr(idx as usize), desc) };

            head = Some(idx);
        }

        let head = head.ok_or(QueueError::EmptyBuffers)?;
        unsafe { self.publish_avail(head) };
        Ok(head)
    }

    fn free_chain(&mut self, head: u16) {
        let mut curr = head;
        while curr != FREE_END {
            let next = self.next[curr as usize];
            self.free_desc(curr);
            curr = next;
        }
    }

    fn used_index(&self) -> u16 {
        unsafe { read_volatile(&raw const (*self.used_hdr_ptr()).index) }
    }

    fn can_pop(&self) -> bool {
        let used_idx = self.used_index();
        self.last_used_idx != used_idx
    }

    pub fn pop_used(&mut self) -> Option<VirtqUsedElement> {
        if !self.can_pop() {
            return None;
        }

        // Ensure `used.index` is observed before reading `used.ring(slot)`
        fence(Ordering::Acquire);

        let slot = self.last_used_idx as usize & (self.layout.size - 1);
        let element = unsafe { read_volatile(self.used_ring_ptr(slot)) };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        let head = element.index;

        self.free_chain(head as u16);

        Some(VirtqUsedElement {
            index: head as u32,
            len: element.len,
        })
    }
}
