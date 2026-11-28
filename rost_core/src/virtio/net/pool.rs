extern crate alloc;
use alloc::{boxed::Box, vec, vec::Vec};

use crate::{
    consts::PAGE_SIZE,
    dma::{DmaAllocator, DmaBuffer},
    virtio::net::PKT_BUF_SIZE,
};

pub struct PacketPool {
    pub dma: DmaBuffer,
    pub free_slots: Vec<usize>,
    pub desc_to_slot: Box<[Option<usize>]>,
}

impl PacketPool {
    pub fn new(queue_size: usize, alloc: &mut impl DmaAllocator) -> Self {
        let total_bytes = queue_size * PKT_BUF_SIZE;
        let pages = total_bytes.div_ceil(PAGE_SIZE);
        let mut dma = alloc
            .alloc_pages(pages)
            .expect("Failed ot allocate packet pool");

        dma.zeroize();

        Self {
            dma,
            free_slots: (0..queue_size).rev().collect(),
            desc_to_slot: vec![None; queue_size].into_boxed_slice(),
        }
    }

    pub fn slot_paddr(&self, slot: usize) -> u64 {
        self.dma.phys + (slot * PKT_BUF_SIZE) as u64
    }

    pub fn slot_mut(&mut self, slot: usize) -> &mut [u8] {
        unsafe {
            let ptr = self.dma.virt.as_ptr().add(slot * PKT_BUF_SIZE);
            core::slice::from_raw_parts_mut(ptr, PKT_BUF_SIZE)
        }
    }

    pub fn slot_ref(&self, slot: usize) -> &[u8] {
        unsafe {
            let ptr = self.dma.virt.as_ptr().add(slot * PKT_BUF_SIZE);
            core::slice::from_raw_parts(ptr, PKT_BUF_SIZE)
        }
    }
}
