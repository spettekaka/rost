extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::ops::{Deref, DerefMut};

use crate::virtio::{
    common::QUEUE_SIZE,
    net::{PKT_BUF_SIZE, proto::VirtioNetError},
};

pub const MAX_RX_FRAMES: usize = 4 * QUEUE_SIZE;

pub struct RxRing {
    buf: Box<[RxFrame]>,
    capacity: usize,
    len: usize,
    head: usize,
}

#[derive(Clone, Debug)]
pub struct RxFrame {
    pub data: [u8; PKT_BUF_SIZE],
    pub len: u16,
}

impl Default for RxFrame {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Deref for RxFrame {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for RxFrame {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for RxFrame {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl RxFrame {
    pub const EMPTY: Self = Self {
        data: [0u8; PKT_BUF_SIZE],
        len: 0,
    };

    pub fn write_data(&mut self, data: &[u8]) -> Result<(), VirtioNetError> {
        if data.len() > PKT_BUF_SIZE {
            return Err(VirtioNetError::FrameTooLarge);
        }
        self.data[..data.len()].copy_from_slice(data);
        self.len = data.len() as u16;
        Ok(())
    }

    pub fn from(data: &[u8]) -> Result<Self, VirtioNetError> {
        let mut frame = Self::EMPTY;
        frame.write_data(data)?;
        Ok(frame)
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..self.len as usize]
    }
}

impl RxRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![RxFrame::EMPTY; capacity].into_boxed_slice(),
            capacity,
            len: 0,
            head: 0,
        }
    }

    pub fn push(&mut self, src: &[u8]) -> Result<bool, VirtioNetError> {
        if self.len == self.capacity {
            return Ok(false);
        }

        let tail = (self.head + self.len) % self.capacity;
        self.buf[tail].write_data(src)?;
        self.len += 1;
        Ok(true)
    }

    pub fn pop(&mut self, dst: &mut RxFrame) -> bool {
        if self.len == 0 {
            return false;
        }

        let _ = dst.write_data(&self.buf[self.head]);
        self.head = (self.head + 1) % self.capacity;
        self.len -= 1;
        true
    }
}
