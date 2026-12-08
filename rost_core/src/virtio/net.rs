use zeroize::Zeroize;

use crate::consts::PAGE_SIZE;
use crate::dma::DmaAllocator;
use crate::net::{MacAddr, NetError};
use crate::net::device::NetDevice;
use crate::virtio::DeviceStatus;
use crate::virtio::common::{QUEUE_SIZE, VirtioQueueLayout};
use crate::virtio::device::network::{Features, RegisterOffset};
use crate::virtio::net::frame::{MAX_RX_FRAMES, RxFrame, RxRing};
use crate::virtio::net::pool::PacketPool;
use crate::virtio::net::proto::{NET_HDR_SIZE, VirtioNetError};
use crate::virtio::queue::{QueueElement, VirtioQueue};
use crate::virtio::virtio_mmio::LegacyMmioTransport;

pub mod frame;
pub mod pool;
pub mod proto;

pub const MAX_FRAME_BYTES: usize = 1524; // Eth hdr (14) + VLAN (4) + MTU (1500)
pub const PKT_BUF_SIZE: usize = 2048;
pub const MAC_LEN: usize = 6;

pub const RX_QUEUE: u32 = 0;
pub const TX_QUEUE: u32 = 1;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LinkStatus {
    Up,
    Down,
}

impl From<u16> for LinkStatus {
    fn from(val: u16) -> Self {
        if val & 1 == 0 { Self::Down } else { Self::Up }
    }
}

pub struct VirtIONet {
    mmio: LegacyMmioTransport,
    rx_queue: Option<VirtioQueue>,
    tx_queue: Option<VirtioQueue>,
    rx_pool: Option<PacketPool>,
    tx_pool: Option<PacketPool>,
    mac: MacAddr,
    frames: RxRing,
}

impl VirtIONet {
    pub fn new(mmio: LegacyMmioTransport) -> Self {
        Self {
            mmio,
            rx_queue: None,
            tx_queue: None,
            rx_pool: None,
            tx_pool: None,
            mac: MacAddr::EMPTY,
            frames: RxRing::new(MAX_RX_FRAMES),
        }
    }

    fn populate_rx(&mut self) -> Result<bool, VirtioNetError> {
        let rx_q = self.rx_queue.as_mut().ok_or(VirtioNetError::NotInitialized)?;
        let pool = self.rx_pool.as_mut().ok_or(VirtioNetError::NotInitialized)?;

        let mut pushed = false;

        while let Some(slot) = pool.free_slots.pop() {
            match rx_q.push(&[QueueElement {
                paddr: pool.slot_paddr(slot),
                len: PKT_BUF_SIZE as u32,
                write: true,
            }]) {
                Ok(head) => {
                    pool.desc_to_slot[head as usize] = Some(slot);
                    pushed = true;
                }
                Err(e) => {
                    pool.free_slots.push(slot);
                    return Err(VirtioNetError::Queue(e));
                }
            }
        }

        Ok(pushed)
    }

    fn setup_rx(&mut self, alloc: &mut impl DmaAllocator) -> Result<bool, VirtioNetError> {
        let rx_max = self.mmio.max_queue_size(RX_QUEUE);
        let rx_queue_size = (QUEUE_SIZE as u32).min(rx_max);

        let rx_pool = PacketPool::new(rx_queue_size as usize, alloc);
        self.rx_pool = Some(rx_pool);

        let rx_layout = VirtioQueueLayout::new(rx_queue_size as usize, PAGE_SIZE, PAGE_SIZE);
        let dma_buffer_rx = alloc
            .alloc_pages(rx_layout.pages(PAGE_SIZE))
            .ok_or(VirtioNetError::AllocFailed)?;
        let rx_queue = match VirtioQueue::new(rx_queue_size as u16, dma_buffer_rx) {
            Ok(q) => q,
            Err(e) => return Err(VirtioNetError::Queue(e)),
        };
        self.mmio
            .setup_queue(RX_QUEUE, rx_queue_size, rx_queue.phy_addr());
        self.rx_queue = Some(rx_queue);

        self.populate_rx()
    }

    fn setup_tx(&mut self, alloc: &mut impl DmaAllocator) -> Result<(), VirtioNetError> {
        let tx_max = self.mmio.max_queue_size(TX_QUEUE);
        let tx_queue_size = (QUEUE_SIZE as u32).min(tx_max);

        let tx_pool = PacketPool::new(tx_queue_size as usize, alloc);
        self.tx_pool = Some(tx_pool);

        let tx_layout = VirtioQueueLayout::new(tx_queue_size as usize, PAGE_SIZE, PAGE_SIZE);
        let dma_buffer_tx = alloc
            .alloc_pages(tx_layout.pages(PAGE_SIZE))
            .ok_or(VirtioNetError::AllocFailed)?;
        let tx_queue = match VirtioQueue::new(tx_queue_size as u16, dma_buffer_tx) {
            Ok(q) => q,
            Err(e) => return Err(VirtioNetError::Queue(e)),
        };
        self.mmio
            .setup_queue(TX_QUEUE, tx_queue_size, tx_queue.phy_addr());
        self.tx_queue = Some(tx_queue);
        Ok(())
    }

    fn read_mac(&mut self) {
        let mut addr = [0u8; MAC_LEN];
        addr[0] = self.mmio.read_config_u8(RegisterOffset::MACAddr1 as usize);
        addr[1] = self.mmio.read_config_u8(RegisterOffset::MACAddr2 as usize);
        addr[2] = self.mmio.read_config_u8(RegisterOffset::MACAddr3 as usize);
        addr[3] = self.mmio.read_config_u8(RegisterOffset::MACAddr4 as usize);
        addr[4] = self.mmio.read_config_u8(RegisterOffset::MACAddr5 as usize);
        addr[5] = self.mmio.read_config_u8(RegisterOffset::MACAddr6 as usize);

        self.mac = MacAddr::from_bytes(&addr);
    }

    pub fn print_mac(&self) {
        log::info!("{}", self.mac);
    }

    pub fn mac(&self) -> MacAddr {
        self.mac
    }

    pub fn link_up(&self) -> LinkStatus {
        let val = self.mmio.read_config_u16(RegisterOffset::Status as usize);
        LinkStatus::from(val)
    }

    pub fn frame(&mut self, frame: &mut RxFrame) -> bool {
        self.frames.pop(frame)
    }

    pub fn init(&mut self, alloc: &mut impl DmaAllocator) -> Result<(), VirtioNetError> {
        // Reset
        self.mmio.reset();

        // Ack and init driver
        self.mmio.set_status(DeviceStatus::ACK);
        self.mmio.add_status(DeviceStatus::DRIVER);

        // Set features
        let host_features = self.mmio.host_features_sel(RX_QUEUE);
        let supported = (Features::VirtIONetMAC as u32) | (Features::VirtIONetStatus as u32);

        self.mmio
            .set_guest_features(RX_QUEUE, host_features & supported);
        self.mmio.set_guest_features(TX_QUEUE, 0);

        // Setup queues
        self.mmio.set_guest_page_size(PAGE_SIZE as u32);
        let pushed = self.setup_rx(alloc)?;
        self.setup_tx(alloc)?;

        // Finalize
        self.mmio.add_status(DeviceStatus::DRIVER_OK);

        if pushed {
            self.mmio.notify_queue(RX_QUEUE);
        }

        self.read_mac();

        Ok(())
    }

    pub fn reclaim_tx(&mut self) -> Result<(), VirtioNetError> {
        let tx_q = self.tx_queue.as_mut().ok_or(VirtioNetError::NotInitialized)?;
        let tx_p = self.tx_pool.as_mut().ok_or(VirtioNetError::NotInitialized)?;

        while let Some(head) = tx_q.pop_used() {
            if let Some(slot) = tx_p.desc_to_slot[head.index as usize].take() {
                tx_p.free_slots.push(slot);
            }
        }
        Ok(())
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), VirtioNetError> {
        self.reclaim_tx()?;

        if frame.len() > MAX_FRAME_BYTES {
            return Err(VirtioNetError::FrameTooLarge);
        }

        if NET_HDR_SIZE + frame.len() > PKT_BUF_SIZE {
            return Err(VirtioNetError::FrameTooLarge);
        }

        let tx_p = self.tx_pool.as_mut().ok_or(VirtioNetError::NotInitialized)?;
        let slot = tx_p.free_slots.pop().ok_or(VirtioNetError::NoFreeBuffers)?;

        tx_p.slot_mut(slot)[..NET_HDR_SIZE].zeroize();
        tx_p.slot_mut(slot)[NET_HDR_SIZE..NET_HDR_SIZE + frame.len()].copy_from_slice(frame);

        let entry = QueueElement {
            paddr: tx_p.slot_paddr(slot),
            len: (NET_HDR_SIZE + frame.len()) as u32,
            write: false,
        };

        let tx_q = self.tx_queue.as_mut().ok_or(VirtioNetError::NotInitialized)?;
        let head = match tx_q.push(&[entry]) {
            Ok(head) => head,
            Err(e) => return Err(VirtioNetError::Queue(e)),
        };

        tx_p.desc_to_slot[head as usize] = Some(slot);

        self.mmio.notify_queue(TX_QUEUE);
        Ok(())
    }

    pub fn handle_interrupt(&mut self) -> Result<(), VirtioNetError> {
        self.ack_interrupt();
        self.reclaim_tx()
    }

    fn ack_interrupt(&mut self) {
        let status = self.mmio.interrupt_status();
        self.mmio.ack_interrupt(status);

        let rx_q = self.rx_queue.as_mut().expect("VirtIO-Net not initialized");

        while let Some(elem) = rx_q.pop_used() {
            let rx_p = self.rx_pool.as_mut().expect("VirtIO-Net not initialized");
            if let Some(slot) = rx_p.desc_to_slot[elem.index as usize].take() {
                let frame = &rx_p.slot_ref(slot)[NET_HDR_SIZE..elem.len as usize];
                let _ = self.frames.push(frame);
                rx_p.free_slots.push(slot);
            }
        }

        let _ = self.populate_rx();
        self.mmio.notify_queue(RX_QUEUE);
    }
}

impl NetDevice for VirtIONet {
    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        self.send_frame(frame).map_err(Into::into)
    }

    fn recv_frame(&mut self, dst: &mut RxFrame) -> bool {
        self.frame(dst)
    }
}
