use crate::consts::PAGE_SIZE;
use crate::dma::DmaAllocator;
use crate::virtio::DeviceStatus;
use crate::virtio::common::{QUEUE_SIZE, VirtioQueueLayout};
use crate::virtio::device::network::{Features, RegisterOffset};
use crate::virtio::net::pool::PacketPool;
use crate::virtio::net::proto::NetError;
use crate::virtio::queue::{QueueElement, VirtioQueue};
use crate::virtio::virtio_mmio::LegacyMmioTransport;

pub mod pool;
pub mod proto;

pub const MAX_FRAME_BYTES: usize = 1524; // Eth hdr (14) + VLAN (4) + MTU (1500)
pub const PKT_BUF_SIZE: usize = 2048;
pub const MAC_LEN: usize = 6;

pub struct VirtIONet {
    mmio: LegacyMmioTransport,
    rx_queue: Option<VirtioQueue>,
    tx_queue: Option<VirtioQueue>,
    rx_pool: Option<PacketPool>,
    tx_pool: Option<PacketPool>,
    mac: [u8; MAC_LEN],
}

impl VirtIONet {
    pub fn new(mmio: LegacyMmioTransport) -> Self {
        Self {
            mmio,
            rx_queue: None,
            tx_queue: None,
            rx_pool: None,
            tx_pool: None,
            mac: [0; MAC_LEN],
        }
    }

    fn populate_rx(&mut self) -> Result<bool, NetError> {
        let rx_q = self.rx_queue.as_mut().ok_or(NetError::NotInitialized)?;
        let pool = self.rx_pool.as_mut().ok_or(NetError::NotInitialized)?;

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
                    return Err(NetError::Queue(e));
                }
            }
        }

        Ok(pushed)
    }

    fn setup_rx(&mut self, alloc: &mut impl DmaAllocator) -> Result<bool, NetError> {
        let rx_max = self.mmio.max_queue_size(0);
        let rx_queue_size = (QUEUE_SIZE as u32).min(rx_max);

        let rx_pool = PacketPool::new(rx_queue_size as usize, alloc);
        self.rx_pool = Some(rx_pool);

        let rx_layout = VirtioQueueLayout::new(rx_queue_size as usize, PAGE_SIZE, PAGE_SIZE);
        let dma_buffer_rx = alloc
            .alloc_pages(rx_layout.pages(PAGE_SIZE))
            .ok_or(NetError::AllocFailed)?;
        let rx_queue = match VirtioQueue::new(rx_queue_size as u16, dma_buffer_rx) {
            Ok(q) => q,
            Err(e) => return Err(NetError::Queue(e)),
        };
        self.mmio.setup_queue(0, rx_queue_size, rx_queue.phy_addr());
        self.rx_queue = Some(rx_queue);

        self.populate_rx()
    }

    fn setup_tx(&mut self, alloc: &mut impl DmaAllocator) -> Result<(), NetError> {
        let tx_max = self.mmio.max_queue_size(1);
        let tx_queue_size = (QUEUE_SIZE as u32).min(tx_max);

        let tx_pool = PacketPool::new(tx_queue_size as usize, alloc);
        self.tx_pool = Some(tx_pool);

        let tx_layout = VirtioQueueLayout::new(tx_queue_size as usize, PAGE_SIZE, PAGE_SIZE);
        let dma_buffer_tx = alloc
            .alloc_pages(tx_layout.pages(PAGE_SIZE))
            .ok_or(NetError::AllocFailed)?;
        let tx_queue = match VirtioQueue::new(tx_queue_size as u16, dma_buffer_tx) {
            Ok(q) => q,
            Err(e) => return Err(NetError::Queue(e)),
        };
        self.mmio.setup_queue(1, tx_queue_size, tx_queue.phy_addr());
        self.tx_queue = Some(tx_queue);
        Ok(())
    }

    fn read_mac(&mut self) {
        self.mac[0] = self.mmio.read_config_u8(RegisterOffset::MACAddr1 as usize);
        self.mac[1] = self.mmio.read_config_u8(RegisterOffset::MACAddr2 as usize);
        self.mac[2] = self.mmio.read_config_u8(RegisterOffset::MACAddr3 as usize);
        self.mac[3] = self.mmio.read_config_u8(RegisterOffset::MACAddr4 as usize);
        self.mac[4] = self.mmio.read_config_u8(RegisterOffset::MACAddr5 as usize);
        self.mac[5] = self.mmio.read_config_u8(RegisterOffset::MACAddr6 as usize);
    }

    pub fn print_mac(&self) {
        log::info!(
            "MAC: {:X}:{:X}:{:X}:{:X}:{:X}:{:X}",
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5]
        );
    }

    pub fn init(&mut self, alloc: &mut impl DmaAllocator) -> Result<(), NetError> {
        // Reset
        self.mmio.reset();

        // Ack and init driver
        self.mmio.set_status(DeviceStatus::ACK);
        self.mmio.add_status(DeviceStatus::DRIVER);

        // Set features
        let host_features = self.mmio.host_features_sel(0);
        let supported = (Features::VirtIONetMAC as u32) | (Features::VirtIONetStatus as u32);

        self.mmio.set_guest_features(0, host_features & supported);
        self.mmio.set_guest_features(1, 0);

        // Setup queues
        self.mmio.set_guest_page_size(PAGE_SIZE as u32);
        let pushed = self.setup_rx(alloc)?;
        self.setup_tx(alloc)?;

        // Finalize
        self.mmio.add_status(DeviceStatus::DRIVER_OK);

        if pushed {
            self.mmio.notify_queue(0);
        }

        self.read_mac();

        Ok(())
    }
}
