use crate::net::NetError;
use crate::virtio::queue::QueueError;

pub const NET_HDR_SIZE: usize = size_of::<VirtioNetHdr>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioNetError {
    AllocFailed,
    NotInitialized,
    FrameTooLarge,
    Queue(QueueError),
    NoFreeBuffers,
}

impl From<VirtioNetError> for NetError {
    fn from(err: VirtioNetError) -> Self {
        match err {
            VirtioNetError::NotInitialized => Self::NotInitialized,
            VirtioNetError::FrameTooLarge => Self::FrameTooLarge,
            VirtioNetError::NoFreeBuffers => Self::NoFreeBuffers,
            VirtioNetError::AllocFailed | VirtioNetError::Queue(_) => Self::DeviceError,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
/// Not supported: VIRTIO_NET_F_MRG_RXBUG
pub struct VirtioNetHdr {
    /// Bit 0: Needs checksum
    /// Bit 1: Received packet has valid data
    /// Bit 2: if VIRTIO_NET_F_RSC_EXT was negoitated the device processes dupicated ACK segments,
    /// reports number of coalesced TCP segments in csum_start field and number of duplciated ACK
    /// segments in csum_offset field and ses bit 2 in flags
    pub flags: u8,
    /// 0: None, 1: TCPv4, 3: UDP 4: TCPv6 0x80: ECN
    pub gso_type: u8,
    /// Size of the header to be sued during the segmentaiton
    pub hdr_len: u16,
    /// Maxium segment size (not including header)
    pub gso_len: u16,
    /// The position to begin calculating the checksum
    pub csum_start: u16,
    /// The position after csum start to store the checksum
    pub csum_offset: u16,
}
