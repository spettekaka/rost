use core::net::Ipv4Addr;

use crate::net::MacAddr;

const MAX_RETRIES: usize = 3;
const RETRY_INTERVAL: u64 = 1_000;

#[derive(Copy, Debug, Clone, PartialEq, Eq)]
enum Status {
    Incomplete { retry_at: u64, retries: u8 },
    Reachable { mac: MacAddr, expires_at: u64 },
    Static { mac: MacAddr },
}

#[derive(Copy, Debug, Clone)]
struct ArpEntry {
    ip: Ipv4Addr,
    state: Status,
    last_used: u64,
}

#[derive(Copy, Debug, Clone, PartialEq, Eq)]
pub enum LookupResult {
    Hit(MacAddr),
    Pending,
    Miss,
}

/// Arp cache
///
/// currently implemented as a linear search. If we go above 128 entries, consider a tree structure
pub struct ArpCache<const N: usize> {
    entries: [Option<ArpEntry>; N],
    ttl: u64,
}

impl<const N: usize> ArpCache<N> {
    pub const fn new(ttl: u64) -> Self {
        Self {
            entries: [None; N],
            ttl,
        }
    }

    pub fn start_resolution(&mut self, ip: Ipv4Addr, now: u64) -> bool {
        if ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast() || ip.is_loopback() {
            return false;
        }

        let new = ArpEntry {
            ip,
            state: Status::Incomplete {
                retry_at: now.saturating_add(RETRY_INTERVAL),
                retries: 0,
            },
            last_used: now,
        };

        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.ip == ip))
        {
            if matches!(slot, Some(e) if matches!(e.state, Status::Reachable { expires_at, .. } if now >= expires_at))
            {
                *slot = Some(new);
                return true;
            }
            return false;
        }

        if let Some(slot) = self.find_evict_slot(now) {
            *slot = Some(new);
            return true;
        }

        false
    }

    fn find_evict_slot(&mut self, now: u64) -> Option<&mut Option<ArpEntry>> {
        // Use first empty slot or or an expired slot
        if let Some(slot) = self.entries.iter_mut().find(|s| match s {
            None => true,
            Some(e) => match e.state {
                Status::Reachable { expires_at, .. } if now >= expires_at => true,
                _ => false,
            },
        }) {
            return Some(slot);
        }

        // Evict LRU non-static entry
        let lru = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, s)| !matches!(s, Some(e) if matches!(e.state, Status::Static { .. })))
            .min_by_key(|(_, s)| s.map_or(0, |e| e.last_used))
            .map(|(i, _)| i)?;
        Some(&mut self.entries[lru])
    }

    pub fn lookup(&mut self, ip: Ipv4Addr, now: u64) -> LookupResult {
        for slot in &mut self.entries {
            let Some(entry) = slot else { continue };
            if entry.ip != ip {
                continue;
            }

            match entry.state {
                Status::Reachable { mac, expires_at } if now < expires_at => {
                    entry.last_used = now;
                    return LookupResult::Hit(mac);
                }
                Status::Reachable { .. } => {
                    *slot = None;
                    return LookupResult::Miss;
                }
                Status::Static { mac } => {
                    entry.last_used = now;
                    return LookupResult::Hit(mac);
                }
                Status::Incomplete { .. } => return LookupResult::Pending,
            }
        }
        LookupResult::Miss
    }

    pub fn insert(&mut self, ip: Ipv4Addr, mac: MacAddr, now: u64) {
        if mac.is_broadcast() || mac.is_multicast() || mac == MacAddr::EMPTY {
            return;
        }

        if ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast() || ip.is_loopback() {
            return;
        }

        let new = ArpEntry {
            ip,
            state: Status::Reachable {
                mac,
                expires_at: now.saturating_add(self.ttl),
            },
            last_used: now,
        };

        // 1. Update an existing entry if it exists
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.ip == ip))
        {
            if !matches!(slot, Some(e) if matches!(e.state, Status::Static {.. })) {
                *slot = Some(new);
            }
            return;
        }

        if let Some(slot) = self.find_evict_slot(now) {
            *slot = Some(new);
        }
    }

    pub fn next_retry(&mut self, now: u64) -> Option<Ipv4Addr> {
        for slot in self.entries.iter_mut() {
            let Some(entry) = slot else { continue };
            let Status::Incomplete { retry_at, retries } = &mut entry.state else {
                continue;
            };

            if now < *retry_at {
                continue;
            }

            if *retries > MAX_RETRIES as u8 {
                *slot = None;
                continue;
            }

            *retries += 1;
            *retry_at = now.saturating_add(RETRY_INTERVAL);

            return Some(entry.ip);
        }
        None
    }

    pub fn insert_static(&mut self, ip: Ipv4Addr, mac: MacAddr, now: u64) {
        if mac.is_broadcast() || mac.is_multicast() || mac == MacAddr::EMPTY {
            return;
        }

        if ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast() || ip.is_loopback() {
            return;
        }

        let new = ArpEntry {
            ip,
            state: Status::Static { mac },
            last_used: now,
        };

        // 1. Update an existing entry if it exists
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.ip == ip))
        {
            if !matches!(slot, Some(e) if matches!(e.state, Status::Static {.. })) {
                *slot = Some(new);
            }
            return;
        }

        if let Some(slot) = self.find_evict_slot(now) {
            *slot = Some(new);
        }
    }
}
