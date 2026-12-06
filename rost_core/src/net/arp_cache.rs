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

#[cfg(test)]
mod tests {
    use super::*;

    const IP1: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 1);
    const IP2: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const IP3: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
    const IP4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 4);

    const MAC1: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const MAC2: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const MAC3: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
    const MAC4: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]);

    #[test]
    fn test_empty_lookup_is_miss() {
        let mut cache = ArpCache::<4>::new(10_000);
        assert_eq!(cache.lookup(IP1, 0), LookupResult::Miss);
    }

    #[test]
    fn test_insert_lookup_and_expiry() {
        let mut cache = ArpCache::<4>::new(1_000);
        cache.insert(IP1, MAC1, 100);

        assert_eq!(cache.lookup(IP1, 100), LookupResult::Hit(MAC1));
        assert_eq!(cache.lookup(IP1, 1_099), LookupResult::Hit(MAC1));
        // At exact expires_at (100 + 1000 = 1100), entry is expired and removed
        assert_eq!(cache.lookup(IP1, 1_100), LookupResult::Miss);
        assert_eq!(cache.lookup(IP1, 1_101), LookupResult::Miss);
    }

    #[test]
    fn test_insert_rejects_invalid_mac_and_ip() {
        let mut cache = ArpCache::<4>::new(1_000);

        // Invalid MACs
        cache.insert(IP1, MacAddr::BROADCAST, 0);
        cache.insert(IP1, MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]), 0); // multicast
        cache.insert(IP1, MacAddr::EMPTY, 0);
        assert_eq!(cache.lookup(IP1, 0), LookupResult::Miss);

        // Invalid IPs
        let invalid_ips = [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1), // multicast
        ];
        for ip in invalid_ips {
            cache.insert(ip, MAC1, 0);
            assert_eq!(cache.lookup(ip, 0), LookupResult::Miss);
        }
    }

    #[test]
    fn test_insert_updates_existing_entry() {
        let mut cache = ArpCache::<4>::new(1_000);
        cache.insert(IP1, MAC1, 100);
        cache.insert(IP1, MAC2, 500);

        assert_eq!(cache.lookup(IP1, 1_200), LookupResult::Hit(MAC2));
        assert_eq!(cache.lookup(IP1, 1_500), LookupResult::Miss);
    }

    #[test]
    fn test_static_entry_never_expires_and_not_overwritten() {
        let mut cache = ArpCache::<4>::new(1_000);
        cache.insert_static(IP1, MAC1, 0);

        assert_eq!(cache.lookup(IP1, u64::MAX), LookupResult::Hit(MAC1));

        // Dynamic insert must not overwrite static
        cache.insert(IP1, MAC2, 100);
        assert_eq!(cache.lookup(IP1, 100), LookupResult::Hit(MAC1));

        // Second insert_static must not overwrite existing static
        cache.insert_static(IP1, MAC2, 200);
        assert_eq!(cache.lookup(IP1, 200), LookupResult::Hit(MAC1));
    }

    #[test]
    fn test_insert_static_replaces_dynamic_and_rejects_invalid() {
        let mut cache = ArpCache::<4>::new(1_000);
        cache.insert_static(IP1, MacAddr::BROADCAST, 0);
        cache.insert_static(Ipv4Addr::UNSPECIFIED, MAC1, 0);
        assert_eq!(cache.lookup(IP1, 0), LookupResult::Miss);

        cache.insert(IP1, MAC1, 0);
        cache.insert_static(IP1, MAC2, 10);
        assert_eq!(cache.lookup(IP1, 50_000), LookupResult::Hit(MAC2));
    }

    #[test]
    fn test_start_resolution_and_rate_limiting() {
        let mut cache = ArpCache::<4>::new(1_000);

        // Invalid IPs rejected
        assert!(!cache.start_resolution(Ipv4Addr::UNSPECIFIED, 0));
        assert!(!cache.start_resolution(Ipv4Addr::BROADCAST, 0));
        assert!(!cache.start_resolution(Ipv4Addr::LOCALHOST, 0));
        assert!(!cache.start_resolution(Ipv4Addr::new(224, 0, 0, 1), 0));

        // First resolution succeeds -> Pending
        assert!(cache.start_resolution(IP1, 100));
        assert_eq!(cache.lookup(IP1, 100), LookupResult::Pending);

        // Duplicate while Incomplete -> false
        assert!(!cache.start_resolution(IP1, 200));

        // Resolving via insert transitions to Reachable
        cache.insert(IP1, MAC1, 200);
        assert_eq!(cache.lookup(IP1, 200), LookupResult::Hit(MAC1));

        // Cannot start_resolution while Reachable and unexpired
        assert!(!cache.start_resolution(IP1, 500));

        // Once expired (200 + 1000 = 1200), start_resolution succeeds again
        assert!(cache.start_resolution(IP1, 1_200));
        assert_eq!(cache.lookup(IP1, 1_200), LookupResult::Pending);
    }

    #[test]
    fn test_next_retry_schedule_and_exhaustion() {
        let mut cache = ArpCache::<4>::new(10_000);
        assert!(cache.start_resolution(IP1, 0));

        // Before RETRY_INTERVAL (1000), no retry
        assert_eq!(cache.next_retry(999), None);

        // retries goes 0 -> 1 -> 2 -> 3 -> 4 (MAX_RETRIES = 3, evicted when retries > 3)
        let mut t = RETRY_INTERVAL;
        for _ in 0..=MAX_RETRIES {
            assert_eq!(cache.next_retry(t), Some(IP1));
            assert_eq!(cache.next_retry(t), None);
            t += RETRY_INTERVAL;
        }

        // Next tick exceeds MAX_RETRIES -> slot cleared
        assert_eq!(cache.next_retry(t), None);
        assert_eq!(cache.lookup(IP1, t), LookupResult::Miss);
    }

    #[test]
    fn test_eviction_prefers_expired_then_lru_and_preserves_static() {
        let mut cache = ArpCache::<3>::new(1_000);

        // Fill cache: IP1 (static), IP2 (t=100), IP3 (t=200)
        cache.insert_static(IP1, MAC1, 0);
        cache.insert(IP2, MAC2, 100);
        cache.insert(IP3, MAC3, 200);

        // Touch IP2 at t=300 so IP3 (last_used=200) becomes LRU non-static
        assert_eq!(cache.lookup(IP2, 300), LookupResult::Hit(MAC2));

        // Insert IP4 at t=400 -> should evict IP3 (LRU non-static), keeping IP1 (static) and IP2
        cache.insert(IP4, MAC4, 400);
        assert_eq!(cache.lookup(IP1, 400), LookupResult::Hit(MAC1));
        assert_eq!(cache.lookup(IP2, 400), LookupResult::Hit(MAC2));
        assert_eq!(cache.lookup(IP3, 400), LookupResult::Miss);
        assert_eq!(cache.lookup(IP4, 400), LookupResult::Hit(MAC4));

        // At t=1100, IP2 (inserted at 100, ttl=1000) is expired; IP4 (inserted at 400) is still valid.
        // Inserting IP3 should evict expired IP2.
        cache.insert(IP3, MAC3, 1_100);
        assert_eq!(cache.lookup(IP1, 1_100), LookupResult::Hit(MAC1));
        assert_eq!(cache.lookup(IP2, 1_100), LookupResult::Miss);
        assert_eq!(cache.lookup(IP3, 1_100), LookupResult::Hit(MAC3));
        assert_eq!(cache.lookup(IP4, 1_100), LookupResult::Hit(MAC4));
    }

    #[test]
    fn test_full_static_cache_cannot_evict() {
        let mut cache = ArpCache::<2>::new(1_000);
        cache.insert_static(IP1, MAC1, 0);
        cache.insert_static(IP2, MAC2, 0);

        assert!(!cache.start_resolution(IP3, 10));
        cache.insert(IP3, MAC3, 10);
        assert_eq!(cache.lookup(IP3, 10), LookupResult::Miss);
        assert_eq!(cache.lookup(IP1, 10), LookupResult::Hit(MAC1));
        assert_eq!(cache.lookup(IP2, 10), LookupResult::Hit(MAC2));
    }
}
