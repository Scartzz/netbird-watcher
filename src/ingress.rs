use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use ring::digest::{SHA256, digest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngressPool {
    network: Ipv4Net,
    prefix: u8,
}

impl IngressPool {
    pub const fn netbird() -> Self {
        Self {
            network: Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
            prefix: 24,
        }
    }

    pub fn contains(&self, cidr: Ipv4Net) -> bool {
        cidr.prefix_len() == self.prefix
            && cidr.addr() == cidr.network()
            && self.network.contains(&cidr.network())
    }

    pub fn select(&self, occupied: &[Ipv4Net], watcher_id: &str) -> Option<Ipv4Net> {
        let count = 1u32 << (self.prefix - self.network.prefix_len());
        let hash = digest(&SHA256, watcher_id.as_bytes());
        let start = u32::from_be_bytes(hash.as_ref()[..4].try_into().unwrap()) % count;
        let base = u32::from(self.network.network());
        let last = u32::from(self.network.broadcast());
        let host_bits = 32 - self.prefix;

        // Work in candidate indices so even a pool-sized conflict can be skipped at once.
        let mut occupied_ranges: Vec<_> = occupied
            .iter()
            .filter(|&&cidr| overlaps(self.network, cidr))
            .map(|cidr| {
                let first = u32::from(cidr.network()).max(base);
                let last = u32::from(cidr.broadcast()).min(last);
                ((first - base) >> host_bits, (last - base) >> host_bits)
            })
            .collect();
        occupied_ranges.sort_unstable();

        let first_free = |from: u32, until: u32| {
            let mut index = from;
            for &(first, last) in &occupied_ranges {
                if index < first {
                    break;
                }
                index = index.max(last + 1);
            }
            (index < until).then_some(index)
        };
        first_free(start, count)
            .or_else(|| first_free(0, start))
            .and_then(|index| Ipv4Net::new((base + (index << host_bits)).into(), self.prefix).ok())
    }
}

pub fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_only_canonical_24_bit_subnets_in_the_builtin_pool() {
        let pool = IngressPool::netbird();
        for cidr in ["100.64.0.0/24", "100.80.1.0/24", "100.127.255.0/24"] {
            assert!(pool.contains(cidr.parse().unwrap()));
        }
        for cidr in [
            "100.63.255.0/24",
            "100.128.0.0/24",
            "100.64.1.127/24",
            "100.64.1.0/25",
            "10.20.1.0/24",
        ] {
            assert!(!pool.contains(cidr.parse().unwrap()));
        }
    }

    #[test]
    fn selection_is_stable_and_skips_overlapping_subnets_and_hosts() {
        let pool = IngressPool {
            network: "10.42.0.0/21".parse().unwrap(),
            prefix: 24,
        };
        let initial = pool.select(&[], "watcher-a").unwrap();
        assert_eq!(pool.select(&[], "watcher-a"), Some(initial));
        assert_ne!(pool.select(&[initial], "watcher-a"), Some(initial));

        let occupied = [
            "10.42.4.0/23".parse().unwrap(),
            "10.42.0.0/22".parse().unwrap(),
            "10.42.0.0/24".parse().unwrap(),
            "10.42.6.13/32".parse().unwrap(),
            "192.168.0.0/16".parse().unwrap(),
        ];
        for id in ["watcher-a", "watcher-b", "watcher-c"] {
            assert_eq!(
                pool.select(&occupied, id),
                Some("10.42.7.0/24".parse().unwrap())
            );
        }

        let first = "10.42.0.0/24".parse().unwrap();
        assert_ne!(initial, first);
        let occupied = [
            "10.42.1.0/24".parse().unwrap(),
            "10.42.2.0/23".parse().unwrap(),
            "10.42.4.0/22".parse().unwrap(),
        ];
        assert_eq!(pool.select(&occupied, "watcher-a"), Some(first));
    }

    #[test]
    fn a_supernet_can_exhaust_a_large_pool() {
        let pool = IngressPool::netbird();
        assert!(pool.select(&[], "watcher-a").is_some());
        assert_eq!(
            pool.select(&["100.0.0.0/8".parse().unwrap()], "watcher-a"),
            None
        );
    }
}
