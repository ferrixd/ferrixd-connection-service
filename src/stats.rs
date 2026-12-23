//! Statistics from the heartbeats. No figure is about fewer than
//! [`SMALLEST`] instances, also not one that others give away.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::report::{COUNTS, Heartbeat, UPTIMES};

pub const SMALLEST: usize = 5;

/// A figure of the statistics: the names of the groups and their sizes. Those
/// that are too small are together in "other".
pub type Groups = Vec<(String, usize)>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    /// Active instances; 0 also stands for fewer than [`SMALLEST`].
    pub instances: usize,
    pub versions: Groups,
    pub plugin_abis: Groups,
    pub systems: Groups,
    pub uptimes: Groups,
    pub users: Groups,
    pub channels: Groups,
    /// An instance can have several.
    pub features: Groups,
}

impl Stats {
    #[must_use]
    pub fn of(beats: &[Heartbeat]) -> Self {
        if beats.len() < SMALLEST {
            return Self::default();
        }
        let by = |name: fn(&Heartbeat) -> String| {
            let mut counts = BTreeMap::new();
            for beat in beats {
                *counts.entry(name(beat)).or_insert(0) += 1;
            }
            merge_small(counts)
        };
        let mut features = BTreeMap::new();
        for beat in beats {
            let mut own = beat.features.clone();
            own.sort();
            own.dedup();
            for feature in own {
                *features.entry(feature).or_insert(0) += 1;
            }
        }
        // Nor may the instances *without* a feature be too few.
        features
            .retain(|_, n| *n >= SMALLEST && (*n == beats.len() || beats.len() - *n >= SMALLEST));
        Self {
            instances: beats.len(),
            versions: by(|b| b.version.clone()),
            plugin_abis: by(|b| b.plugin_abi.to_string()),
            systems: by(|b| b.os.clone()),
            uptimes: in_order(by(|b| b.uptime.clone()), &UPTIMES),
            users: in_order(by(|b| b.users.clone()), &COUNTS),
            channels: in_order(by(|b| b.channels.clone()), &COUNTS),
            features: largest_first(features),
        }
    }
}

fn largest_first(counts: BTreeMap<String, usize>) -> Groups {
    let mut groups: Groups = counts.into_iter().collect();
    groups.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    groups
}

/// Put groups that are too small together, and with them the next larger ones
/// until they are enough: with the total known, a rest would be, too.
fn merge_small(counts: BTreeMap<String, usize>) -> Groups {
    let mut groups = largest_first(counts);
    let mut other = 0;
    while let Some((_, n)) = groups.last() {
        if *n >= SMALLEST && (other == 0 || other >= SMALLEST) {
            break;
        }
        other += n;
        groups.pop();
    }
    if other > 0 {
        groups.push(("other".to_owned(), other));
    }
    groups
}

fn in_order(mut groups: Groups, order: &[&str]) -> Groups {
    groups.sort_by_key(|(name, _)| order.iter().position(|o| o == name).unwrap_or(order.len()));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beats(versions: &[(&str, usize)]) -> Vec<Heartbeat> {
        let beat = |version: &str| Heartbeat {
            protocol: 1,
            instance: String::new(),
            version: version.to_owned(),
            plugin_abi: 4,
            os: "linux".into(),
            uptime: "7-29d".into(),
            users: "1-9".into(),
            channels: "10-49".into(),
            features: vec![format!("f{version}"), "all".into(), "all".into()],
        };
        versions
            .iter()
            .flat_map(|(v, n)| vec![beat(v); *n])
            .collect()
    }

    fn versions(counts: &[(&str, usize)]) -> Vec<(String, usize)> {
        Stats::of(&beats(counts)).versions
    }

    #[test]
    fn small_groups_are_not_shown() {
        let show = |v: &[(&str, usize)]| {
            v.iter()
                .map(|(a, n)| ((*a).to_owned(), *n))
                .collect::<Vec<_>>()
        };
        assert_eq!(Stats::of(&beats(&[("1", 4)])), Stats::default());
        assert_eq!(versions(&[("1", 5), ("2", 9)]), show(&[("2", 9), ("1", 5)]));
        assert_eq!(
            versions(&[("1", 3), ("2", 2), ("3", 9)]),
            show(&[("3", 9), ("other", 5)])
        );
        // 9 − 7 would give away the two others.
        assert_eq!(versions(&[("1", 2), ("2", 7)]), show(&[("other", 9)]));
        assert_eq!(
            versions(&[("1", 2), ("2", 7), ("3", 9)]),
            show(&[("3", 9), ("other", 9)])
        );
    }

    #[test]
    fn features_are_shown_if_neither_side_is_small() {
        let stats = Stats::of(&beats(&[("1", 7), ("2", 5), ("3", 1)]));
        assert_eq!(
            stats.features,
            [("all".into(), 13), ("f1".into(), 7), ("f2".into(), 5)]
        );
        assert_eq!(
            Stats::of(&beats(&[("1", 7), ("2", 4)])).features,
            [("all".into(), 11)]
        );
        assert_eq!(stats.users, [("1-9".into(), 13)]);
    }
}
