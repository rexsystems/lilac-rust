//! Protocol version numbers Lilac accepts.

/// A protocol version number as sent in the handshake.
pub type ProtocolVersion = i32;

macro_rules! versions {
    ($($name:ident = $num:literal => $label:literal),* $(,)?) => {
        $(pub const $name: ProtocolVersion = $num;)*
        /// Every supported version, oldest first, with its release name.
        pub const SUPPORTED: &[(ProtocolVersion, &str)] = &[$(($num, $label)),*];
    };
}

versions! {
    V1_7_2 = 4 => "1.7.2",
    V1_7_6 = 5 => "1.7.6",
    V1_8 = 47 => "1.8",
    V1_9 = 107 => "1.9",
    V1_9_1 = 108 => "1.9.1",
    V1_9_2 = 109 => "1.9.2",
    V1_9_4 = 110 => "1.9.4",
    V1_10 = 210 => "1.10",
    V1_11 = 315 => "1.11",
    V1_11_1 = 316 => "1.11.1",
    V1_12 = 335 => "1.12",
    V1_12_1 = 338 => "1.12.1",
    V1_12_2 = 340 => "1.12.2",
    V1_13 = 393 => "1.13",
    V1_13_1 = 401 => "1.13.1",
    V1_13_2 = 404 => "1.13.2",
    V1_14 = 477 => "1.14",
    V1_14_1 = 480 => "1.14.1",
    V1_14_2 = 485 => "1.14.2",
    V1_14_3 = 490 => "1.14.3",
    V1_14_4 = 498 => "1.14.4",
    V1_15 = 573 => "1.15",
    V1_15_1 = 575 => "1.15.1",
    V1_15_2 = 578 => "1.15.2",
    V1_16 = 735 => "1.16",
    V1_16_1 = 736 => "1.16.1",
    V1_16_2 = 751 => "1.16.2",
    V1_16_3 = 753 => "1.16.3",
    V1_16_4 = 754 => "1.16.4",
    V1_17 = 755 => "1.17",
    V1_17_1 = 756 => "1.17.1",
    V1_18 = 757 => "1.18",
    V1_18_2 = 758 => "1.18.2",
    V1_19 = 759 => "1.19",
    V1_19_1 = 760 => "1.19.1",
    V1_19_3 = 761 => "1.19.3",
    V1_19_4 = 762 => "1.19.4",
    V1_20 = 763 => "1.20",
    V1_20_2 = 764 => "1.20.2",
    V1_20_3 = 765 => "1.20.3",
    V1_20_5 = 766 => "1.20.5",
    V1_21 = 767 => "1.21",
    V1_21_2 = 768 => "1.21.2",
    V1_21_4 = 769 => "1.21.4",
    V1_21_5 = 770 => "1.21.5",
    V1_21_6 = 771 => "1.21.6",
    V1_21_7 = 772 => "1.21.7",
    V1_21_9 = 773 => "1.21.9",
    V1_21_11 = 774 => "1.21.11",
    V26_1 = 775 => "26.1",
    V26_2 = 776 => "26.2",
    V26_3 = 777 => "26.3",
    V26_4 = 778 => "26.4",
    V26_4_1 = 779 => "26.4.1",
}

/// Oldest supported protocol.
pub const MIN: ProtocolVersion = V1_7_2;
/// Newest supported protocol.
pub const MAX: ProtocolVersion = V26_4_1;

/// True if Lilac can proxy this protocol version.
pub fn is_supported(v: ProtocolVersion) -> bool {
    SUPPORTED.binary_search_by_key(&v, |(n, _)| *n).is_ok()
}

/// Release name of a supported version, e.g. "1.20.4" style labels.
pub fn name(v: ProtocolVersion) -> Option<&'static str> {
    SUPPORTED
        .binary_search_by_key(&v, |(n, _)| *n)
        .ok()
        .map(|i| SUPPORTED[i].1)
}

/// Index of a supported version in [`SUPPORTED`].
pub fn index(v: ProtocolVersion) -> Option<usize> {
    SUPPORTED.binary_search_by_key(&v, |(n, _)| *n).ok()
}

/// Human range shown in the server list, e.g. "1.7.2-26.3".
pub fn range_label() -> String {
    format!("{}-{}", SUPPORTED[0].1, SUPPORTED[SUPPORTED.len() - 1].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_and_lookup() {
        assert!(SUPPORTED.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(is_supported(V1_7_2));
        assert!(is_supported(V1_7_6));
        assert!(is_supported(V1_8));
        assert!(is_supported(V26_4_1));
        assert!(!is_supported(3));
        assert!(!is_supported(46));
        assert_eq!(name(V1_20_2), Some("1.20.2"));
        assert_eq!(range_label(), "1.7.2-26.4.1");
    }
}
