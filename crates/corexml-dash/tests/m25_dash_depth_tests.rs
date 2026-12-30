//! M25 depth, negative, and DoS-quota tests for `corexml-dash`.

use corexml_dash::{
    DashDuration, DashLimits, DashMpdPatcher, DashMpdReader, DashSegmentTimelineEntry,
    SegmentTimelineExpander,
};

#[test]
fn rejects_malformed_durations_repeat_dos_invalid_patches_and_quotas() {
    for bad_dur in ["", "P", "PT", "10S", "PT-1S", "PT1.2.3S", "P1X"] {
        assert!(
            DashDuration::parse(bad_dur).is_err(),
            "expected duration parse error for `{bad_dur}`"
        );
    }

    // Excessive SegmentTimeline repeat count fails closed against DoS quota.
    let tight = DashLimits {
        max_expanded_segments: 10,
        ..DashLimits::default()
    };
    assert!(
        SegmentTimelineExpander::expand_entries(
            &[DashSegmentTimelineEntry {
                start_time: Some(0),
                duration: 1000,
                repeat_count: 100,
                k: None,
            }],
            1000,
            1,
            None,
            &tight,
        )
        .is_err()
    );

    // Non-MPD root and invalid patch selector rejected.
    let limits = DashLimits::default();
    assert!(DashMpdReader::read_utf8(b"<NotMpd/>", &limits).is_err());
    let mpd = br#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static"/>"#;
    let bad_patch = br#"<Patch xmlns="urn:mpeg:dash:schema:mpd-patch:2020">
      <replace sel="/MPD/Nonexistent/@attr">val</replace>
    </Patch>"#;
    assert!(DashMpdPatcher::apply_patch_utf8(mpd, bad_patch, &limits).is_err());

    // DTD inside patch rejected.
    assert!(DashMpdPatcher::apply_patch_utf8(mpd, b"<!DOCTYPE Patch><Patch/>", &limits).is_err());
}
