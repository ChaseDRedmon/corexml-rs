//! Integration tests for `corexml-dash`.

use corexml_dash::{
    DashDuration, DashLimits, DashMpdPatcher, DashMpdReader, DashMpdWriter,
    DashSegmentTimelineEntry, DashXLinkPolicy, SegmentTimelineExpander,
};
use corexml_linking::AllowlistedLinkPolicy;

#[test]
fn preserves_exact_sub_100ns_picosecond_duration() {
    let d = DashDuration::parse("PT1.000000000005S");
    assert!(d.is_ok(), "{d:?}");
    let Ok(dur) = d else { return };
    assert_eq!(dur.to_iso8601_string(28), "PT1.000000000005S");
    let picos = DashDuration::from_picoseconds(1_000_000_000_005);
    assert!(picos.is_ok_and(|p| p == dur));
    assert!(dur.try_to_exact_nanoseconds().is_ok_and(|o| o.is_none()));
}

#[test]
fn roundtrips_mpd_expands_timeline_safely_and_applies_patch() {
    let mpd_xml = br#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" minBufferTime="PT2S" publishTime="2026-01-01T00:00:00Z">
      <Period id="p1" duration="PT10S">
        <AdaptationSet id="a1" contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1000" startNumber="1" media="seg_$Number$.m4s">
            <SegmentTimeline>
              <S t="0" d="2000" r="-1"/>
            </SegmentTimeline>
          </SegmentTemplate>
          <Representation id="r1" bandwidth="5000000" width="1920" height="1080"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;

    let limits = DashLimits::default();
    let mpd = DashMpdReader::read_utf8(mpd_xml, &limits);
    assert!(mpd.is_ok(), "{mpd:?}");
    let Ok(mpd) = mpd else { return };
    let serialized = DashMpdWriter::write_utf8(&mpd, &limits);
    assert!(serialized.is_ok());

    let tpl = mpd
        .periods
        .first()
        .and_then(|p| p.adaptation_sets.first())
        .and_then(|a| a.segment_template.as_ref());
    assert!(tpl.is_some());
    if let Some(t) = tpl {
        let expanded = SegmentTimelineExpander::expand_template(
            t,
            mpd.periods.first().and_then(|p| p.duration),
            &limits,
        );
        assert!(expanded.is_ok_and(|s| s.len() == 5));
        assert_eq!(
            SegmentTimelineExpander::expand_template(t, None, &limits)
                .err()
                .map(|e| e.code),
            Some("DASH_UNBOUNDED_NEGATIVE_REPEAT".to_owned())
        );
    }

    assert_eq!(
        SegmentTimelineExpander::expand_entries(
            &[DashSegmentTimelineEntry {
                start_time: Some(0),
                duration: 1000,
                repeat_count: -2,
                k: None,
            }],
            1000,
            1,
            None,
            &limits,
        )
        .err()
        .map(|e| e.code),
        Some("DASH_NEGATIVE_REPEAT_REJECTED".to_owned())
    );

    let patch_xml = br#"<Patch xmlns="urn:mpeg:dash:schema:mpd-patch:2020">
      <replace sel="/MPD/@publishTime">2026-01-01T00:00:05Z</replace>
      <add sel="/MPD/Period[@id='p1']/AdaptationSet[@id='a1']/SegmentTemplate/SegmentTimeline"><S t="10000" d="2000"/></add>
    </Patch>"#;
    let patched = DashMpdPatcher::apply_patch_utf8(mpd_xml, patch_xml, &limits);
    assert!(patched.is_ok(), "{patched:?}");
    if let Ok(bytes) = patched {
        let reparsed = DashMpdReader::read_utf8(bytes.as_slice(), &limits);
        assert!(reparsed.is_ok());
        if let Ok(u) = reparsed {
            assert_eq!(u.publish_time.as_deref(), Some("2026-01-01T00:00:05Z"));
        }
    }
}

#[test]
fn blocks_xlink_ssrf_cycles_and_dtd() {
    let mpd_xml = br#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:xlink="http://www.w3.org/1999/xlink" type="static">
      <Period xlink:href="https://cdn.example.org/p.mpd"/>
    </MPD>"#;
    let limits = DashLimits::default();
    let Ok(mpd) = DashMpdReader::read_utf8(mpd_xml, &limits) else {
        assert!(DashMpdReader::read_utf8(mpd_xml, &limits).is_ok());
        return;
    };
    assert_eq!(
        DashXLinkPolicy::deny_all()
            .resolve_period_xlinks(&mpd, &limits)
            .err()
            .map(|e| e.code),
        Some("DASH_XLINK_DENIED".to_owned())
    );

    let cyclic_policy = DashXLinkPolicy::with_allowlist_and_provider(
        AllowlistedLinkPolicy::default().allow_host("cdn.example.org"),
        |_| {
            Some(
                br#"<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:xlink="http://www.w3.org/1999/xlink" type="static"><Period xlink:href="https://cdn.example.org/p.mpd"/></MPD>"#
                    .to_vec(),
            )
        },
        4,
        16,
    );
    assert_eq!(
        cyclic_policy
            .resolve_period_xlinks(&mpd, &limits)
            .err()
            .map(|e| e.code),
        Some("DASH_XLINK_CYCLE".to_owned())
    );

    assert_eq!(
        DashMpdReader::read_utf8(b"<!DOCTYPE MPD><MPD/>", &limits)
            .err()
            .map(|e| e.code),
        Some("DASH_DTD_PROHIBITED".to_owned())
    );
}
