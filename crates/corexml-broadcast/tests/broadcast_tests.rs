//! Integration tests for `corexml-broadcast`.

use corexml_broadcast::{BroadcastOptions, BxfCodec, EbuCoreCodec, Scte224Codec};

#[test]
fn roundtrips_ebucore_bxf_and_scte224_and_rejects_dtd() {
    let opts = BroadcastOptions::default();

    let ebucore = br#"<ebuCoreMain xmlns="urn:ebu:metadata-schema:ebucore" version="1.10" xml:lang="en">
      <coreMetadata>
        <title xml:lang="en" typeLabel="main">Evening News</title>
        <identifier typeLabel="eidr">10.5240/ABCD</identifier>
        <creator><contactDetails><name>Jane Doe</name><organisationName>Net</organisationName></contactDetails><role typeLabel="producer"/></creator>
        <format formatId="hd"><duration>PT30M</duration><mimeType typeLabel="video/mp4"/><width>1920</width><height>1080</height></format>
        <language code="en"/>
        <date created="2026-01-01"/>
      </coreMetadata>
    </ebuCoreMain>"#;
    let parsed_ebu = EbuCoreCodec::read_utf8(ebucore, &opts);
    assert!(parsed_ebu.is_ok(), "{parsed_ebu:?}");
    if let Ok(doc) = parsed_ebu {
        let written = EbuCoreCodec::write_utf8(&doc);
        assert!(written.is_ok(), "{written:?}");
        if let Ok(buf) = written {
            let re = EbuCoreCodec::read_utf8(buf.as_slice(), &opts);
            assert!(re.is_ok_and(
                |d| d.core_metadata.titles.len() == 1 && d.core_metadata.formats.len() == 1
            ));
        }
    }

    let bxf = br#"<BxfMessage xmlns="http://smpte-ra.org/schemas/2021/2008/BXF" id="m1" messageType="Information" origin="Traffic" destination="Automation">
      <Schedule scheduleId="s1" channelName="CH1">
        <ScheduledEvent eventId="e1" eventType="Primary" startMode="Fixed" startTime="12:00:00" duration="00:30:00">
          <Title>Noon Show</Title><HouseNumber>HN123</HouseNumber>
        </ScheduledEvent>
      </Schedule>
      <AsRunEvent eventId="e1" status="Completed"><Title>Noon Show</Title></AsRunEvent>
    </BxfMessage>"#;
    let parsed_bxf = BxfCodec::read_utf8(bxf, &opts);
    assert!(parsed_bxf.is_ok(), "{parsed_bxf:?}");
    if let Ok(msg) = parsed_bxf {
        let written = BxfCodec::write_utf8(&msg);
        assert!(written.is_ok());
        if let Ok(buf) = written {
            assert!(
                BxfCodec::read_utf8(buf.as_slice(), &opts)
                    .is_ok_and(|m| m.as_run_events.len() == 1)
            );
        }
    }

    let scte = br#"<Media xmlns="https://www.scte.org/schemas/224" id="m100">
      <MediaPoint id="mp1" order="1">
        <AltId>urn:alt:1</AltId>
        <MatchSignal match="ALL"><Assert>//Signal='1'</Assert></MatchSignal>
        <Apply policy="p1"/>
      </MediaPoint>
      <Audience id="a1"><Entry type="Zip">90210</Entry></Audience>
      <Policy id="p1"><ViewingPolicy audience="a1" action="Blackout" content="alt-feed"/></Policy>
    </Media>"#;
    let parsed_scte = Scte224Codec::read_utf8(scte, &opts);
    assert!(parsed_scte.is_ok(), "{parsed_scte:?}");
    if let Ok(media) = parsed_scte {
        let written = Scte224Codec::write_utf8(&media);
        assert!(written.is_ok());
        if let Ok(buf) = written {
            assert!(
                Scte224Codec::read_utf8(buf.as_slice(), &opts).is_ok_and(|m| m.policies.len() == 1)
            );
        }
    }

    assert_eq!(
        EbuCoreCodec::read_utf8(b"<!DOCTYPE ebuCoreMain><ebuCoreMain/>", &opts)
            .err()
            .map(|e| e.code),
        Some("BROADCAST_DTD_PROHIBITED".to_owned())
    );
    assert_eq!(
        BxfCodec::read_utf8(b"<!DOCTYPE BxfMessage><BxfMessage/>", &opts)
            .err()
            .map(|e| e.code),
        Some("BROADCAST_DTD_PROHIBITED".to_owned())
    );
    assert_eq!(
        Scte224Codec::read_utf8(b"<!DOCTYPE Media><Media/>", &opts)
            .err()
            .map(|e| e.code),
        Some("BROADCAST_DTD_PROHIBITED".to_owned())
    );
}
