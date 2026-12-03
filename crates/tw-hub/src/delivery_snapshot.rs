use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::io::Write;

pub(super) fn serialize(
    runs: &BTreeMap<(String, String), super::HubTransportRun>,
    managed_hub_id: Option<&str>,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&durable_delivery_state_view(runs, managed_hub_id))
}

pub(super) fn encoded_len(
    runs: &BTreeMap<(String, String), super::HubTransportRun>,
    managed_hub_id: Option<&str>,
) -> Result<usize, serde_json::Error> {
    let mut writer = EncodedLengthWriter::default();
    serde_json::to_writer(
        &mut writer,
        &durable_delivery_state_view(runs, managed_hub_id),
    )?;
    Ok(writer.length)
}

fn durable_delivery_state_view<'a>(
    runs: &'a BTreeMap<(String, String), super::HubTransportRun>,
    managed_hub_id: Option<&'a str>,
) -> DurableHubDeliveryStateView<'a> {
    DurableHubDeliveryStateView {
        format_version: if managed_hub_id.is_some() {
            super::DURABLE_HUB_DELIVERY_STATE_MANAGED_VERSION
        } else {
            super::DURABLE_HUB_DELIVERY_STATE_LEGACY_VERSION
        },
        managed_hub_id,
        streams: DurableHubDeliveryStreams(runs),
    }
}

#[derive(Default)]
struct EncodedLengthWriter {
    length: usize,
}

impl Write for EncodedLengthWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.length = self
            .length
            .checked_add(buffer.len())
            .ok_or_else(|| std::io::Error::other("durable delivery snapshot length overflow"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct DurableHubDeliveryStateView<'a> {
    format_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_hub_id: Option<&'a str>,
    streams: DurableHubDeliveryStreams<'a>,
}

struct DurableHubDeliveryStreams<'a>(&'a BTreeMap<(String, String), super::HubTransportRun>);

impl Serialize for DurableHubDeliveryStreams<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for ((node_id, run_id), run) in self.0 {
            sequence.serialize_element(&DurableHubDeliveryStreamView {
                node_id,
                run_id,
                accepted: DurableHubAcceptedDeliveries(&run.accepted),
                raw_bytes: run.raw_bytes,
                last_contiguous_sequence: run.last_contiguous_sequence,
                state: match run.state {
                    super::HubDeliveryRunState::Active => 0,
                    super::HubDeliveryRunState::Completing => 1,
                    super::HubDeliveryRunState::Completed => 2,
                    super::HubDeliveryRunState::Incomplete => 3,
                },
                final_sequence: run.final_sequence,
                finalized: run.finalized,
                managed_evidence: run
                    .managed_evidence
                    .as_ref()
                    .map(DurableManagedEvidenceSessionView::from),
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct DurableHubDeliveryStreamView<'a> {
    node_id: &'a str,
    run_id: &'a str,
    accepted: DurableHubAcceptedDeliveries<'a>,
    raw_bytes: usize,
    last_contiguous_sequence: u64,
    state: u8,
    final_sequence: Option<u64>,
    finalized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_evidence: Option<DurableManagedEvidenceSessionView<'a>>,
}

struct DurableHubAcceptedDeliveries<'a>(&'a BTreeMap<u64, super::AcceptedDelivery>);

impl Serialize for DurableHubAcceptedDeliveries<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (sequence_number, accepted) in self.0 {
            sequence.serialize_element(&DurableHubAcceptedDeliveryView {
                sequence: *sequence_number,
                payload_sha256: &accepted.payload_sha256,
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct DurableHubAcceptedDeliveryView<'a> {
    sequence: u64,
    payload_sha256: &'a str,
}

#[derive(Serialize)]
struct DurableManagedEvidenceSessionView<'a> {
    format_version: u32,
    assignment_fingerprint: &'a str,
    plan_sha256: &'a str,
    frames: DurableManagedEvidenceFrames<'a>,
}

impl<'a> From<&'a super::ManagedEvidenceSession> for DurableManagedEvidenceSessionView<'a> {
    fn from(session: &'a super::ManagedEvidenceSession) -> Self {
        Self {
            format_version: super::MANAGED_EVIDENCE_SESSION_VERSION,
            assignment_fingerprint: &session.assignment_fingerprint,
            plan_sha256: &session.plan_sha256,
            frames: DurableManagedEvidenceFrames(&session.frames),
        }
    }
}

struct DurableManagedEvidenceFrames<'a>(&'a BTreeMap<u64, Vec<u8>>);

impl Serialize for DurableManagedEvidenceFrames<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (sequence_number, raw) in self.0 {
            sequence.serialize_element(&DurableManagedEvidenceFrameView {
                sequence: *sequence_number,
                payload_base64: StandardBase64(raw),
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct DurableManagedEvidenceFrameView<'a> {
    sequence: u64,
    payload_base64: StandardBase64<'a>,
}

struct StandardBase64<'a>(&'a [u8]);

impl Serialize for StandardBase64<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let display =
            base64::display::Base64Display::new(self.0, &base64::engine::general_purpose::STANDARD);
        serializer.collect_str(&display)
    }
}
