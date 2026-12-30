//! Zero-`unsafe`, bounded-heap streaming manufacturing XML readers for STEP-XML AP242
//! (`.stpx`/`.stpxz` with spill-backed `id`/`ref` graph index), IPC-2581 Rev B/C, and QIF 3.0
//! with exact 28-digit base-10 decimal precision.

#![forbid(unsafe_code)]

pub mod error;
pub mod ipc2581;
pub mod qif;
pub mod step_xml;

pub use error::{ManufacturingError, ManufacturingFailureKind, MfgDecimal};
pub use ipc2581::{
    Ipc2581BomItem, Ipc2581Callbacks, Ipc2581DfxMeasurement, Ipc2581Net, Ipc2581Reader,
    Ipc2581ReaderOptions, Ipc2581Revision, Ipc2581StackupLayer, Ipc2581Summary,
};
pub use qif::{
    QifCharacteristic, QifDocumentOptions, QifDocumentReader, QifDocumentSummary, QifHeader,
    QifUnitInfo,
};
pub use step_xml::{
    StepEntityInfo, StepGraphTraversalResult, StepXmlHeader, StepXmlIndex, StepXmlReader,
    StepXmlReaderOptions,
};
