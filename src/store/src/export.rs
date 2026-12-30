//! Direct columnar Parquet export (`--features export-parquet`) streaming `ENOBLK` v2 slabs and
//! hot WAL events into bounded-RAM Zstd-compressed Parquet row groups.

use std::io::{self, Write};
use std::sync::Arc;

use arrow_array::builder::{
    BinaryBuilder, FixedSizeBinaryBuilder, StringBuilder, TimestampMillisecondBuilder,
    UInt16Builder, UInt64Builder,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema, TimeUnit};
use kernel::{BiTemporalView, FilterExpr, FilterQuery, JournalReader, QueryBudget, StoredEventRef};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;

use crate::engine::{Store, StoreError};

/// Default Zstd compression level for Parquet export.
pub const DEFAULT_EXPORT_ZSTD_LEVEL: i32 = 3;
/// Default number of rows buffered per Parquet row group (`65,536`).
pub const DEFAULT_EXPORT_BATCH_ROWS: usize = 65_536;

/// Configuration options controlling direct columnar Parquet export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    /// Optional composable filter AST selecting exported events.
    pub filter: Option<FilterExpr>,
    /// Bi-temporal visibility controls (`as_of_ingested`, `final_view`).
    pub view: BiTemporalView,
    /// When `true`, emit an extra nullable `payload_text: Utf8` column for UTF-8 payloads.
    pub include_payload_text: bool,
    /// Zstd compression level passed to the Parquet writer (default `3`).
    pub zstd_level: i32,
    /// Row count per streamed Arrow batch and Parquet row group (default `65,536`).
    pub batch_rows: usize,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            filter: None,
            view: BiTemporalView::default(),
            include_payload_text: false,
            zstd_level: DEFAULT_EXPORT_ZSTD_LEVEL,
            batch_rows: DEFAULT_EXPORT_BATCH_ROWS,
        }
    }
}

/// Summary statistics returned after completing a Parquet export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// Total rows written into the Parquet output.
    pub rows_exported: u64,
    /// Number of Zstd Parquet row groups written.
    pub row_groups: usize,
}

struct ParquetBatchBuilder {
    schema: Arc<Schema>,
    batch_rows: usize,
    rows_buffered: usize,
    sequence: UInt64Builder,
    source: StringBuilder,
    stream: StringBuilder,
    kind: StringBuilder,
    version: UInt16Builder,
    key: StringBuilder,
    at: TimestampMillisecondBuilder,
    ingested_at: TimestampMillisecondBuilder,
    origin_node: FixedSizeBinaryBuilder,
    origin_seq: UInt64Builder,
    parent_node: FixedSizeBinaryBuilder,
    parent_seq: UInt64Builder,
    dedup_key: FixedSizeBinaryBuilder,
    payload: BinaryBuilder,
    payload_text: Option<StringBuilder>,
}

impl ParquetBatchBuilder {
    fn new(schema: Arc<Schema>, batch_rows: usize, include_payload_text: bool) -> Self {
        let cap = batch_rows.clamp(1, 1_048_576);
        let str_bytes = cap.saturating_mul(24).min(16 << 20);
        let payload_bytes = cap.saturating_mul(128).min(32 << 20);
        Self {
            schema,
            batch_rows: cap,
            rows_buffered: 0,
            sequence: UInt64Builder::with_capacity(cap),
            source: StringBuilder::with_capacity(cap, str_bytes),
            stream: StringBuilder::with_capacity(cap, str_bytes),
            kind: StringBuilder::with_capacity(cap, str_bytes),
            version: UInt16Builder::with_capacity(cap),
            key: StringBuilder::with_capacity(cap, str_bytes),
            at: TimestampMillisecondBuilder::with_capacity(cap).with_timezone("UTC"),
            ingested_at: TimestampMillisecondBuilder::with_capacity(cap).with_timezone("UTC"),
            origin_node: FixedSizeBinaryBuilder::with_capacity(cap, 16),
            origin_seq: UInt64Builder::with_capacity(cap),
            parent_node: FixedSizeBinaryBuilder::with_capacity(cap, 16),
            parent_seq: UInt64Builder::with_capacity(cap),
            dedup_key: FixedSizeBinaryBuilder::with_capacity(cap, 16),
            payload: BinaryBuilder::with_capacity(cap, payload_bytes),
            payload_text: include_payload_text
                .then(|| StringBuilder::with_capacity(cap, payload_bytes)),
        }
    }

    fn push(&mut self, stored: StoredEventRef<'_>) -> Result<(), StoreError> {
        self.sequence.append_value(stored.sequence.get());
        self.source.append_value(stored.source.as_ref());
        self.stream.append_value(stored.stream.as_ref());
        self.kind.append_value(stored.kind.as_ref());
        self.version.append_value(stored.version);
        self.key.append_option(stored.key.map(AsRef::<str>::as_ref));
        self.at.append_value(stored.at.as_millis());
        self.ingested_at
            .append_value(stored.ingested_at.as_millis());

        if let Some(origin) = stored.origin {
            self.origin_node
                .append_value(origin.node.as_bytes())
                .map_err(arrow_to_store_err)?;
            self.origin_seq.append_value(origin.sequence.get());
        } else {
            self.origin_node.append_null();
            self.origin_seq.append_null();
        }

        if let Some(parent) = stored.parent {
            self.parent_node
                .append_value(parent.node.as_bytes())
                .map_err(arrow_to_store_err)?;
            self.parent_seq.append_value(parent.sequence.get());
        } else {
            self.parent_node.append_null();
            self.parent_seq.append_null();
        }

        if let Some(dedup) = stored.dedup_key {
            self.dedup_key
                .append_value(dedup.as_bytes())
                .map_err(arrow_to_store_err)?;
        } else {
            self.dedup_key.append_null();
        }

        self.payload.append_value(stored.payload);
        if let Some(text_builder) = self.payload_text.as_mut() {
            text_builder.append_option(std::str::from_utf8(stored.payload).ok());
        }
        self.rows_buffered += 1;
        Ok(())
    }

    fn flush<W: Write + Send>(&mut self, writer: &mut ArrowWriter<W>) -> Result<(), StoreError> {
        if self.rows_buffered == 0 {
            return Ok(());
        }
        let mut columns: Vec<ArrayRef> =
            Vec::with_capacity(if self.payload_text.is_some() { 15 } else { 14 });
        columns.push(Arc::new(self.sequence.finish()));
        columns.push(Arc::new(self.source.finish()));
        columns.push(Arc::new(self.stream.finish()));
        columns.push(Arc::new(self.kind.finish()));
        columns.push(Arc::new(self.version.finish()));
        columns.push(Arc::new(self.key.finish()));
        columns.push(Arc::new(self.at.finish()));
        columns.push(Arc::new(self.ingested_at.finish()));
        columns.push(Arc::new(self.origin_node.finish()));
        columns.push(Arc::new(self.origin_seq.finish()));
        columns.push(Arc::new(self.parent_node.finish()));
        columns.push(Arc::new(self.parent_seq.finish()));
        columns.push(Arc::new(self.dedup_key.finish()));
        columns.push(Arc::new(self.payload.finish()));
        if let Some(text_builder) = self.payload_text.as_mut() {
            columns.push(Arc::new(text_builder.finish()));
        }
        let batch =
            RecordBatch::try_new(Arc::clone(&self.schema), columns).map_err(arrow_to_store_err)?;
        self.rows_buffered = 0;
        writer.write(&batch).map_err(parquet_to_store_err)?;
        writer.flush().map_err(parquet_to_store_err)?;
        Ok(())
    }
}

/// Builds the typed 14- or 15-column Arrow schema emitted by [`Store::export_parquet`].
pub fn export_parquet_schema(include_payload_text: bool) -> Arc<Schema> {
    let ts_utc = DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into()));
    let mut fields = Vec::with_capacity(if include_payload_text { 15 } else { 14 });
    fields.push(Field::new("sequence", DataType::UInt64, false));
    fields.push(Field::new("source", DataType::Utf8, false));
    fields.push(Field::new("stream", DataType::Utf8, false));
    fields.push(Field::new("kind", DataType::Utf8, false));
    fields.push(Field::new("version", DataType::UInt16, false));
    fields.push(Field::new("key", DataType::Utf8, true));
    fields.push(Field::new("at", ts_utc.clone(), false));
    fields.push(Field::new("ingested_at", ts_utc, false));
    fields.push(Field::new(
        "origin_node",
        DataType::FixedSizeBinary(16),
        true,
    ));
    fields.push(Field::new("origin_seq", DataType::UInt64, true));
    fields.push(Field::new(
        "parent_node",
        DataType::FixedSizeBinary(16),
        true,
    ));
    fields.push(Field::new("parent_seq", DataType::UInt64, true));
    fields.push(Field::new("dedup_key", DataType::FixedSizeBinary(16), true));
    fields.push(Field::new("payload", DataType::Binary, false));
    if include_payload_text {
        fields.push(Field::new("payload_text", DataType::Utf8, true));
    }
    Arc::new(Schema::new(fields))
}

impl Store {
    /// Streams filtered events from hot WAL pages and decoded columnar segments directly into
    /// a Zstd-compressed Apache Parquet output with bounded memory.
    pub fn export_parquet<W: Write + Send>(
        &self,
        opts: &ExportOptions,
        out: W,
    ) -> Result<ExportReport, StoreError> {
        let batch_rows = if opts.batch_rows == 0 {
            DEFAULT_EXPORT_BATCH_ROWS
        } else {
            opts.batch_rows
        };
        let zstd_level = ZstdLevel::try_new(opts.zstd_level).map_err(|err| {
            StoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid parquet zstd level {}: {err}", opts.zstd_level),
            ))
        })?;
        let fq = FilterQuery {
            filter: opts.filter.clone(),
            view: opts.view,
            limit: 0,
            budget: QueryBudget {
                max_scan_rows: 0,
                timeout_ms: 0,
            },
            allowed_sources: None,
        };
        fq.validate()
            .map_err(|err| StoreError::State(kernel::StorageError::Filter(err)))?;

        let schema = export_parquet_schema(opts.include_payload_text);
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(zstd_level))
            .set_max_row_group_size(batch_rows)
            .build();
        let mut writer = ArrowWriter::try_new(out, Arc::clone(&schema), Some(props))
            .map_err(parquet_to_store_err)?;
        let mut builder = ParquetBatchBuilder::new(schema, batch_rows, opts.include_payload_text);
        let mut rows_exported = 0u64;
        let mut write_err: Option<StoreError> = None;

        self.visit_filter(&fq, &mut |stored| {
            if let Err(err) = builder.push(stored) {
                write_err = Some(err);
                return false;
            }
            rows_exported = rows_exported.saturating_add(1);
            if builder.rows_buffered >= builder.batch_rows
                && let Err(err) = builder.flush(&mut writer)
            {
                write_err = Some(err);
                return false;
            }
            true
        })?;

        if let Some(err) = write_err {
            return Err(err);
        }
        builder.flush(&mut writer)?;
        let metadata = writer.close().map_err(parquet_to_store_err)?;
        Ok(ExportReport {
            rows_exported,
            row_groups: metadata.row_groups.len(),
        })
    }
}

fn arrow_to_store_err(err: arrow_schema::ArrowError) -> StoreError {
    StoreError::Io(io::Error::other(err))
}

fn parquet_to_store_err(err: parquet::errors::ParquetError) -> StoreError {
    StoreError::Io(io::Error::other(err))
}
