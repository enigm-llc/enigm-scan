//! Bounded decoding for JSON arrays produced by extraction helpers.
//!
//! The file is streamed and records past the configured limit are validated
//! but discarded. Callers either decode directly into narrow destination
//! types or, when malformed records must be skipped individually, build only
//! one generic record under explicit allocation budgets.
use serde::{
    de::{DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserializer,
};
use std::{
    fmt,
    fs::File,
    io::{self, BufReader, Read},
    marker::PhantomData,
    path::Path,
};

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub max_file_bytes: u64,
    pub max_records: usize,
    pub max_retained_nodes: usize,
    pub max_retained_string_bytes: usize,
    pub max_record_nodes: usize,
    pub max_record_string_bytes: usize,
}

#[derive(Clone, Copy)]
pub(crate) enum InvalidRecord {
    Reject,
    Skip,
}

/// Read one top-level JSON array without ever materialising the complete
/// generic JSON tree. The opened file and the stream are both size checked so
/// the bound applies for the lifetime of the read.
pub(crate) fn read_array<T: DeserializeOwned>(
    path: &Path,
    limits: Limits,
    invalid_record: InvalidRecord,
) -> Option<Vec<T>> {
    let path_meta = std::fs::symlink_metadata(path).ok()?;
    if !path_meta.is_file() || path_meta.len() > limits.max_file_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if !file_meta.is_file() || file_meta.len() > limits.max_file_bytes {
        return None;
    }

    let reader = BufReader::new(BoundedReader {
        inner: file,
        remaining: limits.max_file_bytes,
    });
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let records = ArraySeed::<T> {
        limits,
        invalid_record,
        marker: PhantomData,
    }
    .deserialize(&mut deserializer)
    .ok()?;
    deserializer.end().ok()?;
    Some(records)
}

/// A byte limit that probes for EOF at the boundary instead of presenting a
/// synthetic EOF, so even whitespace appended during decoding is rejected.
struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut extra = [0u8; 1];
            return match self.inner.read(&mut extra)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "json_byte_limit",
                )),
            };
        }
        let allowed = usize::try_from(self.remaining.min(output.len() as u64))
            .expect("read length always fits usize");
        let read = self.inner.read(&mut output[..allowed])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

struct ArraySeed<T> {
    limits: Limits,
    invalid_record: InvalidRecord,
    marker: PhantomData<T>,
}

impl<'de, T: DeserializeOwned> DeserializeSeed<'de> for ArraySeed<T> {
    type Value = Vec<T>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(ArrayVisitor::<T> {
            limits: self.limits,
            invalid_record: self.invalid_record,
            marker: PhantomData,
        })
    }
}

struct ArrayVisitor<T> {
    limits: Limits,
    invalid_record: InvalidRecord,
    marker: PhantomData<T>,
}

impl<'de, T: DeserializeOwned> Visitor<'de> for ArrayVisitor<T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON array within the configured allocation limits")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        // Both modes read each record within the per-record and retained
        // budgets before anything is kept; they differ only in what a record
        // of another shape does: rejected, it fails the whole read.
        let mut records = Vec::new();
        let mut seen = 0usize;
        let mut remaining_nodes = self.limits.max_retained_nodes;
        let mut remaining_string_bytes = self.limits.max_retained_string_bytes;

        while seen < self.limits.max_records {
            let mut budget = Budget::new(
                remaining_nodes.min(self.limits.max_record_nodes),
                remaining_string_bytes.min(self.limits.max_record_string_bytes),
            );
            let Some(value) = sequence.next_element_seed(ValueSeed {
                budget: &mut budget,
            })?
            else {
                return Ok(records);
            };
            seen += 1;
            let used_nodes = budget.used_nodes();
            let used_string_bytes = budget.used_string_bytes();
            // A record of another shape is skipped or rejects the read; only
            // kept ones use the retained budget.
            match serde_json::from_value(value) {
                Ok(record) => {
                    remaining_nodes -= used_nodes;
                    remaining_string_bytes -= used_string_bytes;
                    records.push(record);
                }
                Err(_) if matches!(self.invalid_record, InvalidRecord::Reject) => {
                    return Err(serde::de::Error::custom("json_record_invalid"));
                }
                Err(_) => {}
            }
        }

        // Values beyond the semantic record cap are still syntax checked, but
        // IgnoredAny prevents allocations proportional to the discarded tree.
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(records)
    }
}

struct Budget {
    nodes_left: usize,
    string_bytes_left: usize,
    initial_nodes: usize,
    initial_string_bytes: usize,
}

impl Budget {
    fn new(nodes: usize, string_bytes: usize) -> Self {
        Self {
            nodes_left: nodes,
            string_bytes_left: string_bytes,
            initial_nodes: nodes,
            initial_string_bytes: string_bytes,
        }
    }

    fn take_node<E: serde::de::Error>(&mut self) -> Result<(), E> {
        if self.nodes_left == 0 {
            return Err(E::custom("json_node_budget"));
        }
        self.nodes_left -= 1;
        Ok(())
    }

    fn take_string<E: serde::de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.string_bytes_left = self
            .string_bytes_left
            .checked_sub(len)
            .ok_or_else(|| E::custom("json_string_budget"))?;
        Ok(())
    }

    fn used_nodes(&self) -> usize {
        self.initial_nodes - self.nodes_left
    }

    fn used_string_bytes(&self) -> usize {
        self.initial_string_bytes - self.string_bytes_left
    }
}

struct ValueSeed<'a> {
    budget: &'a mut Budget,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(ValueVisitor {
            budget: self.budget,
        })
    }
}

struct ValueVisitor<'a> {
    budget: &'a mut Budget,
}

impl<'de> Visitor<'de> for ValueVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value within the configured allocation limits")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("json_number_not_finite"))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        Ok(serde_json::Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        self.visit_unit()
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        self.budget.take_string(value.len())?;
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        self.visit_str(value)
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        self.budget.take_string(value.len())?;
        Ok(serde_json::Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        self.budget.take_node()?;
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(ValueSeed {
            budget: &mut *self.budget,
        })? {
            values.push(value);
        }
        Ok(serde_json::Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.budget.take_node()?;
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key_seed(StringSeed {
            budget: &mut *self.budget,
        })? {
            let value = map.next_value_seed(ValueSeed {
                budget: &mut *self.budget,
            })?;
            values.insert(key, value);
        }
        Ok(serde_json::Value::Object(values))
    }
}

struct StringSeed<'a> {
    budget: &'a mut Budget,
}

impl<'de> DeserializeSeed<'de> for StringSeed<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_string(StringVisitor {
            budget: self.budget,
        })
    }
}

struct StringVisitor<'a> {
    budget: &'a mut Budget,
}

impl<'de> Visitor<'de> for StringVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key within the configured string budget")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        self.budget.take_string(value.len())?;
        Ok(value.to_owned())
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        self.visit_str(value)
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        self.budget.take_node()?;
        self.budget.take_string(value.len())?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct Visit {
        url: String,
    }

    const LIMITS: Limits = Limits {
        max_file_bytes: 1024 * 1024,
        max_records: 2,
        max_retained_nodes: 1000,
        max_retained_string_bytes: 64 * 1024,
        max_record_nodes: 100,
        max_record_string_bytes: 4096,
    };

    fn file(text: &str) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        file
    }

    #[test]
    fn reads_an_extraction_array_up_to_its_record_count() {
        let json = file(
            r#"[{"url":"https://a.example"},{"url":"https://b.example"},{"url":"https://c.example"}]"#,
        );
        let visits: Vec<Visit> = read_array(json.path(), LIMITS, InvalidRecord::Reject).unwrap();
        assert_eq!(
            visits.iter().map(|v| v.url.as_str()).collect::<Vec<_>>(),
            ["https://a.example", "https://b.example"]
        );
    }

    #[test]
    fn skips_records_of_another_shape_one_by_one() {
        let json = file(r#"[{"other":1},{"url":"https://a.example"}]"#);
        let visits: Vec<Visit> = read_array(json.path(), LIMITS, InvalidRecord::Skip).unwrap();
        assert_eq!(
            visits,
            [Visit {
                url: "https://a.example".into()
            }]
        );
    }

    #[test]
    fn a_strict_read_keeps_to_the_same_budgets() {
        // A text longer than a record may hold, or more nodes than it may
        // have, ends the read in both modes before anything is kept.
        let long = format!(r#"[{{"url":"{}"}}]"#, "a".repeat(5000));
        let deep = format!(
            r#"[{{"url":"https://a.example","more":[{}]}}]"#,
            vec!["1"; 200].join(",")
        );
        for json in [long, deep] {
            let json = file(&json);
            for mode in [InvalidRecord::Reject, InvalidRecord::Skip] {
                assert!(read_array::<Visit>(json.path(), LIMITS, mode).is_none());
            }
        }
        // A record of another shape rejects a strict read and is skipped
        // otherwise.
        let json = file(r#"[{"url":"https://a.example"},{"other":1}]"#);
        assert!(read_array::<Visit>(json.path(), LIMITS, InvalidRecord::Reject).is_none());
        assert_eq!(
            read_array::<Visit>(json.path(), LIMITS, InvalidRecord::Skip)
                .unwrap()
                .len(),
            1
        );
        // The records kept share one budget: three records of 2000 bytes do
        // not fit in 5000 retained bytes.
        let limits = Limits {
            max_records: 10,
            max_retained_string_bytes: 5000,
            ..LIMITS
        };
        let url = "u".repeat(2000);
        let json = file(&format!(
            r#"[{{"url":"{url}"}},{{"url":"{url}"}},{{"url":"{url}"}}]"#
        ));
        assert!(read_array::<Visit>(json.path(), limits, InvalidRecord::Reject).is_none());
    }

    #[test]
    fn a_file_that_is_not_an_array_reads_as_nothing() {
        let json = file(r#"{"url":"https://a.example"}"#);
        assert!(read_array::<Visit>(json.path(), LIMITS, InvalidRecord::Skip).is_none());
    }
}
