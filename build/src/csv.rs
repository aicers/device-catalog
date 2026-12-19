//! Comma-separated values as RFC 4180 writes them, which is the form of
//! the IEEE registry lists and of their committed copies.

use anyhow::{Result, bail};

/// Splits CSV text into its records, each a list of fields.
///
/// A record ends at a line feed, with or without a carriage return before
/// it, outside quotes. A field in double quotes may hold commas, line
/// breaks and doubled double quotes. The last line break is optional.
///
/// # Errors
///
/// Returns an error, naming the record, if a quoted field is not closed,
/// or if anything but a comma or the end of the record follows its closing
/// quote.
pub(crate) fn parse(text: &str) -> Result<Vec<Vec<String>>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    // Whether the current field was quoted and its closing quote read.
    let mut closed = false;
    let mut started = false;
    while let Some(char) = chars.next() {
        started = true;
        match char {
            '"' if field.is_empty() && !closed => {
                loop {
                    match chars.next() {
                        Some('"') if chars.peek() == Some(&'"') => {
                            chars.next();
                            field.push('"');
                        }
                        Some('"') => break,
                        Some(char) => field.push(char),
                        None => bail!("record {}: a quoted field is not closed", records.len() + 1),
                    }
                }
                closed = true;
            }
            ',' => {
                record.push(std::mem::take(&mut field));
                closed = false;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                closed = false;
                started = false;
            }
            _ if closed => bail!(
                "record {}: {char:?} follows the closing quote of a field",
                records.len() + 1
            ),
            _ => field.push(char),
        }
    }
    if started {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}

/// Appends one record to `out`, quoting the fields that need it, and ends
/// it with a line feed.
pub(crate) fn write_record(out: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let needs_quotes =
            field.is_empty() || field.contains([',', '"', '\n', '\r']) || field.trim() != *field;
        if needs_quotes {
            out.push('"');
            out.push_str(&field.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fields_hold_commas_quotes_and_line_breaks() {
        let text = "a,\"b, c\",\"d \"\"e\"\"\"\r\n\"f\ng\",,h";
        assert_eq!(
            parse(text).unwrap(),
            [vec!["a", "b, c", "d \"e\""], vec!["f\ng", "", "h"],]
        );
        assert!(parse("\"a").is_err());
        assert!(parse("\"a\"b,c").is_err());
        assert_eq!(parse("").unwrap(), Vec::<Vec<String>>::new());
    }

    #[test]
    fn written_records_read_back() {
        let fields = ["plain", "a, b", "say \"hi\"", " padded", "", "line\nbreak"];
        let mut out = String::new();
        write_record(&mut out, &fields);
        write_record(&mut out, &["x"]);
        assert_eq!(parse(&out).unwrap(), [fields.to_vec(), vec!["x"]]);
        assert!(out.starts_with("plain,\"a, b\",\"say \"\"hi\"\"\",\" padded\",\"\","));
    }
}
