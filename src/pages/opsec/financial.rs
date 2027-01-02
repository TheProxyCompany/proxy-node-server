//! Financial, tax, and AWS internal identifier detectors for the Proxy Pages OPSEC lint gate.

use super::{OpsecViolation, has_any_word, push_violation};

pub(super) const ENV_DENYLIST_VAR: &str = "PROXY_OPSEC_DENYLIST";
const INTERNAL_FINANCIAL_MARKERS: &[&str] = &[
    "availableaftercardholds",
    "forecastbasecash",
    "unreservedcash",
    "/api/finance",
    "mercury treasury",
    "gusto payroll",
    "wcb.ny.gov",
];
const TREASURY_KEYWORDS: &[&str] = &[
    "available cash",
    "treasury",
    "mercury checking",
    "mercury savings",
    "chase checking",
    "chase balance",
    "bank balance",
    "cash on hand",
    "cash balance",
    "monthly burn",
    "burn rate",
    "runway",
    "unreserved cash",
    "card holds",
    "credit liability",
];

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_financial_and_aws(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    prev_treasury: bool,
    prev_dollar: bool,
    out: &mut Vec<OpsecViolation>,
) {
    scan_aws_account_ids(file, line_no, line, lower, out);
    let bytes = lower.as_bytes();
    for marker in INTERNAL_FINANCIAL_MARKERS {
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(marker) {
            let start = pos + rel;
            let end = start + marker.len();
            push_violation(
                out,
                "internal_financial_or_aws",
                file,
                line_no,
                line,
                start,
                end,
            );
            pos = end;
        }
    }
    let line_has_treasury = has_treasury_keyword(lower);
    if let Some((start, end)) = find_dollar_figure(line)
        && (line_has_treasury || prev_treasury)
    {
        push_violation(
            out,
            "internal_financial_or_aws",
            file,
            line_no,
            line,
            start,
            end,
        );
    } else if line_has_treasury && prev_dollar {
        let end = line.len().min(60);
        push_violation(
            out,
            "internal_financial_or_aws",
            file,
            line_no,
            line,
            0,
            end,
        );
    }
    if has_any_word(
        lower,
        &[
            "fein",
            "ein",
            "tin",
            "tax id",
            "taxpayer",
            "employer id",
            "irs",
        ],
    ) {
        let mut pos = 0;
        while pos + 10 <= bytes.len() {
            if bytes[pos].is_ascii_digit()
                && bytes[pos + 1].is_ascii_digit()
                && bytes[pos + 2] == b'-'
                && bytes[pos + 3..pos + 10].iter().all(u8::is_ascii_digit)
                && (pos == 0 || !bytes[pos - 1].is_ascii_digit())
                && (pos + 10 == bytes.len() || !bytes[pos + 10].is_ascii_digit())
            {
                push_violation(
                    out,
                    "internal_financial_or_aws",
                    file,
                    line_no,
                    line,
                    pos,
                    pos + 10,
                );
                pos += 10;
            } else {
                pos += 1;
            }
        }
    }
    scan_aba_routing(file, line_no, line, lower, out);
    scan_ny_registration_ids(file, line_no, line, lower, out);
}

pub(super) fn has_treasury_keyword(lower: &str) -> bool {
    TREASURY_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

pub(super) fn find_dollar_figure(line: &str) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_digit() {
                while j < bytes.len()
                    && (bytes[j].is_ascii_digit()
                        || matches!(bytes[j], b',' | b'.' | b'k' | b'K' | b'm' | b'M'))
                {
                    j += 1;
                }
                return Some((start, j));
            }
        }
        i += 1;
    }
    None
}

fn scan_aws_account_ids(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    out: &mut Vec<OpsecViolation>,
) {
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("arn:aws") {
        let arn_start = pos + rel;
        let mut arn_end = arn_start + "arn:aws".len();
        while arn_end < bytes.len()
            && !bytes[arn_end].is_ascii_whitespace()
            && !matches!(bytes[arn_end], b'"' | b'\'' | b'<' | b'>' | b')' | b']')
        {
            arn_end += 1;
        }
        let arn = &lower[arn_start..arn_end];
        let mut offset = 0;
        for (idx, part) in arn.split(':').enumerate() {
            if idx == 4 && part.len() == 12 && part.bytes().all(|b| b.is_ascii_digit()) {
                push_violation(
                    out,
                    "internal_financial_or_aws",
                    file,
                    line_no,
                    line,
                    arn_start + offset,
                    arn_start + offset + 12,
                );
                break;
            }
            offset += part.len() + 1;
        }
        pos = arn_end;
    }

    if !has_any_word(
        lower,
        &[
            "aws",
            "account id",
            "account_id",
            "aws_account",
            "iam",
            "sts",
            "kms",
            "secretsmanager",
            "ecr",
            "rds",
        ],
    ) {
        return;
    }
    scan_digit_runs(line, 12, 12, |start, end| {
        push_violation(
            out,
            "internal_financial_or_aws",
            file,
            line_no,
            line,
            start,
            end,
        );
    });
}

fn scan_aba_routing(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    out: &mut Vec<OpsecViolation>,
) {
    if !has_any_word(
        lower,
        &["routing", "aba", "wire", "ach", "mercury", "chase"],
    ) {
        return;
    }
    scan_digit_runs(line, 9, 9, |start, end| {
        if is_valid_aba_routing(&line[start..end]) {
            push_violation(
                out,
                "internal_financial_or_aws",
                file,
                line_no,
                line,
                start,
                end,
            );
        }
    });
}

fn is_valid_aba_routing(digits: &str) -> bool {
    let d: Vec<u32> = digits.bytes().map(|b| (b - b'0') as u32).collect();
    if d.len() != 9 {
        return false;
    }
    let prefix = d[0] * 10 + d[1];
    let valid_prefix = (0..=12).contains(&prefix)
        || (21..=32).contains(&prefix)
        || (61..=72).contains(&prefix)
        || prefix == 80;
    if !valid_prefix {
        return false;
    }
    let checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    checksum.is_multiple_of(10)
}

fn scan_ny_registration_ids(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    out: &mut Vec<OpsecViolation>,
) {
    if !has_any_word(
        lower,
        &["ny dos", "dos id", "ny wcb", "wcb", "workers comp", "nys"],
    ) {
        return;
    }
    scan_digit_runs(line, 7, 10, |start, end| {
        push_violation(
            out,
            "internal_financial_or_aws",
            file,
            line_no,
            line,
            start,
            end,
        );
    });
}

fn scan_digit_runs(
    line: &str,
    min_len: usize,
    max_len: usize,
    mut on_match: impl FnMut(usize, usize),
) {
    let bytes = line.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if !bytes[pos].is_ascii_digit() {
            pos += 1;
            continue;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let end = pos;
        let len = end - start;
        if len >= min_len
            && len <= max_len
            && (start == 0 || !bytes[start - 1].is_ascii_digit())
            && (end == bytes.len() || !bytes[end].is_ascii_digit())
        {
            on_match(start, end);
        }
    }
}
