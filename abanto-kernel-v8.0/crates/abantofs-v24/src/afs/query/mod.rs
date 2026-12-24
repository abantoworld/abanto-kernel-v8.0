use crate::afs::database::{DbRecord, ModelRecordKind, MultiModelEngine, PersistentDatabase};
use crate::drivers::{BlockDevice, BlockError};

/// Engine 06: QPE-X — Vector-Relational Query & Processing Engine (Streaming Multi-Page CoW)
#[derive(Debug, Clone, Copy)]
pub struct DbQueryFilter<'a> {
    pub table: Option<&'a [u8]>,
    pub kind: Option<ModelRecordKind>,
    pub key_exact: Option<&'a [u8]>,
    pub key_prefix: Option<&'a [u8]>,
    pub value_contains: Option<&'a [u8]>,
    pub min_score: Option<i64>,
    pub max_score: Option<i64>,
    pub max_epoch: Option<u64>,
    pub order_by_score_desc: bool,
}

impl<'a> DbQueryFilter<'a> {
    pub const fn all() -> Self {
        Self {
            table: None,
            kind: None,
            key_exact: None,
            key_prefix: None,
            value_contains: None,
            min_score: None,
            max_score: None,
            max_epoch: None,
            order_by_score_desc: false,
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_quotes(s: &[u8]) -> &[u8] {
    let s = trim_ascii(s);
    if s.len() >= 2
        && ((s[0] == b'\'' && s[s.len() - 1] == b'\'')
            || (s[0] == b'"' && s[s.len() - 1] == b'"'))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_i64(s: &[u8]) -> Result<i64, BlockError> {
    let s = strip_quotes(s);
    if s.is_empty() {
        return Err(BlockError::InvalidPath);
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return Err(BlockError::InvalidPath);
    }
    let mut val: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return Err(BlockError::InvalidPath);
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as i64))
            .ok_or(BlockError::OutOfBounds)?;
    }
    Ok(if neg { -val } else { val })
}

fn matches_record(rec: &DbRecord, f: &DbQueryFilter) -> bool {
    if rec.kind == ModelRecordKind::Empty {
        return false;
    }
    if let Some(tbl) = f.table {
        if tbl != b"*" && rec.table_bytes() != tbl {
            return false;
        }
    }
    if let Some(k) = f.kind {
        if rec.kind != k {
            return false;
        }
    }
    if let Some(ke) = f.key_exact {
        if rec.key_bytes() != ke {
            return false;
        }
    }
    if let Some(kp) = f.key_prefix {
        if !rec.key_bytes().starts_with(kp) {
            return false;
        }
    }
    if let Some(vc) = f.value_contains {
        if !contains_subslice(rec.value_bytes(), vc) {
            return false;
        }
    }
    if let Some(min_s) = f.min_score {
        if rec.score_or_weight < min_s {
            return false;
        }
    }
    if let Some(max_s) = f.max_score {
        if rec.score_or_weight > max_s {
            return false;
        }
    }
    if let Some(ep) = f.max_epoch {
        if rec.epoch > ep {
            return false;
        }
    }
    true
}

pub struct QueryProcessor;

impl QueryProcessor {
    pub fn top_vector_match(
        db: &MultiModelEngine,
        query_vec: [i32; 4],
        epoch_visible: u64,
    ) -> Option<(u64, i64)> {
        let mut best: Option<(u64, i64)> = None;
        for rec in db.iter_valid() {
            if rec.kind != ModelRecordKind::VectorEmbedding || rec.epoch > epoch_visible {
                continue;
            }
            let dot = (rec.vector[0] as i64) * (query_vec[0] as i64)
                + (rec.vector[1] as i64) * (query_vec[1] as i64)
                + (rec.vector[2] as i64) * (query_vec[2] as i64)
                + (rec.vector[3] as i64) * (query_vec[3] as i64);
            match best {
                None => best = Some((rec.id, dot)),
                Some((_, best_dot)) if dot > best_dot => best = Some((rec.id, dot)),
                _ => {}
            }
        }
        best
    }

    pub fn parse_sql_like(query: &[u8]) -> Result<DbQueryFilter<'_>, BlockError> {
        let q = trim_ascii(query);
        if q.is_empty() || q == b"*" {
            return Ok(DbQueryFilter::all());
        }

        let mut tokens: [&[u8]; 32] = [b""; 32];
        let mut tok_count = 0usize;
        let mut i = 0usize;
        while i < q.len() && tok_count < 32 {
            while i < q.len() && q[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= q.len() {
                break;
            }
            let start = i;
            let mut quote: Option<u8> = None;
            while i < q.len() {
                let b = q[i];
                if let Some(qc) = quote {
                    if b == qc {
                        quote = None;
                    }
                    i += 1;
                } else if b == b'\'' || b == b'"' {
                    quote = Some(b);
                    i += 1;
                } else if b.is_ascii_whitespace() {
                    break;
                } else {
                    i += 1;
                }
            }
            tokens[tok_count] = &q[start..i];
            tok_count += 1;
        }

        let mut filter = DbQueryFilter::all();
        let mut idx = 0usize;

        if tok_count > 0 && tokens[0].eq_ignore_ascii_case(b"SELECT") {
            let mut from_pos = None;
            for (k, &t) in tokens[..tok_count].iter().enumerate() {
                if t.eq_ignore_ascii_case(b"FROM") {
                    from_pos = Some(k);
                    break;
                }
            }
            let fp = from_pos.ok_or(BlockError::InvalidPath)?;
            if fp + 1 >= tok_count {
                return Err(BlockError::InvalidPath);
            }
            filter.table = Some(strip_quotes(tokens[fp + 1]));
            idx = fp + 2;
            if idx < tok_count && tokens[idx].eq_ignore_ascii_case(b"WHERE") {
                idx += 1;
            }
        }

        while idx < tok_count {
            let t = tokens[idx];
            if t.eq_ignore_ascii_case(b"AND") || t.eq_ignore_ascii_case(b";") {
                idx += 1;
                continue;
            }
            if t.eq_ignore_ascii_case(b"ORDER")
                && idx + 2 < tok_count
                && tokens[idx + 1].eq_ignore_ascii_case(b"BY")
            {
                if tokens[idx + 2].eq_ignore_ascii_case(b"score") {
                    filter.order_by_score_desc = true;
                }
                idx += 3;
                if idx < tok_count
                    && (tokens[idx].eq_ignore_ascii_case(b"DESC")
                        || tokens[idx].eq_ignore_ascii_case(b"ASC"))
                {
                    if tokens[idx].eq_ignore_ascii_case(b"ASC") {
                        filter.order_by_score_desc = false;
                    }
                    idx += 1;
                }
                continue;
            }

            if let Some(pos) = t.windows(2).position(|w| w == b">=") {
                let lhs = &t[..pos];
                let rhs = &t[pos + 2..];
                if lhs.eq_ignore_ascii_case(b"score") {
                    filter.min_score = Some(parse_i64(rhs)?);
                } else {
                    return Err(BlockError::InvalidPath);
                }
                idx += 1;
                continue;
            }
            if let Some(pos) = t.windows(2).position(|w| w == b"<=") {
                let lhs = &t[..pos];
                let rhs = &t[pos + 2..];
                if lhs.eq_ignore_ascii_case(b"score") {
                    filter.max_score = Some(parse_i64(rhs)?);
                } else if lhs.eq_ignore_ascii_case(b"epoch") {
                    filter.max_epoch = Some(parse_i64(rhs)?.max(0) as u64);
                } else {
                    return Err(BlockError::InvalidPath);
                }
                idx += 1;
                continue;
            }
            if let Some(pos) = t.iter().position(|&b| b == b'=' || b == b'~') {
                let lhs = &t[..pos];
                let op = t[pos];
                let rhs = strip_quotes(&t[pos + 1..]);
                if lhs.eq_ignore_ascii_case(b"table") {
                    filter.table = Some(rhs);
                } else if lhs.eq_ignore_ascii_case(b"kind") {
                    filter.kind = Some(ModelRecordKind::from_str_bytes(rhs).ok_or(BlockError::InvalidPath)?);
                } else if lhs.eq_ignore_ascii_case(b"key") {
                    if op == b'~' {
                        filter.key_prefix = Some(rhs);
                    } else {
                        filter.key_exact = Some(rhs);
                    }
                } else if lhs.eq_ignore_ascii_case(b"contains") || lhs.eq_ignore_ascii_case(b"value") {
                    filter.value_contains = Some(rhs);
                } else if lhs.eq_ignore_ascii_case(b"score") {
                    let v = parse_i64(rhs)?;
                    filter.min_score = Some(v);
                    filter.max_score = Some(v);
                } else if lhs.eq_ignore_ascii_case(b"epoch") {
                    filter.max_epoch = Some(parse_i64(rhs)?.max(0) as u64);
                } else {
                    return Err(BlockError::InvalidPath);
                }
                idx += 1;
                continue;
            }

            if idx + 2 >= tok_count {
                return Err(BlockError::InvalidPath);
            }
            let lhs = t;
            let op = tokens[idx + 1];
            let rhs_raw = strip_quotes(tokens[idx + 2]);
            if op == b"=" {
                if lhs.eq_ignore_ascii_case(b"table") {
                    filter.table = Some(rhs_raw);
                } else if lhs.eq_ignore_ascii_case(b"kind") {
                    filter.kind = Some(ModelRecordKind::from_str_bytes(rhs_raw).ok_or(BlockError::InvalidPath)?);
                } else if lhs.eq_ignore_ascii_case(b"key") {
                    filter.key_exact = Some(rhs_raw);
                } else if lhs.eq_ignore_ascii_case(b"score") {
                    let v = parse_i64(rhs_raw)?;
                    filter.min_score = Some(v);
                    filter.max_score = Some(v);
                } else if lhs.eq_ignore_ascii_case(b"epoch") {
                    filter.max_epoch = Some(parse_i64(rhs_raw)?.max(0) as u64);
                } else {
                    return Err(BlockError::InvalidPath);
                }
            } else if op == b">=" && lhs.eq_ignore_ascii_case(b"score") {
                filter.min_score = Some(parse_i64(rhs_raw)?);
            } else if op == b"<=" {
                if lhs.eq_ignore_ascii_case(b"score") {
                    filter.max_score = Some(parse_i64(rhs_raw)?);
                } else if lhs.eq_ignore_ascii_case(b"epoch") {
                    filter.max_epoch = Some(parse_i64(rhs_raw)?.max(0) as u64);
                } else {
                    return Err(BlockError::InvalidPath);
                }
            } else if op.eq_ignore_ascii_case(b"LIKE") || op == b"~" {
                let clean = {
                    let mut c = rhs_raw;
                    if c.first() == Some(&b'%') {
                        c = &c[1..];
                    }
                    if c.last() == Some(&b'%') && !c.is_empty() {
                        c = &c[..c.len() - 1];
                    }
                    c
                };
                if lhs.eq_ignore_ascii_case(b"key") {
                    filter.key_prefix = Some(clean);
                } else if lhs.eq_ignore_ascii_case(b"value") || lhs.eq_ignore_ascii_case(b"contains") {
                    filter.value_contains = Some(clean);
                } else {
                    return Err(BlockError::InvalidPath);
                }
            } else {
                return Err(BlockError::InvalidPath);
            }
            idx += 3;
        }

        Ok(filter)
    }

    pub fn for_each_match<D: BlockDevice, F: FnMut(&DbRecord)>(
        db: &PersistentDatabase,
        dev: &D,
        filter: &DbQueryFilter,
        mut f: F,
    ) -> Result<usize, BlockError> {
        let mut matched = 0usize;
        db.for_each_record(dev, |rec| {
            if matches_record(rec, filter) {
                f(rec);
                matched += 1;
            }
        })?;
        Ok(matched)
    }

    pub fn for_each_sql_match<D: BlockDevice, F: FnMut(&DbRecord)>(
        db: &PersistentDatabase,
        dev: &D,
        query: &[u8],
        f: F,
    ) -> Result<(usize, bool), BlockError> {
        let filter = Self::parse_sql_like(query)?;
        let count = Self::for_each_match(db, dev, &filter, f)?;
        Ok((count, filter.order_by_score_desc))
    }

    /// Streams across ALL persisted CoW pages with O(out.len()) RAM.
    /// Returns `(kept_in_out, total_matches)`. When `ORDER BY score DESC` is requested,
    /// maintains the exact top-scoring `out.len()` matching rows sorted descending.
    pub fn eval_sql_like_into<D: BlockDevice>(
        db: &PersistentDatabase,
        dev: &D,
        query: &[u8],
        out: &mut [DbRecord],
    ) -> Result<(usize, usize), BlockError> {
        let filter = Self::parse_sql_like(query)?;
        let cap = out.len();
        let mut kept = 0usize;
        let mut total = 0usize;

        db.for_each_record(dev, |rec| {
            if !matches_record(rec, &filter) {
                return;
            }
            total += 1;
            if cap == 0 {
                return;
            }
            if !filter.order_by_score_desc {
                if kept < cap {
                    out[kept] = *rec;
                    kept += 1;
                }
            } else if kept < cap {
                out[kept] = *rec;
                kept += 1;
                let mut j = kept - 1;
                while j > 0 && out[j].score_or_weight > out[j - 1].score_or_weight {
                    out.swap(j, j - 1);
                    j -= 1;
                }
            } else if rec.score_or_weight > out[cap - 1].score_or_weight {
                out[cap - 1] = *rec;
                let mut j = cap - 1;
                while j > 0 && out[j].score_or_weight > out[j - 1].score_or_weight {
                    out.swap(j, j - 1);
                    j -= 1;
                }
            }
        })?;

        Ok((kept, total))
    }

    /// Streams vector similarity scoring across ALL persisted CoW pages with O(out.len()) RAM.
    /// Returns `(kept_in_out, total_vector_matches)` sorted descending by dot product.
    pub fn top_k_vectors_into<D: BlockDevice>(
        db: &PersistentDatabase,
        dev: &D,
        table: Option<&[u8]>,
        query_vec: [i32; 4],
        max_epoch: Option<u64>,
        out: &mut [(DbRecord, i64)],
    ) -> Result<(usize, usize), BlockError> {
        let cap = out.len();
        let mut kept = 0usize;
        let mut total = 0usize;

        db.for_each_record(dev, |rec| {
            if rec.kind == ModelRecordKind::Empty {
                return;
            }
            if let Some(tbl) = table {
                if tbl != b"*" && rec.table_bytes() != tbl {
                    return;
                }
            }
            if let Some(ep) = max_epoch {
                if rec.epoch > ep {
                    return;
                }
            }
            if rec.kind != ModelRecordKind::VectorEmbedding && rec.vector == [0, 0, 0, 0] {
                return;
            }
            let dot = (rec.vector[0] as i64) * (query_vec[0] as i64)
                + (rec.vector[1] as i64) * (query_vec[1] as i64)
                + (rec.vector[2] as i64) * (query_vec[2] as i64)
                + (rec.vector[3] as i64) * (query_vec[3] as i64);
            total += 1;
            if cap == 0 {
                return;
            }
            if kept < cap {
                out[kept] = (*rec, dot);
                kept += 1;
                let mut j = kept - 1;
                while j > 0 && out[j].1 > out[j - 1].1 {
                    out.swap(j, j - 1);
                    j -= 1;
                }
            } else if dot > out[cap - 1].1 {
                out[cap - 1] = (*rec, dot);
                let mut j = cap - 1;
                while j > 0 && out[j].1 > out[j - 1].1 {
                    out.swap(j, j - 1);
                    j -= 1;
                }
            }
        })?;

        Ok((kept, total))
    }
}
