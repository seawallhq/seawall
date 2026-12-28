// The tests of crates/protocol and of crates/helper include this module, and each uses only some of
// its items.
#![allow(dead_code)]

//! Builds the files of an RPM database page by page, with any shape and any fault. It follows
//! <https://sqlite.org/fileformat2.html> and shares no code with the reader.

/// The size of a page.
pub const PAGE: usize = 4096;
/// The size of a frame of the log.
pub const FRAME: usize = 24 + PAGE;
/// The root of the table `Packages` in every database that [`database`] builds.
pub const ROOT: u32 = 2;

/// The type byte of an interior page and of a leaf of a table.
const INTERIOR: u8 = 5;
const LEAF: u8 = 13;

/// A column of a row.
#[derive(Clone, Copy)]
pub enum Column<'a> {
    Null,
    Number(u32),
    Text(&'a str),
    Blob(&'a [u8]),
}

fn varint(value: u64) -> Vec<u8> {
    assert!(value < 1 << 56, "a number of 9 bytes has another form");
    let mut bytes = vec![(value & 0x7f) as u8];
    let mut rest = value >> 7;
    while rest > 0 {
        bytes.insert(0, (rest & 0x7f) as u8 | 0x80);
        rest >>= 7;
    }
    bytes
}

/// The record of a row.
pub fn record(columns: &[Column]) -> Vec<u8> {
    let (mut kinds, mut body) = (Vec::new(), Vec::new());
    for column in columns {
        let kind = match column {
            Column::Null => 0,
            Column::Number(n) => {
                body.extend(i64::from(*n).to_be_bytes());
                6
            }
            Column::Text(text) => {
                body.extend(text.as_bytes());
                13 + 2 * text.len() as u64
            }
            Column::Blob(bytes) => {
                body.extend(*bytes);
                12 + 2 * bytes.len() as u64
            }
        };
        kinds.extend(varint(kind));
    }
    assert!(kinds.len() < 127, "the header needs a longer size");
    [varint(kinds.len() as u64 + 1), kinds, body].concat()
}

/// The record of a package.
pub fn package(block: &[u8]) -> Vec<u8> {
    record(&[Column::Null, Column::Blob(block)])
}

/// A row of the schema.
pub fn entry(kind: &str, name: &str, root: u32) -> Vec<u8> {
    record(&[
        Column::Text(kind),
        Column::Text(name),
        Column::Text("Packages"),
        Column::Number(root),
        Column::Text("made"),
    ])
}

/// The rows of the schema that rpm makes: the table of the packages between others.
pub fn schema() -> Vec<Vec<u8>> {
    vec![
        entry("table", "sqlite_sequence", 90),
        entry("table", "Packages", ROOT),
        entry("index", "Packages_other", 91),
    ]
}

/// Puts a number into a page.
pub fn set(page: &mut [u8], at: usize, bytes: &[u8]) {
    page[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The place in a page where the cell with this index starts.
pub fn cell_at(page: &[u8], index: usize) -> usize {
    let head = if page[0] == INTERIOR { 12 } else { 8 };
    let at = head + 2 * index;
    usize::from(u16::from_be_bytes([page[at], page[at + 1]]))
}

/// A page with these cells, which start at the end of the page.
fn page(kind: u8, start: usize, cells: &[Vec<u8>], right: Option<u32>) -> Vec<u8> {
    let mut page = vec![0; PAGE];
    let mut pointer = start + if right.is_some() { 12 } else { 8 };
    let mut content = PAGE;
    page[start] = kind;
    set(&mut page, start + 3, &(cells.len() as u16).to_be_bytes());
    for cell in cells {
        content -= cell.len();
        set(&mut page, content, cell);
        set(&mut page, pointer, &(content as u16).to_be_bytes());
        pointer += 2;
    }
    assert!(pointer <= content, "the cells do not fit");
    set(&mut page, start + 5, &(content as u16).to_be_bytes());
    if let Some(right) = right {
        set(&mut page, start + 8, &right.to_be_bytes());
    }
    page
}

/// An interior page with these children and the largest row number below each.
pub fn interior(start: usize, children: &[(u32, u64)]) -> Vec<u8> {
    let (right, left) = children.split_last().expect("a child");
    let cells: Vec<_> = left
        .iter()
        .map(|(child, largest)| [&child.to_be_bytes()[..], &varint(*largest)].concat())
        .collect();
    page(INTERIOR, start, &cells, Some(right.0))
}

/// How many bytes of a row of this size are on its leaf. The numbers are those of the format for a page
/// of 4096 bytes.
fn local(size: usize) -> usize {
    if size <= 4061 {
        return size;
    }
    match 489 + (size - 489) % 4092 {
        rest @ ..=4061 => rest,
        _ => 489,
    }
}

/// The pages of a main file. Page 1 has the index 0.
#[derive(Clone)]
pub struct Pages(pub Vec<Vec<u8>>);

impl Pages {
    /// Puts a page at the end and gives its number.
    pub fn add(&mut self, page: Vec<u8>) -> u32 {
        self.0.push(page);
        self.0.len() as u32
    }

    /// The page with this number.
    pub fn page(&mut self, number: u32) -> &mut Vec<u8> {
        &mut self.0[number as usize - 1]
    }

    /// The cell of a row. The part that does not fit goes into an overflow chain.
    fn cell(&mut self, number: u64, row: &[u8]) -> Vec<u8> {
        let mut cell = [varint(row.len() as u64), varint(number)].concat();
        let (local, rest) = row.split_at(local(row.len()));
        cell.extend(local);
        if !rest.is_empty() {
            let count = rest.chunks(PAGE - 4).len() as u32;
            let first = self.0.len() as u32 + 1;
            cell.extend(first.to_be_bytes());
            for (i, part) in rest.chunks(PAGE - 4).enumerate() {
                let i = i as u32;
                let next = if i + 1 == count { 0 } else { first + i + 1 };
                let mut page = [&next.to_be_bytes()[..], part].concat();
                page.resize(PAGE, 0);
                self.add(page);
            }
        }
        cell
    }

    /// A leaf with these rows.
    pub fn leaf(&mut self, start: usize, rows: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let cells: Vec<_> = rows.iter().map(|(n, row)| self.cell(*n, row)).collect();
        page(LEAF, start, &cells, None)
    }

    /// Writes page 1 with these rows of the schema. With `below`, they are on a page of their own, and
    /// page 1 is an interior page with no cell.
    pub fn set_schema(&mut self, rows: &[Vec<u8>], below: bool) {
        let rows: Vec<_> = (1..).zip(rows.iter().cloned()).collect();
        let mut first = if below {
            let leaf = self.leaf(0, &rows);
            let leaf = self.add(leaf);
            interior(100, &[(leaf, 0)])
        } else {
            self.leaf(100, &rows)
        };
        set(&mut first, 0, b"SQLite format 3\0");
        set(&mut first, 16, &(PAGE as u16).to_be_bytes());
        set(&mut first, 18, &[2, 2, 0, 64, 32, 32]);
        for (at, value) in [(24, 7), (44, 4), (56, 1), (92, 7), (96, 3_034_001)] {
            set(&mut first, at, &u32::to_be_bytes(value));
        }
        self.0[0] = first;
        self.set_size();
    }

    /// Writes the number of the pages into page 1.
    pub fn set_size(&mut self) {
        let size = self.0.len() as u32;
        set(&mut self.0[0], 28, &size.to_be_bytes());
    }

    /// The bytes of the main file.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.concat()
    }
}

/// A database with these rows in the table `Packages`, at most `fan` of them on a leaf, and at most
/// `fan` and one children below an interior page.
pub fn database(rows: &[(u64, Vec<u8>)], fan: usize) -> Pages {
    let mut pages = Pages(vec![vec![0; PAGE]; 2]);
    // The number of a node is that of its page, or `ROOT` when it is the only one.
    let mut nodes = Vec::new();
    let mut leaves: Vec<Vec<(u64, Vec<u8>)>> = vec![Vec::new()];
    let mut used = 0;
    for row in rows {
        // The most that the cell of the row needs, with its numbers and its pointers.
        let need = local(row.1.len()) + 20;
        let leaf = leaves.last_mut().expect("a leaf");
        if leaf.len() == fan || (!leaf.is_empty() && used + need > PAGE - 8) {
            leaves.push(vec![row.clone()]);
            used = need;
        } else {
            leaf.push(row.clone());
            used += need;
        }
    }
    for leaf in &leaves {
        let largest = leaf.last().map_or(0, |(number, _)| *number);
        nodes.push((pages.leaf(0, leaf), largest));
    }
    while nodes.len() > 1 {
        let children: Vec<(u32, u64)> = nodes
            .drain(..)
            .map(|(page, largest)| (pages.add(page), largest))
            .collect();
        // An interior page needs two children, so a last one alone goes to the page before it.
        let mut groups: Vec<Vec<_>> = children.chunks(fan.max(2)).map(<[_]>::to_vec).collect();
        if groups.len() > 1 && groups.last().is_some_and(|group| group.len() == 1) {
            let last = groups.pop().expect("a group");
            groups.last_mut().expect("a group").extend(last);
        }
        nodes.extend(groups.iter().map(|group| {
            let largest = group.last().expect("a child").1;
            (interior(0, group), largest)
        }));
    }
    *pages.page(ROOT) = nodes.remove(0).0;
    pages.set_schema(&schema(), false);
    pages
}

/// The bytes of a log, frame by frame.
#[derive(Clone)]
pub struct Log {
    pub bytes: Vec<u8>,
    sums: (u32, u32),
}

/// Goes on with the checksum of a log over these bytes. `is_big` is the byte order of its words.
fn checksum(mut sums: (u32, u32), bytes: &[u8], is_big: bool) -> (u32, u32) {
    let words: Vec<u32> = bytes
        .as_chunks()
        .0
        .iter()
        .map(|word| {
            if is_big {
                u32::from_be_bytes(*word)
            } else {
                u32::from_le_bytes(*word)
            }
        })
        .collect();
    for pair in words.as_chunks::<2>().0 {
        sums.0 = sums.0.wrapping_add(pair[0]).wrapping_add(sums.1);
        sums.1 = sums.1.wrapping_add(pair[1]).wrapping_add(sums.0);
    }
    sums
}

fn stored(sums: (u32, u32)) -> Vec<u8> {
    [sums.0.to_be_bytes(), sums.1.to_be_bytes()].concat()
}

impl Log {
    /// The log with its header and no frame.
    pub fn new(salts: [u8; 8], is_big: bool) -> Self {
        let mut bytes = Vec::new();
        for value in [0x377f_0682 + u32::from(is_big), 3_007_000, PAGE as u32, 0] {
            bytes.extend(value.to_be_bytes());
        }
        bytes.extend(salts);
        let sums = checksum((0, 0), &bytes, is_big);
        bytes.extend(stored(sums));
        Self { bytes, sums }
    }

    /// Adds a frame. `size` is the number of pages of the database after a commit, else 0.
    pub fn frame(&mut self, number: u32, page: &[u8], size: u32) {
        let is_big = self.bytes[3] & 1 == 1;
        let head = [number.to_be_bytes(), size.to_be_bytes()].concat();
        self.sums = checksum(checksum(self.sums, &head, is_big), page, is_big);
        let salts = self.bytes[16..24].to_vec();
        self.bytes
            .extend([head, salts, stored(self.sums), page.to_vec()].concat());
    }

    /// Adds a transaction that turns the database `from` into `to`: a frame for each page that differs,
    /// and the last one is the commit.
    pub fn commit(&mut self, from: &Pages, to: &Pages) {
        let changed: Vec<usize> = (0..to.0.len())
            .filter(|i| from.0.get(*i) != Some(&to.0[*i]))
            .collect();
        let last = *changed.last().expect("a change");
        for i in changed {
            let size = if i == last { to.0.len() as u32 } else { 0 };
            self.frame(i as u32 + 1, &to.0[i], size);
        }
    }
}

/// Makes the checksums of a log right again after a change of its bytes.
pub fn repair(log: &mut [u8]) {
    let Some((header, frames)) = log.split_at_mut_checked(32) else {
        return;
    };
    let is_big = header[3] & 1 == 1;
    let mut sums = checksum((0, 0), &header[..24], is_big);
    set(header, 24, &stored(sums));
    for frame in frames.as_chunks_mut::<FRAME>().0 {
        sums = checksum(checksum(sums, &frame[..8], is_big), &frame[24..], is_big);
        set(frame, 16, &stored(sums));
    }
}
