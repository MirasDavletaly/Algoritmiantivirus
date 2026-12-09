//! Признаки PE для эвристики (pe_heuristics.analyze) — те же, что прежний код брал из pefile 2024.8.26:
//! PE(data, fast_load=True), каталоги импорта и отложенного импорта, get_overlay_data_start_offset().
//!
//! pefile — эталон, и здесь повторено его поведение на битых файлах: поиск секции по RVA с кэшем последней найденной
//! (при перекрытых секциях от него зависит результат), общий счётчик импортов, обрезка таблиц импорта, имена по
//! ординалу (ordlookup), отказы с теми же текстами PEFormatError. Сверка с pefile — tests/test_native.py.
//! Числа — i128, как целые Python: pefile складывает адреса без переполнения.

use std::collections::{BTreeSet, HashSet};

use crate::{entropy_of, ordlookup};

type Int = i128;

const MAX_SECTIONS: Int = 0x800;
const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
const MAX_NAME_LENGTH: Int = 0x200; // MAX_IMPORT_NAME_LENGTH и MAX_DLL_LENGTH
const SCN_EXECUTE: u32 = 0x2000_0000;
const SCN_WRITE: u32 = 0x8000_0000;

pub enum Error {
    /// pefile.PEFormatError с этим текстом
    Format(&'static str),
    /// AttributeError в pefile: секция «PAGE» с правами W+X при каталоге импорта — is_driver() разбирает импорт
    /// посреди разбора секций, когда у PE ещё нет header, а у секций — next_section_virtual_address
    Attribute,
}

pub struct Section {
    pub name: Vec<u8>, // без нулей в конце
    pub entropy: f64,  // не округлена: round() — в Python, чтобы округление было тем же
    pub exec: bool,
    pub write: bool,
    pub va: u32,
    pub vsize: u32,
    pub raw: u32,
}

pub struct Features {
    pub sections: Vec<Section>,
    pub ep: u32,
    pub ep_section: Option<usize>,
    pub imports: Vec<Vec<u8>>, // в нижнем регистре, по возрастанию
    pub dll: bool,
    pub driver: bool,
    pub dotnet: bool,
    pub x64: bool,
    pub overlay_size: Int,
    pub overlay_entropy: f64,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Pe32,
    Pe32Plus,
    Other, // неизвестный Magic: pefile разбирает как PE32
}

struct Sec {
    name: [u8; 8],
    vsize: u32,
    va: u32,
    raw: u32,
    ptr: u32,
    chars: u32,
    ptr_adj: Int,
    va_adj: Int,
    lo: Int, // SectionStructure.contains_rva: [lo, hi)
    hi: Int,
}

struct Sym {
    ordinal: u16,
    name: Option<Vec<u8>>,
}

enum Name<'a> {
    Missing,
    Invalid,
    Valid(&'a [u8]),
}

#[derive(Default)]
struct AddrSet {
    seen: HashSet<Int>,
    min: Option<Int>,
    max: Option<Int>,
}

impl AddrSet {
    /// false — адрес уже был
    fn insert(&mut self, v: Int) -> bool {
        self.min = Some(self.min.map_or(v, |m| m.min(v)));
        self.max = Some(self.max.map_or(v, |m| m.max(v)));
        self.seen.insert(v)
    }

    fn diff(&self) -> Int {
        match (self.min, self.max) {
            (Some(lo), Some(hi)) => hi - lo,
            _ => 0,
        }
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// data[start:end] из Python для неотрицательных границ (отрицательных здесь не бывает)
fn slice(data: &[u8], start: Int, end: Int) -> &[u8] {
    let n = data.len() as Int;
    let (s, e) = (start.clamp(0, n) as usize, end.clamp(0, n) as usize);
    if s < e { &data[s..e] } else { &[] }
}

fn trim_nul(b: &[u8]) -> &[u8] {
    let end = b.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
    &b[..end]
}

/// pefile.cache_adjust_SectionAlignment
fn adjust_va(va: u32, section_alignment: u32, file_alignment: u32) -> Int {
    let sa = if section_alignment < 0x1000 { file_alignment } else { section_alignment } as Int;
    let va = va as Int;
    if sa != 0 && va % sa != 0 { sa * (va / sa) } else { va }
}

fn valid_function_name(s: &[u8]) -> bool {
    s.iter().all(|c| c.is_ascii_alphanumeric() || b"._?@$()<>".contains(c))
}

fn valid_dos_filename(s: &[u8]) -> bool {
    s.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c))
}

struct Pe<'a> {
    data: &'a [u8],
    len: Int,
    header_len: Int,
    kind: Kind,
    machine: u16,
    image_base: Int,
    size_of_image: Int,
    secs: Vec<Sec>,
    last: Option<usize>, // PE._get_section_by_rva_last_used
    total_imports: u32,  // PE.__total_import_symbols
}

impl<'a> Pe<'a> {
    fn section_by_rva(&mut self, rva: Int) -> Option<usize> {
        let has = |s: &Sec| s.lo <= rva && rva < s.hi;
        if let Some(i) = self.last.filter(|&i| has(&self.secs[i])) {
            return Some(i);
        }
        let i = self.secs.iter().position(has)?;
        self.last = Some(i);
        Some(i)
    }

    /// SectionStructure.get_data(rva, length)
    fn section_data(&self, i: usize, rva: Int, length: Int) -> &'a [u8] {
        let s = &self.secs[i];
        let offset = rva - s.va_adj + s.ptr_adj;
        slice(self.data, offset, (offset + length).min(s.ptr as Int + s.raw as Int))
    }

    /// PE.get_data; None — PEFormatError
    fn get_data(&mut self, rva: Int, length: Int) -> Option<&'a [u8]> {
        match self.section_by_rva(rva) {
            Some(i) => Some(self.section_data(i, rva, length)),
            None if rva < self.header_len => Some(slice(self.data, rva, (rva + length).min(self.header_len))),
            None if rva < self.len => Some(slice(self.data, rva, rva + length)),
            None => None,
        }
    }

    /// PE.get_offset_from_rva; None — PEFormatError
    fn offset_from_rva(&mut self, rva: Int) -> Option<Int> {
        match self.section_by_rva(rva) {
            Some(i) => Some(rva - self.secs[i].va_adj + self.secs[i].ptr_adj),
            None if rva < self.len => Some(rva),
            None => None,
        }
    }

    /// PE.get_string_at_rva
    fn string_at_rva(&mut self, rva: Int, max_length: Int) -> &'a [u8] {
        let raw = match self.section_by_rva(rva) {
            Some(i) => self.section_data(i, rva, max_length),
            None => slice(self.data, rva, rva + max_length),
        };
        raw.iter().position(|&c| c == 0).map_or(raw, |p| &raw[..p])
    }

    /// PE.normalize_import_va
    fn normalize(&self, va: Int) -> Int {
        if self.image_base <= va && va < self.image_base + self.size_of_image { va - self.image_base } else { va }
    }

    fn thunk_layout(&self) -> (Int, Int, Int) {
        // (размер, флаг ординала, маска адреса)
        if self.kind == Kind::Pe32Plus { (8, 1 << 63, 0x7FFF_FFFF_FFFF_FFFF) } else { (4, 1 << 31, 0x7FFF_FFFF) }
    }

    /// PE.get_import_table: AddressOfData записей (None и [] у pefile одинаково значат «пусто»)
    fn import_table(&mut self, mut rva: Int, max_length: Int, contains_addresses: bool) -> Vec<Int> {
        let (size, flag, _) = self.thunk_layout();
        let mut table = Vec::new();
        let (mut set32, mut set64) = (AddrSet::default(), AddrSet::default());
        let mut repeated = 0;
        let start = rva;
        while rva != 0 {
            if rva >= start + max_length || self.total_imports > MAX_IMPORT_SYMBOLS {
                break;
            }
            self.total_imports += 1;
            if repeated >= 15 || set32.diff() > 128 << 20 || set64.diff() > 128 << 20 {
                return Vec::new();
            }
            let d = match self.get_data(rva, size) {
                Some(d) if d.len() as Int == size => d,
                _ => return Vec::new(),
            };
            let raw = if size == 8 { u64_at(d, 0) as Int } else { u32_at(d, 0) as Int };
            let addr = if contains_addresses { self.normalize(raw) } else { raw };
            if addr >= start && addr <= rva {
                break;
            }
            if addr != 0 {
                if addr & flag != 0 {
                    if (addr & 0x7FFF_FFFF) > 0xFFFF {
                        return Vec::new();
                    }
                } else if !(if addr >= 1 << 32 { &mut set64 } else { &mut set32 }).insert(addr) {
                    repeated += 1;
                }
            }
            if raw == 0 {
                break; // all_zeroes() — по байтам, до нормализации адреса
            }
            rva += size;
            table.push(addr);
        }
        table
    }

    /// PE.parse_imports; None — PEFormatError
    fn imports(&mut self, oft: Int, ft: Int, max_length: Int, contains_addresses: bool) -> Option<Vec<Sym>> {
        let ilt = self.import_table(oft, max_length, contains_addresses);
        let iat = self.import_table(ft, max_length, contains_addresses);
        let table = if ilt.is_empty() { iat } else { ilt };
        let (_, flag, mask) = self.thunk_layout();
        let mut syms = Vec::new();
        let mut invalid = 0;
        for (idx, &addr) in table.iter().enumerate() {
            let mut ordinal = None;
            let mut name = Name::Missing;
            if addr != 0 {
                if addr & flag != 0 {
                    ordinal = Some((addr & 0xFFFF) as u16);
                } else if self.get_data(addr & mask, 2).is_some() {
                    let s = self.string_at_rva(addr + 2, MAX_NAME_LENGTH);
                    name = if valid_function_name(s) { Name::Valid(s) } else { Name::Invalid };
                }
            }
            match (ordinal, name) {
                (None, Name::Missing) => return None, // "Invalid entries, aborting parsing."
                (_, Name::Invalid) => {
                    if invalid > 1000 && invalid == idx {
                        return None; // "Too many invalid names, aborting parsing."
                    }
                    invalid += 1;
                }
                (Some(o), _) if o != 0 => syms.push(Sym { ordinal: o, name: None }),
                (_, Name::Valid(s)) if !s.is_empty() => syms.push(Sym { ordinal: 0, name: Some(s.to_vec()) }),
                _ => {} // ординал 0 или пустое имя: pefile пропускает молча
            }
        }
        Some(syms)
    }

    /// Имя DLL дескриптора и имена по ординалу; None — дескриптор не попадает в список (пустое имя)
    fn finish(&mut self, name_rva: Int, mut syms: Vec<Sym>) -> Option<Vec<Sym>> {
        let dll = self.string_at_rva(name_rva, MAX_NAME_LENGTH);
        let dll: &[u8] = if valid_dos_filename(dll) { dll } else { b"*invalid*" };
        if dll.is_empty() {
            return None;
        }
        let lower = dll.to_ascii_lowercase();
        for s in syms.iter_mut().filter(|s| s.name.is_none()) {
            s.name = ordlookup::name(&lower, s.ordinal);
        }
        Some(syms)
    }

    /// PE.parse_import_directory
    fn import_directory(&mut self, mut rva: Int) -> Vec<Vec<Sym>> {
        let mut descs = Vec::new();
        let mut errors = 0;
        loop {
            let Some(d) = self.get_data(rva, 20).filter(|d| d.len() == 20) else { break };
            let Some(file_offset) = self.offset_from_rva(rva) else { return Vec::new() };
            if d.iter().all(|&c| c == 0) {
                break;
            }
            let (oft, name, ft) = (u32_at(d, 0) as Int, u32_at(d, 12) as Int, u32_at(d, 16) as Int);
            rva += 20;
            let mut max_length = self.len - file_offset;
            if rva > oft || rva > ft {
                max_length = (rva - oft).max(rva - ft);
            }
            let syms = self.imports(oft, ft, max_length, false).unwrap_or_default();
            if errors > 5 {
                break;
            }
            if syms.is_empty() {
                errors += 1;
                continue;
            }
            descs.extend(self.finish(name, syms));
        }
        descs
    }

    /// PE.parse_delay_import_directory
    fn delay_import_directory(&mut self, mut rva: Int) -> Vec<Vec<Sym>> {
        let mut descs = Vec::new();
        let mut errors = 0;
        loop {
            let Some(d) = self.get_data(rva, 32).filter(|d| d.len() == 32) else { break };
            let Some(file_offset) = self.offset_from_rva(rva) else { return Vec::new() };
            if d.iter().all(|&c| c == 0) {
                break;
            }
            let (mut name, mut iat, mut int) = (u32_at(d, 4) as Int, u32_at(d, 12) as Int, u32_at(d, 16) as Int);
            // дескриптор старых Visual C++ (grAttrs 0, только x86): адреса вместо RVA
            let contains_addresses = u32_at(d, 0) == 0 && self.machine == 0x14c;
            if contains_addresses {
                (name, iat, int) = (self.normalize(name), self.normalize(iat), self.normalize(int));
            }
            rva += 32;
            let mut max_length = self.len - file_offset;
            if rva > int || rva > iat {
                max_length = (rva - int).max(rva - iat);
            }
            let syms = self.imports(int, iat, max_length, contains_addresses).unwrap_or_default();
            if errors > 5 {
                break;
            }
            if syms.is_empty() {
                errors += 1;
                continue;
            }
            if self.total_imports > MAX_IMPORT_SYMBOLS {
                break;
            }
            descs.extend(self.finish(name, syms));
        }
        descs
    }
}

/// Заголовок по смещению: целиком, а если файл кончился, но есть хотя бы `min` байт — дополненный нулями
/// (PE.__parse__: «Tiny PE» грузится и с урезанным OPTIONAL_HEADER)
fn padded(data: &[u8], at: Int, size: usize, min: Int) -> Option<Vec<u8>> {
    let avail = (data.len() as Int - at).max(0);
    if avail >= size as Int {
        return Some(slice(data, at, at + size as Int).to_vec());
    }
    if avail >= min {
        let mut b = slice(data, at, at + size as Int).to_vec();
        b.resize(size, 0);
        return Some(b);
    }
    None
}

pub fn parse(data: &[u8], sample: usize) -> Result<Features, Error> {
    use Error::Format;
    let len = data.len() as Int;
    if data.len() < 64 {
        return Err(Format("Unable to read the DOS Header, possibly a truncated file."));
    }
    match u16_at(data, 0) {
        0x4D5A => return Err(Format("Probably a ZM Executable (not a PE file).")),
        0x5A4D => {}
        _ => return Err(Format("DOS Header magic not found.")),
    }
    let nt = u32_at(data, 0x3C) as Int;
    if nt > len {
        return Err(Format("Invalid e_lfanew value, probably not a PE file"));
    }
    let sig = slice(data, nt, nt + 4);
    if sig.len() < 4 || u32_at(sig, 0) == 0 {
        return Err(Format("NT Headers not found."));
    }
    let sig = u32_at(sig, 0);
    match sig & 0xFFFF {
        0x454E => return Err(Format("Invalid NT Headers signature. Probably a NE file")),
        0x454C => return Err(Format("Invalid NT Headers signature. Probably a LE file")),
        0x584C => return Err(Format("Invalid NT Headers signature. Probably a LX file")),
        0x5A56 => return Err(Format("Invalid NT Headers signature. Probably a TE file")),
        _ if sig != 0x4550 => return Err(Format("Invalid NT Headers signature.")),
        _ => {}
    }
    let fh = slice(data, nt + 4, nt + 24);
    if fh.len() < 20 {
        return Err(Format("File Header missing"));
    }
    let (machine, nsec, size_opt, characteristics) = (u16_at(fh, 0), u16_at(fh, 2), u16_at(fh, 16), u16_at(fh, 18));
    let ooff = nt + 24;
    let sections_offset = ooff + size_opt as Int;

    const NO_OPT: Error = Error::Format("No Optional Header found, invalid PE32 or PE32+ file.");
    let mut opt = padded(data, ooff, 96, 69).ok_or(NO_OPT)?;
    let kind = match u16_at(&opt, 0) {
        0x10B => Kind::Pe32,
        0x20B => Kind::Pe32Plus,
        _ => Kind::Other,
    };
    let opt_size: Int = if kind == Kind::Pe32Plus { 112 } else { 96 };
    if kind == Kind::Pe32Plus {
        opt = padded(data, ooff, 112, 73).ok_or(NO_OPT)?;
    }
    let ep = u32_at(&opt, 16);
    let (sa, fa, size_of_image, subsystem) = (u32_at(&opt, 32), u32_at(&opt, 36), u32_at(&opt, 56), u16_at(&opt, 68));
    let (image_base, nrva) = if kind == Kind::Pe32Plus {
        (u64_at(&opt, 24) as Int, u32_at(&opt, 108))
    } else {
        (u32_at(&opt, 28) as Int, u32_at(&opt, 92))
    };

    // DATA_DIRECTORY: не больше 16, недостающие байты в конце файла — нули
    let mut dirs: Vec<(u32, u32)> = Vec::new();
    let mut off = ooff + opt_size;
    for _ in 0..(nrva & 0x7FFF_FFFF) {
        if len - off == 0 {
            break;
        }
        let mut e = [0u8; 8];
        let s = slice(data, off, off + 8);
        e[..s.len()].copy_from_slice(s);
        dirs.push((u32_at(&e, 0), u32_at(&e, 4)));
        off += 8;
        if off >= ooff + opt_size + 8 * 16 {
            break;
        }
    }
    let import_dir = dirs.get(1).map_or(0, |d| d.0);

    // PE.parse_sections
    let mut secs = Vec::new();
    for i in 0..nsec as Int {
        if i >= MAX_SECTIONS {
            break;
        }
        let so = sections_offset + 40 * i;
        let sd = slice(data, so, so + 40);
        if sd.is_empty() || (sd.len() == 40 && sd.iter().all(|&c| c == 0)) {
            break;
        }
        if sd.len() < 40 {
            return Err(Format("Data length less than expected header length."));
        }
        let (vsize, va, raw, ptr, chars) = (u32_at(sd, 8), u32_at(sd, 12), u32_at(sd, 16), u32_at(sd, 20), u32_at(sd, 36));
        let errors = [
            raw as Int + ptr as Int > len,
            (ptr & !0x1FF) as Int > len,
            vsize > 0x1000_0000,
            adjust_va(va, sa, fa) > 0x1000_0000,
            fa != 0 && ptr % fa != 0,
        ];
        if errors.iter().filter(|&&e| e).count() >= 3 {
            break;
        }
        let name: [u8; 8] = sd[..8].try_into().unwrap();
        if chars & SCN_WRITE != 0 && chars & SCN_EXECUTE != 0 && trim_nul(&name) == b"PAGE" && import_dir != 0 {
            return Err(Error::Attribute);
        }
        let ptr_adj = if sa < 0x1000 && ptr == va { va as Int } else { (ptr & !0x1FF) as Int };
        secs.push(Sec { name, vsize, va, raw, ptr, chars, ptr_adj, va_adj: adjust_va(va, sa, fa), lo: 0, hi: 0 });
    }
    secs.sort_by_key(|s| s.va); // устойчивая сортировка, как list.sort
    for i in 0..secs.len() {
        let next_va = secs.get(i + 1).map(|s| s.va);
        let s = &mut secs[i];
        let mut size = if len - s.ptr_adj < s.raw as Int { s.vsize } else { s.raw.max(s.vsize) } as Int;
        if let Some(nv) = next_va.filter(|&nv| nv > s.va && s.va_adj + size > nv as Int) {
            size = nv as Int - s.va_adj;
        }
        (s.lo, s.hi) = (s.va_adj, s.va_adj + size);
    }
    let headers_end = if nsec > 0 && !secs.is_empty() { sections_offset + 40 * nsec as Int } else { sections_offset };
    let lowest = secs.iter().filter(|s| s.ptr > 0).map(|s| (s.ptr & !0x1FF) as Int).min();
    let header_end = match lowest {
        Some(l) if l != 0 && l >= headers_end => l,
        _ => headers_end,
    };

    let mut pe = Pe {
        data,
        len,
        header_len: header_end.clamp(0, len),
        kind,
        machine,
        image_base,
        size_of_image: size_of_image as Int,
        secs,
        last: None,
        total_imports: 0,
    };
    pe.section_by_rva(ep as Int); // __parse__ проверяет точку входа — поиск заполняет кэш последней секции

    // parse_data_directories([IMPORT, DELAY_IMPORT]): обходит каталоги по порядку 1, 0, 2, 6, 5, 9, 10, 13 и
    // останавливается на первом отсутствующем — отложенный импорт виден, только если каталогов не меньше 14
    let mut descs = Vec::new();
    if dirs.len() > 1 {
        if import_dir != 0 {
            descs.extend(pe.import_directory(import_dir as Int));
        }
        if dirs.len() > 13 && dirs[13].0 != 0 {
            descs.extend(pe.delay_import_directory(dirs[13].0 as Int));
        }
    }
    let imports: BTreeSet<Vec<u8>> =
        descs.iter().flatten().filter_map(|s| s.name.as_ref()).filter(|n| !n.is_empty()).map(|n| n.to_ascii_lowercase()).collect();

    // pe_heuristics.extract
    let sections: Vec<Section> = pe
        .secs
        .iter()
        .map(|s| {
            let start = s.ptr as Int;
            let raw = (s.raw as Int).min((len - start).max(0));
            Section {
                name: trim_nul(&s.name).to_vec(),
                entropy: if raw != 0 { entropy_of(slice(data, start, start + raw.min(sample as Int))) } else { 0.0 },
                exec: s.chars & SCN_EXECUTE != 0,
                write: s.chars & SCN_WRITE != 0,
                va: s.va,
                vsize: s.vsize,
                raw: s.raw,
            }
        })
        .collect();
    let ep_section =
        sections.iter().position(|s| s.va as u64 <= ep as u64 && (ep as u64) < s.va as u64 + s.vsize.max(s.raw) as u64);

    // PE.get_overlay_data_start_offset: конец самой дальней области из заголовков, если он внутри файла
    let mut end = 0;
    let mut grow = |o: Int, s: Int| {
        if end < o + s && o + s <= len {
            end = o + s;
        }
    };
    grow(ooff, size_opt as Int);
    for s in &pe.secs {
        grow(s.ptr as Int, s.raw as Int);
    }
    for (i, &(va, size)) in dirs.iter().enumerate() {
        // IMAGE_DIRECTORY_ENTRY_SECURITY не считается (и не ищется — поиск меняет кэш секции); RVA вне файла — пропуск
        if i != 4 && let Some(o) = pe.offset_from_rva(va as Int) {
            grow(o, size as Int);
        }
    }
    let (mut overlay_size, mut overlay_entropy) = (0, 0.0);
    if len > end && end != 0 {
        let mut stop = len;
        if let Some(&(security, _)) = dirs.get(4).filter(|d| d.0 as Int >= end) {
            stop = stop.min(security as Int); // подпись лежит в overlay — её не считаем
        }
        overlay_size = (stop - end).max(0);
        if overlay_size != 0 {
            overlay_entropy = entropy_of(slice(data, end, end + overlay_size.min(sample as Int)));
        }
    }

    Ok(Features {
        sections,
        ep,
        ep_section,
        imports: imports.into_iter().collect(),
        dll: characteristics & 0x2000 != 0,
        driver: subsystem == 1,
        dotnet: dirs.get(14).is_some_and(|d| d.0 != 0),
        x64: machine == 0x8664,
        overlay_size,
        overlay_entropy,
    })
}
