//! avnative — тяжёлые вычисления проверки, которые в Python держали GIL.
//!
//! entropy(data) — энтропия Шеннона, бит на байт, до бита та же, что у прежнего кода на Python
//! `-sum(c / n * math.log2(c / n) for c in Counter(data).values())`:
//! - слагаемые в том же порядке: значения байтов в порядке первого появления (так их перечисляет Counter);
//! - сумма — как sum() в Python 3.12: первое слагаемое как есть, дальше компенсированное суммирование Ноймайера,
//!   поправка прибавляется в конце, если она не ноль и конечна;
//! - log2 — тот же, что у Python (math.log2 → log2 из UCRT): берётся из ucrtbase.dll при первом вызове, а не из
//!   своей библиотеки компилятора, у которой последний бит может отличаться.
//!
//! pe_features(data, sample) — признаки EXE/DLL для pe_heuristics, те же, что давал pefile (см. pe.rs).
//!
//! marvin32(data, seed) — хеш Marvin32, которым Windows подписывает записи журналов кустов реестра (hive.replay).
//! Пока считается, GIL отпущен: потоки проверки работают параллельно.

mod ordlookup;
mod pe;

use std::sync::OnceLock;

type Log2 = unsafe extern "C" fn(f64) -> f64;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
}

unsafe extern "C" fn rust_log2(x: f64) -> f64 {
    x.log2()
}

/// log2 из ucrtbase.dll (она есть в любой Windows 10/11 и её же использует Python); не нашлась — свой log2.
fn log2_fn() -> Log2 {
    *LOG2.get_or_init(|| unsafe {
        let name: Vec<u16> = "ucrtbase.dll\0".encode_utf16().collect();
        let module = LoadLibraryW(name.as_ptr());
        let f = if module.is_null() { core::ptr::null_mut() } else { GetProcAddress(module, c"log2".as_ptr().cast()) };
        if f.is_null() { rust_log2 as Log2 } else { core::mem::transmute::<*mut core::ffi::c_void, Log2>(f) }
    })
}

static LOG2: OnceLock<Log2> = OnceLock::new();

pub fn entropy_of(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    // четыре гистограммы — счёт без зависимости от предыдущей записи в ту же ячейку
    let mut h = [[0u64; 256]; 4];
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        h[0][c[0] as usize] += 1;
        h[1][c[1] as usize] += 1;
        h[2][c[2] as usize] += 1;
        h[3][c[3] as usize] += 1;
    }
    for &b in chunks.remainder() {
        h[0][b as usize] += 1;
    }
    let mut counts = [0u64; 256];
    for (v, slot) in counts.iter_mut().enumerate() {
        *slot = h[0][v] + h[1][v] + h[2][v] + h[3][v];
    }
    // порядок первого появления: проход до тех пор, пока не встретятся все значения, что есть в данных
    let distinct = counts.iter().filter(|&&c| c > 0).count();
    let mut seen = [false; 256];
    let mut order = Vec::with_capacity(distinct);
    for &b in data {
        if !seen[b as usize] {
            seen[b as usize] = true;
            order.push(b);
            if order.len() == distinct {
                break;
            }
        }
    }
    let n = data.len() as f64;
    let log2 = log2_fn();
    let mut terms = order.iter().map(|&b| {
        let p = counts[b as usize] as f64 / n;
        p * unsafe { log2(p) }
    });
    let mut f = terms.next().unwrap_or(0.0);
    let mut c = 0.0f64;
    for x in terms {
        let t = f + x;
        if f.abs() >= x.abs() {
            c += (f - t) + x;
        } else {
            c += (x - t) + f;
        }
        f = t;
    }
    if c != 0.0 && c.is_finite() {
        f += c;
    }
    -f
}

pub fn marvin32_of(data: &[u8], seed: u64) -> u64 {
    let (mut lo, mut hi) = (seed as u32, (seed >> 32) as u32);
    let mut block = |w: u32| {
        lo = lo.wrapping_add(w);
        hi ^= lo;
        lo = lo.rotate_left(20).wrapping_add(hi);
        hi = hi.rotate_left(9) ^ lo;
        lo = lo.rotate_left(27).wrapping_add(hi);
        hi = hi.rotate_left(19);
    };
    let mut words = data.chunks_exact(4);
    for w in &mut words {
        block(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    }
    // хвост из 0–3 байт и за ним байт 0x80, затем пустой блок
    block(words.remainder().iter().rev().fold(0x80, |f, &b| (f << 8) | b as u32));
    block(0);
    ((hi as u64) << 32) | lo as u64
}

#[pyo3::pymodule]
mod avnative {
    use pyo3::buffer::PyBuffer;
    use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    /// Энтропия Шеннона, бит на байт: текст 4–5, сжатое и зашифрованное — почти 8. Пустые данные — 0.0.
    #[pyfunction]
    fn entropy(py: Python<'_>, data: &[u8]) -> f64 {
        py.detach(|| super::entropy_of(data))
    }

    /// Хеш Marvin32 (64 бита); seed по умолчанию — тот, что у журналов кустов реестра (HvLE).
    #[pyfunction]
    #[pyo3(signature = (data, seed = 0x82EF4D887A4E55C5))]
    fn marvin32(py: Python<'_>, data: &[u8], seed: u64) -> u64 {
        py.detach(|| super::marvin32_of(data, seed))
    }

    fn latin1(b: &[u8]) -> String {
        b.iter().map(|&c| c as char).collect()
    }

    /// Признаки PE (bytes или mmap файла, начинающегося с MZ) для pe_heuristics: словарь с ключами extract,
    /// энтропия не округлена; sample — сколько байт секции брать для энтропии. Файл, который pefile не разобрал бы, —
    /// ValueError с текстом его PEFormatError или AttributeError, как у pefile.
    #[pyfunction]
    fn pe_features<'py>(py: Python<'py>, data: PyBuffer<u8>, sample: usize) -> PyResult<Bound<'py, PyDict>> {
        if !data.is_c_contiguous() {
            return Err(PyTypeError::new_err("pe_features: a contiguous buffer is required"));
        }
        let n = data.len_bytes();
        // SAFETY: bytes или mmap только для чтения; память буфера живёт, пока жив `data`, — до конца функции
        let bytes: &[u8] = if n == 0 { &[] } else { unsafe { std::slice::from_raw_parts(data.buf_ptr().cast::<u8>(), n) } };
        let f = py.detach(|| super::pe::parse(bytes, sample)).map_err(|e| match e {
            super::pe::Error::Format(msg) => PyValueError::new_err(msg),
            super::pe::Error::Attribute => PyAttributeError::new_err("pefile fails on a W+X PAGE section with imports"),
        })?;
        let sections = PyList::empty(py);
        for s in &f.sections {
            let d = PyDict::new(py);
            d.set_item("name", latin1(&s.name))?;
            d.set_item("entropy", s.entropy)?;
            d.set_item("exec", s.exec)?;
            d.set_item("write", s.write)?;
            d.set_item("va", s.va)?;
            d.set_item("vsize", s.vsize)?;
            d.set_item("raw", s.raw)?;
            sections.append(d)?;
        }
        let d = PyDict::new(py);
        d.set_item("sections", sections)?;
        d.set_item("ep", f.ep)?;
        d.set_item("ep_section", f.ep_section)?;
        d.set_item("imports", f.imports.iter().map(|n| latin1(n)).collect::<Vec<_>>())?;
        d.set_item("dll", f.dll)?;
        d.set_item("driver", f.driver)?;
        d.set_item("dotnet", f.dotnet)?;
        d.set_item("x64", f.x64)?;
        d.set_item("overlay_size", f.overlay_size)?;
        d.set_item("overlay_entropy", f.overlay_entropy)?;
        Ok(d)
    }
}
