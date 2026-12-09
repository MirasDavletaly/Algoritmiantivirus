//! avnative — тяжёлые вычисления проверки, которые в Python держали GIL.
//!
//! entropy(data) — энтропия Шеннона, бит на байт, до бита та же, что у прежнего кода на Python
//! `-sum(c / n * math.log2(c / n) for c in Counter(data).values())`:
//! - слагаемые в том же порядке: значения байтов в порядке первого появления (так их перечисляет Counter);
//! - сумма — как sum() в Python 3.12: первое слагаемое как есть, дальше компенсированное суммирование Ноймайера,
//!   поправка прибавляется в конце, если она не ноль и конечна;
//! - log2 — тот же, что у Python (math.log2 → log2 из UCRT): берётся из ucrtbase.dll при первом вызове, а не из
//!   своей библиотеки компилятора, у которой последний бит может отличаться.
//! Пока считается, GIL отпущен: потоки проверки работают параллельно.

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

#[pyo3::pymodule]
mod avnative {
    use pyo3::prelude::*;

    /// Энтропия Шеннона, бит на байт: текст 4–5, сжатое и зашифрованное — почти 8. Пустые данные — 0.0.
    #[pyfunction]
    fn entropy(py: Python<'_>, data: &[u8]) -> f64 {
        py.detach(|| super::entropy_of(data))
    }
}
