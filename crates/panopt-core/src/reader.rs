//! 有界读取器：解析不可信二进制时，所有读操作都必须先过范围检查。
//!
//! 设计要点：不使用 `unsafe`、不切片越界、不因攻击者构造的 offset 分配内存。
//! `Reader` 只提供「读标量」和「取有界切片」两种原语，且全部返回 `Result`。

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

/// 带游标与硬上限的只读视图。
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    endian: Endian,
    /// 单次 `bytes()` / `cstr()` 允许的最大长度，抗畸形长度字段导致的分配放大。
    pub max_blob: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], endian: Endian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
            max_blob: 64 * 1024 * 1024,
        }
    }

    pub fn with_max_blob(mut self, n: usize) -> Self {
        self.max_blob = n;
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn seek(&mut self, off: usize) -> Result<()> {
        if off > self.buf.len() {
            return Err(Error::Truncated {
                offset: off,
                need: 1,
            });
        }
        self.pos = off;
        Ok(())
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        let next = self.pos.checked_add(n).ok_or(Error::LimitExceeded {
            what: "游标溢出",
            limit: usize::MAX,
        })?;
        if next > self.buf.len() {
            return Err(Error::Truncated {
                offset: self.pos,
                need: n,
            });
        }
        self.pos = next;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::LimitExceeded {
            what: "长度溢出",
            limit: usize::MAX,
        })?;
        if end > self.buf.len() {
            return Err(Error::Truncated {
                offset: self.pos,
                need: n,
            });
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// 按绝对偏移读取，不改变游标。用于 PE/ELF 这种「头里存指针」的格式。
    pub fn slice_at(&self, off: usize, n: usize) -> Result<&'a [u8]> {
        let end = off.checked_add(n).ok_or(Error::LimitExceeded {
            what: "范围溢出",
            limit: usize::MAX,
        })?;
        if end > self.buf.len() {
            return Err(Error::Truncated {
                offset: off,
                need: n,
            });
        }
        Ok(&self.buf[off..end])
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.max_blob {
            return Err(Error::LimitExceeded {
                what: "单次读取长度",
                limit: self.max_blob,
            });
        }
        self.take(n)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn uint_le(&mut self, n: usize) -> Result<u64> {
        let s = self.take(n)?;
        let mut v = 0u64;
        for (i, &b) in s.iter().enumerate() {
            v |= (b as u64) << (8 * i);
        }
        Ok(v)
    }

    fn uint_be(&mut self, n: usize) -> Result<u64> {
        let s = self.take(n)?;
        let mut v = 0u64;
        for &b in s {
            v = (v << 8) | b as u64;
        }
        Ok(v)
    }

    pub fn u16e(&mut self) -> Result<u16> {
        Ok(match self.endian {
            Endian::Little => self.uint_le(2)? as u16,
            Endian::Big => self.uint_be(2)? as u16,
        })
    }
    pub fn u32e(&mut self) -> Result<u32> {
        Ok(match self.endian {
            Endian::Little => self.uint_le(4)? as u32,
            Endian::Big => self.uint_be(4)? as u32,
        })
    }
    pub fn u64e(&mut self) -> Result<u64> {
        Ok(match self.endian {
            Endian::Little => self.uint_le(8)?,
            Endian::Big => self.uint_be(8)?,
        })
    }

    pub fn u16le_at(&self, off: usize) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.slice_at(off, 2)?.try_into().expect("长度固定 2"),
        ))
    }
    pub fn u32le_at(&self, off: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.slice_at(off, 4)?.try_into().expect("长度固定 4"),
        ))
    }
    pub fn u64le_at(&self, off: usize) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.slice_at(off, 8)?.try_into().expect("长度固定 8"),
        ))
    }

    /// 读 NUL 结尾字符串，长度硬上限，找不到 NUL 也按上限截断而不报错。
    pub fn cstr(&self, off: usize, max: usize) -> Result<String> {
        let max = max.min(self.max_blob);
        if off >= self.buf.len() {
            return Err(Error::Truncated {
                offset: off,
                need: 1,
            });
        }
        let avail = (self.buf.len() - off).min(max);
        let s = &self.buf[off..off + avail];
        let end = s.iter().position(|&b| b == 0).unwrap_or(avail);
        Ok(String::from_utf8_lossy(&s[..end]).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_reads_both_endians() {
        let b = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut le = Reader::new(&b, Endian::Little);
        assert_eq!(le.u32e().unwrap(), 0x0403_0201);
        assert_eq!(le.u16e().unwrap(), 0x0605);
        let mut be = Reader::new(&b, Endian::Big);
        assert_eq!(be.u32e().unwrap(), 0x0102_0304);
        assert_eq!(be.u16e().unwrap(), 0x0506);
    }

    #[test]
    fn reader_never_reads_out_of_bounds() {
        let b = [1u8, 2, 3];
        let mut r = Reader::new(&b, Endian::Little);
        assert!(r.u32e().is_err());
        assert_eq!(r.pos(), 0, "失败的读不能推进游标");
        assert!(matches!(
            r.slice_at(usize::MAX, 8),
            Err(Error::LimitExceeded { .. })
        ));
    }

    #[test]
    fn reader_seek_and_slice_at_are_independent() {
        let b = [0x10u8, 0x20, 0x30, 0x40, 0x50];
        let mut r = Reader::new(&b, Endian::Little);
        r.seek(3).unwrap();
        assert_eq!(r.u8().unwrap(), 0x40);
        assert_eq!(r.u32le_at(0).unwrap(), 0x4030_2010);
        assert_eq!(r.pos(), 4);
    }

    #[test]
    fn reader_cstr_is_bounded_and_lossy() {
        let b = b"abc\0tail";
        let r = Reader::new(b, Endian::Little);
        assert_eq!(r.cstr(0, 16).unwrap(), "abc");
        assert_eq!(r.cstr(0, 2).unwrap(), "ab");
        assert!(r.cstr(99, 16).is_err());
        let hostile = [0xffu8, 0xfe, 0];
        let r2 = Reader::new(&hostile, Endian::Little);
        assert!(!r2.cstr(0, 16).unwrap().is_empty()); // 非法 UTF-8 不 panic
    }

    #[test]
    fn reader_blob_limit_blocks_allocation_amplification() {
        let b = [0u8; 32];
        let mut r = Reader::new(&b, Endian::Little).with_max_blob(8);
        assert!(matches!(r.bytes(9), Err(Error::LimitExceeded { .. })));
        assert!(r.bytes(8).is_ok());
    }

    #[test]
    fn reader_overflow_does_not_wrap() {
        let b = [0u8; 4];
        let mut r = Reader::new(&b, Endian::Little);
        assert!(r.skip(usize::MAX).is_err());
        assert_eq!(r.pos(), 0);
        assert!(r.slice_at(2, usize::MAX).is_err());
    }
}
