//! 内存保护位：PE 节属性、ELF p_flags、Windows PAGE_*、客户机页表共用同一份契约。

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Prot {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        exec: false,
    };
    pub const R: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
    pub const RWX: Self = Self {
        read: true,
        write: true,
        exec: true,
    };

    pub fn is_wx(self) -> bool {
        self.write && self.exec
    }
    pub fn allows(self, want: Self) -> bool {
        (!want.read || self.read) && (!want.write || self.write) && (!want.exec || self.exec)
    }

    /// IMAGE_SCN_* 特性位。
    pub fn from_pe_characteristics(chars: u32) -> Self {
        Self {
            read: chars & 0x4000_0000 != 0,
            write: chars & 0x8000_0000 != 0,
            exec: chars & 0x2000_0000 != 0,
        }
    }

    /// ELF p_flags：PF_X=1, PF_W=2, PF_R=4。
    pub fn from_elf_flags(flags: u32) -> Self {
        Self {
            read: flags & 4 != 0,
            write: flags & 2 != 0,
            exec: flags & 1 != 0,
        }
    }

    /// Windows PAGE_*：0x01 NOACCESS / 0x02 READONLY / 0x04 READWRITE / 0x08 WRITECOPY /
    /// 0x10 EXECUTE / 0x20 EXECUTE_READ / 0x40 EXECUTE_READWRITE / 0x80 EXECUTE_WRITECOPY。
    /// 注意 0x40 是**可写**的（脱壳 stub 就靠它先写后改 RX）。
    pub fn from_page_protect(p: u32) -> Self {
        let exec = matches!(p, 0x10 | 0x20 | 0x40 | 0x80);
        let write = matches!(p, 0x04 | 0x08 | 0x40 | 0x80);
        let read = p != 0x01;
        Self {
            read: read && p != 0x01,
            write,
            exec,
        }
    }

    pub fn as_str(self) -> &'static str {
        match (self.read, self.write, self.exec) {
            (true, true, true) => "RWX",
            (true, true, false) => "RW-",
            (true, false, true) => "R-X",
            (true, false, false) => "R--",
            (false, true, true) => "-WX",
            (false, true, false) => "-W-",
            (false, false, true) => "--X",
            (false, false, false) => "---",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prot_from_pe_and_elf_agree() {
        assert_eq!(Prot::from_pe_characteristics(0x6000_0020), Prot::RX);
        assert_eq!(Prot::from_elf_flags(5), Prot::RX);
        assert_eq!(Prot::from_elf_flags(6), Prot::RW);
        assert_eq!(Prot::from_elf_flags(7), Prot::RWX);
    }

    #[test]
    fn prot_page_execute_variants() {
        assert!(Prot::from_page_protect(0x40).exec, "PAGE_EXECUTE_READWRITE");
        assert!(Prot::from_page_protect(0x10).exec, "PAGE_EXECUTE");
        assert!(Prot::from_page_protect(0x20).exec, "PAGE_EXECUTE_READ");
        assert!(!Prot::from_page_protect(0x04).exec, "PAGE_READWRITE");
        assert!(Prot::from_page_protect(0x04).write);
    }

    #[test]
    fn prot_allows_is_bitwise() {
        assert!(Prot::RWX.allows(Prot::RX));
        assert!(!Prot::RX.allows(Prot::RW));
        assert!(Prot::RX.allows(Prot::R));
        assert!(!Prot::NONE.allows(Prot::R));
    }
}
