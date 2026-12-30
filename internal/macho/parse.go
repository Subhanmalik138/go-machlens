package macho

import (
	"encoding/binary"
	"fmt"
)

const (
	lcReqDyld = 0x80000000

	lcSegment           = 0x1
	lcSymtab            = 0x2
	lcDysymtab          = 0xb
	lcLoadDylib         = 0xc
	lcIDDylib           = 0xd
	lcLoadDylinker      = 0xe
	lcIDDylinker        = 0xf
	lcLoadWeakDylib     = 0x18 | lcReqDyld
	lcSegment64         = 0x19
	lcUUID              = 0x1b
	lcRpath             = 0x1c | lcReqDyld
	lcCodeSignature     = 0x1d
	lcReexportDylib     = 0x1f | lcReqDyld
	lcLazyLoadDylib     = 0x20
	lcEncryptionInfo    = 0x21
	lcDyldInfo          = 0x22
	lcDyldInfoOnly      = 0x22 | lcReqDyld
	lcLoadUpwardDylib   = 0x23 | lcReqDyld
	lcVersionMinMacOS   = 0x24
	lcVersionMinIOS     = 0x25
	lcFunctionStarts    = 0x26
	lcMain              = 0x28 | lcReqDyld
	lcSourceVersion     = 0x2a
	lcEncryptionInfo64  = 0x2c
	lcVersionMinTVOS    = 0x2f
	lcVersionMinWatchOS = 0x30
	lcBuildVersion      = 0x32
	lcDyldExportsTrie   = 0x33 | lcReqDyld
	lcDyldChainedFixups = 0x34 | lcReqDyld
	lcFilesetEntry      = 0x35 | lcReqDyld
)

// CommandName names a load command type.
func CommandName(t uint32) string {
	names := map[uint32]string{
		0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG", 0x4: "LC_THREAD",
		0x5: "LC_UNIXTHREAD", 0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB",
		0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xa: "LC_PREPAGE", 0xb: "LC_DYSYMTAB",
		0xc: "LC_LOAD_DYLIB", 0xd: "LC_ID_DYLIB", 0xe: "LC_LOAD_DYLINKER",
		0xf: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES",
		0x12: "LC_SUB_FRAMEWORK", 0x13: "LC_SUB_UMBRELLA", 0x14: "LC_SUB_CLIENT",
		0x15: "LC_SUB_LIBRARY", 0x16: "LC_TWOLEVEL_HINTS", 0x17: "LC_PREBIND_CKSUM",
		lcLoadWeakDylib: "LC_LOAD_WEAK_DYLIB", 0x19: "LC_SEGMENT_64",
		0x1a: "LC_ROUTINES_64", 0x1b: "LC_UUID", lcRpath: "LC_RPATH",
		0x1d: "LC_CODE_SIGNATURE", 0x1e: "LC_SEGMENT_SPLIT_INFO",
		lcReexportDylib: "LC_REEXPORT_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB",
		0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO",
		lcLoadUpwardDylib: "LC_LOAD_UPWARD_DYLIB", 0x24: "LC_VERSION_MIN_MACOSX",
		0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS",
		0x27: "LC_DYLD_ENVIRONMENT", lcMain: "LC_MAIN", 0x29: "LC_DATA_IN_CODE",
		0x2a: "LC_SOURCE_VERSION", 0x2b: "LC_DYLIB_CODE_SIGN_DRS",
		0x2c: "LC_ENCRYPTION_INFO_64", 0x2d: "LC_LINKER_OPTION",
		0x2e: "LC_LINKER_OPTIMIZATION_HINT", 0x2f: "LC_VERSION_MIN_TVOS",
		0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION",
		lcDyldExportsTrie: "LC_DYLD_EXPORTS_TRIE", lcDyldChainedFixups: "LC_DYLD_CHAINED_FIXUPS",
		lcFilesetEntry: "LC_FILESET_ENTRY", lcDyldInfoOnly: "LC_DYLD_INFO_ONLY",
	}
	if n, ok := names[t]; ok {
		return n
	}
	return fmt.Sprintf("LC_UNKNOWN(0x%x)", t)
}

// Parse parses a thin or universal Mach-O file.
func Parse(data []byte) (*File, error) {
	if len(data) < 4 {
		return nil, errAt(0, "file too small for a Mach-O magic (%d bytes)", len(data))
	}
	be := binary.BigEndian.Uint32(data[:4])
	switch be {
	case 0xcafebabe, 0xbebafeca: // FAT_MAGIC / FAT_CIGAM
		return parseFat(data, false, be == 0xbebafeca)
	case 0xcafebabf, 0xbfbafeca: // FAT_MAGIC_64 / FAT_CIGAM_64
		return parseFat(data, true, be == 0xbfbafeca)
	}
	s, err := parseSlice(data, 0, int64(len(data)), 0)
	if err != nil {
		return nil, err
	}
	return &File{Size: len(data), Slices: []*Slice{s}}, nil
}

func parseFat(data []byte, fat64, swapped bool) (*File, error) {
	var bo binary.ByteOrder = binary.BigEndian
	if swapped {
		bo = binary.LittleEndian
	}
	if len(data) < 8 {
		return nil, errAt(0, "truncated fat header")
	}
	narch := bo.Uint32(data[4:8])
	if narch == 0 || narch > 64 {
		return nil, errAt(4, "implausible fat architecture count %d", narch)
	}
	entrySize := 20
	if fat64 {
		entrySize = 32
	}
	if int64(len(data)) < 8+int64(narch)*int64(entrySize) {
		return nil, errAt(4, "fat header claims %d architectures but file is %d bytes", narch, len(data))
	}
	f := &File{Fat: true, Fat64: fat64, Size: len(data)}
	for i := uint32(0); i < narch; i++ {
		off := 8 + int(i)*entrySize
		e := data[off : off+entrySize]
		var sliceOff, sliceSize int64
		var align uint32
		if fat64 {
			sliceOff = int64(bo.Uint64(e[8:16]))
			sliceSize = int64(bo.Uint64(e[16:24]))
			align = bo.Uint32(e[24:28])
		} else {
			sliceOff = int64(bo.Uint32(e[8:12]))
			sliceSize = int64(bo.Uint32(e[12:16]))
			align = bo.Uint32(e[16:20])
		}
		if sliceOff < 0 || sliceSize <= 0 || sliceOff+sliceSize > int64(len(data)) {
			return nil, errAt(int64(off+8), "fat slice %d range [%d, +%d) is outside the %d-byte file",
				i, sliceOff, sliceSize, len(data))
		}
		s, err := parseSlice(data[sliceOff:sliceOff+sliceSize], sliceOff, sliceSize, align)
		if err != nil {
			return nil, err
		}
		f.Slices = append(f.Slices, s)
	}
	return f, nil
}

type reader struct {
	data []byte
	bo   binary.ByteOrder
	base int64 // file offset of data[0], for error messages
}

func (r *reader) u16(off int) uint16 { return r.bo.Uint16(r.data[off:]) }
func (r *reader) u32(off int) uint32 { return r.bo.Uint32(r.data[off:]) }
func (r *reader) u64(off int) uint64 { return r.bo.Uint64(r.data[off:]) }

// cstr reads a NUL-terminated string at off, bounded by limit.
func (r *reader) cstr(off, limit int) (string, error) {
	if off < 0 || off >= limit || limit > len(r.data) {
		return "", errAt(r.base+int64(off), "string offset %d outside bounds (limit %d)", off, limit)
	}
	end := off
	for end < limit && r.data[end] != 0 {
		end++
	}
	if end == limit {
		return "", errAt(r.base+int64(off), "unterminated string")
	}
	return string(r.data[off:end]), nil
}

// fixedName reads a 16-byte NUL-padded segment/section name.
func fixedName(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func parseSlice(data []byte, base, size int64, align uint32) (*Slice, error) {
	if len(data) < 4 {
		return nil, errAt(base, "slice too small for a Mach-O magic")
	}
	s := &Slice{Offset: base, Size: size, Align: align, data: data}
	var bo binary.ByteOrder
	switch string(data[:4]) {
	case "\xfe\xed\xfa\xce": // MH_MAGIC, big-endian 32-bit
		bo, s.Is64, s.BigEndian = binary.BigEndian, false, true
	case "\xce\xfa\xed\xfe": // MH_CIGAM, little-endian 32-bit
		bo, s.Is64 = binary.LittleEndian, false
	case "\xfe\xed\xfa\xcf": // MH_MAGIC_64, big-endian
		bo, s.Is64, s.BigEndian = binary.BigEndian, true, true
	case "\xcf\xfa\xed\xfe": // MH_CIGAM_64, little-endian
		bo, s.Is64 = binary.LittleEndian, true
	default:
		return nil, errAt(base, "bad Mach-O magic % x", data[:4])
	}
	r := &reader{data: data, bo: bo, base: base}
	hdrSize := 28
	if s.Is64 {
		hdrSize = 32
	}
	if len(data) < hdrSize {
		return nil, errAt(base, "truncated Mach-O header (%d bytes, need %d)", len(data), hdrSize)
	}
	s.Magic = bo.Uint32(data[0:4])
	s.CPUType = r.u32(4)
	s.CPUSubtype = r.u32(8)
	s.FileType = r.u32(12)
	s.NCmds = r.u32(16)
	s.SizeOfCmds = r.u32(20)
	s.Flags = r.u32(24)
	if s.NCmds > 4096 {
		return nil, errAt(base+16, "implausible load command count %d", s.NCmds)
	}
	cmdsEnd := int64(hdrSize) + int64(s.SizeOfCmds)
	if cmdsEnd > int64(len(data)) {
		return nil, errAt(base+20, "load commands end at %d, past slice size %d", cmdsEnd, len(data))
	}

	off := hdrSize
	for i := uint32(0); i < s.NCmds; i++ {
		if off+8 > len(data) {
			return nil, errAt(base+int64(off), "truncated load command %d", i)
		}
		cmdType, cmdSize := r.u32(off), r.u32(off+4)
		if cmdSize < 8 {
			return nil, errAt(base+int64(off+4), "load command %d (%s) has cmdsize %d < 8",
				i, CommandName(cmdType), cmdSize)
		}
		if int64(off)+int64(cmdSize) > cmdsEnd {
			return nil, errAt(base+int64(off), "load command %d (%s) overruns sizeofcmds", i, CommandName(cmdType))
		}
		cmd := Command{Type: cmdType, Name: CommandName(cmdType), Offset: int64(off), Size: cmdSize}
		detail, err := s.parseCommand(r, cmdType, off, int(cmdSize))
		if err != nil {
			return nil, err
		}
		cmd.Detail = detail
		s.Commands = append(s.Commands, cmd)
		off += int(cmdSize)
	}
	if err := s.parseSymbols(r); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Slice) parseCommand(r *reader, cmdType uint32, off, size int) (string, error) {
	need := func(n int) error {
		if size < n {
			return errAt(r.base+int64(off), "%s is %d bytes, need at least %d", CommandName(cmdType), size, n)
		}
		return nil
	}
	switch cmdType {
	case lcSegment, lcSegment64:
		return s.parseSegment(r, cmdType, off, size)
	case lcSymtab:
		if err := need(24); err != nil {
			return "", err
		}
		s.Symtab = &Symtab{SymOff: r.u32(off + 8), NSyms: r.u32(off + 12),
			StrOff: r.u32(off + 16), StrSize: r.u32(off + 20), Offset: int64(off)}
		return fmt.Sprintf("%d symbols, strings %d bytes", s.Symtab.NSyms, s.Symtab.StrSize), nil
	case lcDysymtab:
		if err := need(80); err != nil {
			return "", err
		}
		s.Dysymtab = &Dysymtab{
			ILocalSym: r.u32(off + 8), NLocalSym: r.u32(off + 12),
			IExtDefSym: r.u32(off + 16), NExtDefSym: r.u32(off + 20),
			IUndefSym: r.u32(off + 24), NUndefSym: r.u32(off + 28),
			IndirectSymOff: r.u32(off + 56), NIndirectSyms: r.u32(off + 60),
		}
		return fmt.Sprintf("%d local, %d defined, %d undefined",
			s.Dysymtab.NLocalSym, s.Dysymtab.NExtDefSym, s.Dysymtab.NUndefSym), nil
	case lcLoadDylib, lcIDDylib, lcLoadWeakDylib, lcReexportDylib, lcLazyLoadDylib, lcLoadUpwardDylib:
		if err := need(24); err != nil {
			return "", err
		}
		name, err := r.cstr(off+int(r.u32(off+8)), off+size)
		if err != nil {
			return "", err
		}
		d := Dylib{Kind: CommandName(cmdType), Name: name, Timestamp: r.u32(off + 12),
			CurrentVersion: VersionString(r.u32(off + 16)),
			CompatVersion:  VersionString(r.u32(off + 20)), Offset: int64(off)}
		s.Dylibs = append(s.Dylibs, d)
		return name, nil
	case lcLoadDylinker, lcIDDylinker, lcRpath:
		if err := need(12); err != nil {
			return "", err
		}
		str, err := r.cstr(off+int(r.u32(off+8)), off+size)
		if err != nil {
			return "", err
		}
		if cmdType == lcRpath {
			s.Rpaths = append(s.Rpaths, str)
		} else {
			s.Dylinker = str
		}
		return str, nil
	case lcUUID:
		if err := need(24); err != nil {
			return "", err
		}
		b := r.data[off+8 : off+24]
		s.UUID = fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		s.UUIDCmds++
		return s.UUID, nil
	case lcMain:
		if err := need(24); err != nil {
			return "", err
		}
		entry := r.u64(off + 8)
		s.EntryOff = &entry
		s.EntryCmd = int64(off)
		return fmt.Sprintf("entryoff %#x, stacksize %d", entry, r.u64(off+16)), nil
	case lcBuildVersion:
		if err := need(24); err != nil {
			return "", err
		}
		bv := &BuildVersion{Platform: r.u32(off + 8), MinOS: VersionString(r.u32(off + 12)),
			SDK: VersionString(r.u32(off + 16)), NTools: r.u32(off + 20)}
		for i := uint32(0); i < bv.NTools; i++ {
			to := off + 24 + int(i)*8
			if to+8 > off+size {
				return "", errAt(r.base+int64(to), "LC_BUILD_VERSION tool %d overruns command", i)
			}
			bv.Tools = append(bv.Tools, Tool{Tool: r.u32(to), Version: VersionString(r.u32(to + 4))})
		}
		s.BuildVersion = bv
		return fmt.Sprintf("%s min %s, sdk %s", PlatformName(bv.Platform), bv.MinOS, bv.SDK), nil
	case lcVersionMinMacOS, lcVersionMinIOS, lcVersionMinTVOS, lcVersionMinWatchOS:
		if err := need(16); err != nil {
			return "", err
		}
		plat := map[uint32]string{lcVersionMinMacOS: "macOS", lcVersionMinIOS: "iOS",
			lcVersionMinTVOS: "tvOS", lcVersionMinWatchOS: "watchOS"}[cmdType]
		s.MinVersion = &MinVersion{Platform: plat, Version: VersionString(r.u32(off + 8)),
			SDK: VersionString(r.u32(off + 12))}
		return fmt.Sprintf("%s min %s, sdk %s", plat, s.MinVersion.Version, s.MinVersion.SDK), nil
	case lcSourceVersion:
		if err := need(16); err != nil {
			return "", err
		}
		v := r.u64(off + 8)
		s.SourceVersion = fmt.Sprintf("%d.%d.%d.%d.%d", v>>40, (v>>30)&0x3ff, (v>>20)&0x3ff, (v>>10)&0x3ff, v&0x3ff)
		return s.SourceVersion, nil
	case lcEncryptionInfo, lcEncryptionInfo64:
		if err := need(20); err != nil {
			return "", err
		}
		s.Encryption = &Encryption{CryptOff: r.u32(off + 8), CryptSize: r.u32(off + 12), CryptID: r.u32(off + 16)}
		return fmt.Sprintf("cryptid %d, range [%#x, +%#x)", s.Encryption.CryptID, s.Encryption.CryptOff, s.Encryption.CryptSize), nil
	case lcCodeSignature, lcFunctionStarts, lcDyldExportsTrie, lcDyldChainedFixups:
		if err := need(16); err != nil {
			return "", err
		}
		le := &LinkEdit{DataOff: r.u32(off + 8), DataSize: r.u32(off + 12), Offset: int64(off)}
		switch cmdType {
		case lcCodeSignature:
			s.CodeSignature = le
		case lcFunctionStarts:
			s.FunctionStarts = le
		}
		return fmt.Sprintf("range [%#x, +%#x)", le.DataOff, le.DataSize), nil
	case lcDyldInfo, lcDyldInfoOnly:
		if err := need(48); err != nil {
			return "", err
		}
		s.DyldInfo = &DyldInfo{
			RebaseOff: r.u32(off + 8), RebaseSize: r.u32(off + 12),
			BindOff: r.u32(off + 16), BindSize: r.u32(off + 20),
			WeakBindOff: r.u32(off + 24), WeakBindSize: r.u32(off + 28),
			LazyBindOff: r.u32(off + 32), LazyBindSize: r.u32(off + 36),
			ExportOff: r.u32(off + 40), ExportSize: r.u32(off + 44),
		}
		return fmt.Sprintf("bind %d B, lazy %d B, export %d B",
			s.DyldInfo.BindSize, s.DyldInfo.LazyBindSize, s.DyldInfo.ExportSize), nil
	}
	return "", nil
}

func (s *Slice) parseSegment(r *reader, cmdType uint32, off, size int) (string, error) {
	is64 := cmdType == lcSegment64
	seg := &Segment{Offset: int64(off)}
	var sectOff, sectSize int
	if is64 {
		if size < 72 {
			return "", errAt(r.base+int64(off), "LC_SEGMENT_64 is %d bytes, need at least 72", size)
		}
		seg.Name = fixedName(r.data[off+8 : off+24])
		seg.VMAddr, seg.VMSize = r.u64(off+24), r.u64(off+32)
		seg.FileOff, seg.FileSize = r.u64(off+40), r.u64(off+48)
		seg.MaxProt, seg.InitProt = r.u32(off+56), r.u32(off+60)
		seg.NSections, seg.Flags = r.u32(off+64), r.u32(off+68)
		sectOff, sectSize = off+72, 80
	} else {
		if size < 56 {
			return "", errAt(r.base+int64(off), "LC_SEGMENT is %d bytes, need at least 56", size)
		}
		seg.Name = fixedName(r.data[off+8 : off+24])
		seg.VMAddr, seg.VMSize = uint64(r.u32(off+24)), uint64(r.u32(off+28))
		seg.FileOff, seg.FileSize = uint64(r.u32(off+32)), uint64(r.u32(off+36))
		seg.MaxProt, seg.InitProt = r.u32(off+40), r.u32(off+44)
		seg.NSections, seg.Flags = r.u32(off+48), r.u32(off+52)
		sectOff, sectSize = off+56, 68
	}
	if int64(sectOff)+int64(seg.NSections)*int64(sectSize) > int64(off+size) {
		return "", errAt(r.base+int64(off), "segment %s claims %d sections overrunning its command",
			seg.Name, seg.NSections)
	}
	for i := uint32(0); i < seg.NSections; i++ {
		so := sectOff + int(i)*sectSize
		sec := &Section{Segment: seg.Name, Index: len(s.Sections) + 1}
		sec.Name = fixedName(r.data[so : so+16])
		if is64 {
			sec.Addr, sec.Size = r.u64(so+32), r.u64(so+40)
			sec.Offset, sec.Align = r.u32(so+48), r.u32(so+52)
			sec.RelOff, sec.NReloc = r.u32(so+56), r.u32(so+60)
			sec.Flags = r.u32(so + 64)
			sec.Reserved1, sec.Reserved2 = r.u32(so+68), r.u32(so+72)
		} else {
			sec.Addr, sec.Size = uint64(r.u32(so+32)), uint64(r.u32(so+36))
			sec.Offset, sec.Align = r.u32(so+40), r.u32(so+44)
			sec.RelOff, sec.NReloc = r.u32(so+48), r.u32(so+52)
			sec.Flags = r.u32(so + 56)
			sec.Reserved1, sec.Reserved2 = r.u32(so+60), r.u32(so+64)
		}
		seg.Sections = append(seg.Sections, sec)
		s.Sections = append(s.Sections, sec)
	}
	s.Segments = append(s.Segments, seg)
	return fmt.Sprintf("%s vm [%#x, +%#x) file [%#x, +%#x) %s, %d sections",
		seg.Name, seg.VMAddr, seg.VMSize, seg.FileOff, seg.FileSize,
		ProtString(seg.InitProt), seg.NSections), nil
}

func (s *Slice) parseSymbols(r *reader) error {
	if s.Symtab == nil || s.Symtab.NSyms == 0 {
		return nil
	}
	st := s.Symtab
	entrySize := 12
	if s.Is64 {
		entrySize = 16
	}
	if uint64(st.SymOff)+uint64(st.NSyms)*uint64(entrySize) > uint64(len(r.data)) {
		return errAt(r.base+int64(st.Offset), "symbol table [%d, +%d entries) overruns slice",
			st.SymOff, st.NSyms)
	}
	if uint64(st.StrOff)+uint64(st.StrSize) > uint64(len(r.data)) {
		return errAt(r.base+int64(st.Offset), "string table [%d, +%d) overruns slice", st.StrOff, st.StrSize)
	}
	for i := uint32(0); i < st.NSyms; i++ {
		off := int(st.SymOff) + int(i)*entrySize
		sym := Symbol{Strx: r.u32(off), Type: r.data[off+4], Sect: r.data[off+5], Desc: r.u16(off + 6)}
		if s.Is64 {
			sym.Value = r.u64(off + 8)
		} else {
			sym.Value = uint64(r.u32(off + 8))
		}
		if sym.Strx != 0 {
			if sym.Strx >= st.StrSize {
				// Keep the symbol; Audit flags the bad index with context.
				sym.Name = fmt.Sprintf("<bad strx %d>", sym.Strx)
			} else {
				name, err := r.cstr(int(st.StrOff+sym.Strx), int(st.StrOff+st.StrSize))
				if err != nil {
					return err
				}
				sym.Name = name
			}
		}
		s.Symbols = append(s.Symbols, sym)
	}
	return nil
}

// FunctionStartOffsets decodes the LC_FUNCTION_STARTS ULEB128 delta stream
// into absolute file offsets of each function.
func (s *Slice) FunctionStartOffsets() ([]uint64, error) {
	if s.FunctionStarts == nil {
		return nil, nil
	}
	le := s.FunctionStarts
	if uint64(le.DataOff)+uint64(le.DataSize) > uint64(len(s.data)) {
		return nil, errAt(s.Offset+le.Offset, "function-starts range overruns slice")
	}
	var out []uint64
	var addr uint64
	p := int(le.DataOff)
	end := p + int(le.DataSize)
	for p < end {
		var delta, shift uint64
		for {
			if p >= end {
				return nil, errAt(s.Offset+int64(p), "truncated ULEB128 in function starts")
			}
			b := s.data[p]
			p++
			delta |= uint64(b&0x7f) << shift
			if b&0x80 == 0 {
				break
			}
			shift += 7
			if shift >= 64 {
				return nil, errAt(s.Offset+int64(p), "ULEB128 overflow in function starts")
			}
		}
		if delta == 0 {
			break // padding terminator
		}
		addr += delta
		out = append(out, addr)
	}
	return out, nil
}
