package macho

import (
	"fmt"
	"sort"
	"strings"
)

// Severity of an audit issue.
type Severity string

const (
	SevError   Severity = "error"
	SevWarning Severity = "warning"
)

// Issue is one audit finding with a stable code (MACH001, ...).
type Issue struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Slice    int      `json:"slice"`
	Arch     string   `json:"arch"`
	Message  string   `json:"message"`
}

// Audit cross-checks a parsed file for structural problems dyld, the
// kernel, or a code-signing verifier would trip over. Parse already
// guarantees framing; Audit checks the semantics.
func Audit(f *File) []Issue {
	var issues []Issue
	add := func(code string, sev Severity, slice int, arch, format string, args ...any) {
		issues = append(issues, Issue{Code: code, Severity: sev, Slice: slice,
			Arch: arch, Message: fmt.Sprintf(format, args...)})
	}

	if f.Fat {
		seen := map[uint32]int{}
		for i, s := range f.Slices {
			if j, dup := seen[s.CPUType]; dup {
				add("MACH001", SevError, i, s.Arch(),
					"duplicate architecture %s in fat binary (slices %d and %d)", s.Arch(), j, i)
			}
			seen[s.CPUType] = i
			if s.Align > 31 {
				add("MACH002", SevError, i, s.Arch(), "fat slice align 2^%d is implausible", s.Align)
			} else if s.Align > 0 && s.Offset%(int64(1)<<s.Align) != 0 {
				add("MACH002", SevError, i, s.Arch(),
					"fat slice offset %d is not aligned to 2^%d as declared", s.Offset, s.Align)
			}
			for j := 0; j < i; j++ {
				o := f.Slices[j]
				if s.Offset < o.Offset+o.Size && o.Offset < s.Offset+s.Size {
					add("MACH003", SevError, i, s.Arch(),
						"fat slices %d and %d overlap in the file", j, i)
				}
			}
		}
	}

	for i, s := range f.Slices {
		auditSlice(add, i, s)
	}
	sort.SliceStable(issues, func(a, b int) bool {
		if issues[a].Slice != issues[b].Slice {
			return issues[a].Slice < issues[b].Slice
		}
		return issues[a].Code < issues[b].Code
	})
	return issues
}

type adder func(code string, sev Severity, slice int, arch, format string, args ...any)

func auditSlice(add adder, idx int, s *Slice) {
	arch := s.Arch()
	errf := func(code, format string, args ...any) { add(code, SevError, idx, arch, format, args...) }
	warnf := func(code, format string, args ...any) { add(code, SevWarning, idx, arch, format, args...) }

	// Load-command framing semantics.
	align := uint32(4)
	if s.Is64 {
		align = 8
	}
	var consumed uint32
	for _, c := range s.Commands {
		consumed += c.Size
		if c.Size%align != 0 {
			errf("MACH010", "%s at offset %d has cmdsize %d, not a multiple of %d",
				c.Name, c.Offset, c.Size, align)
		}
		if strings.HasPrefix(c.Name, "LC_UNKNOWN") {
			warnf("MACH011", "unknown load command 0x%x at offset %d", c.Type, c.Offset)
		}
	}
	if consumed != s.SizeOfCmds {
		warnf("MACH012", "load commands consume %d of %d sizeofcmds bytes (%d padding)",
			consumed, s.SizeOfCmds, int64(s.SizeOfCmds)-int64(consumed))
	}
	if s.NCmds == 0 {
		errf("MACH013", "no load commands")
	}
	if s.UUIDCmds == 0 && s.FileType != 1 {
		warnf("MACH014", "no LC_UUID; crash reports cannot be symbolicated against a dSYM")
	}
	if s.UUIDCmds > 1 {
		errf("MACH015", "%d LC_UUID commands", s.UUIDCmds)
	}
	if s.FileType == 2 && s.Flags&0x200000 == 0 { // MH_PIE
		warnf("MACH016", "executable without MH_PIE; ASLR slide will be limited")
	}
	if s.FileType == 6 && s.Flags&0x200000 != 0 {
		warnf("MACH017", "dylib carries MH_PIE, which only applies to executables")
	}

	// Segments and sections.
	var textSeg *Segment
	for _, seg := range s.Segments {
		if seg.Name == "__TEXT" {
			textSeg = seg
		}
		if seg.FileOff+seg.FileSize > uint64(s.Size) && seg.FileSize > 0 {
			errf("MACH020", "segment %s file range [%#x, +%#x) overruns slice size %#x",
				seg.Name, seg.FileOff, seg.FileSize, s.Size)
		}
		if seg.VMSize < seg.FileSize {
			errf("MACH021", "segment %s vmsize %#x < filesize %#x", seg.Name, seg.VMSize, seg.FileSize)
		}
		if seg.InitProt&^seg.MaxProt != 0 {
			errf("MACH022", "segment %s initprot %s is not a subset of maxprot %s",
				seg.Name, ProtString(seg.InitProt), ProtString(seg.MaxProt))
		}
		if seg.InitProt&2 != 0 && seg.InitProt&4 != 0 {
			warnf("MACH023", "segment %s is writable and executable (%s)", seg.Name, ProtString(seg.InitProt))
		}
		if seg.Name == "__PAGEZERO" && seg.FileSize != 0 {
			errf("MACH024", "__PAGEZERO has filesize %#x, must be 0", seg.FileSize)
		}
	}
	for a := 0; a < len(s.Segments); a++ {
		for b := a + 1; b < len(s.Segments); b++ {
			x, y := s.Segments[a], s.Segments[b]
			if x.FileSize == 0 || y.FileSize == 0 {
				continue
			}
			if x.FileOff < y.FileOff+y.FileSize && y.FileOff < x.FileOff+x.FileSize {
				errf("MACH025", "segments %s and %s overlap in the file", x.Name, y.Name)
			}
			if x.VMSize > 0 && y.VMSize > 0 &&
				x.VMAddr < y.VMAddr+y.VMSize && y.VMAddr < x.VMAddr+x.VMSize {
				errf("MACH026", "segments %s and %s overlap in virtual memory", x.Name, y.Name)
			}
		}
	}
	if s.FileType == 2 && len(s.Segments) > 0 && s.Segments[0].Name != "__PAGEZERO" {
		warnf("MACH027", "executable's first segment is %s, not __PAGEZERO", s.Segments[0].Name)
	}

	for _, sec := range s.Sections {
		if sec.Align > 15 {
			warnf("MACH030", "section %s,%s alignment 2^%d exceeds 2^15", sec.Segment, sec.Name, sec.Align)
		}
		if sec.Addr+sec.Size < sec.Addr {
			errf("MACH031", "section %s,%s addr+size overflows", sec.Segment, sec.Name)
		}
		zerofill := sec.Flags&0xff == 1 || sec.Flags&0xff == 12 || sec.Flags&0xff == 18
		if !zerofill && sec.Size > 0 && uint64(sec.Offset)+sec.Size > uint64(s.Size) {
			errf("MACH032", "section %s,%s file range [%#x, +%#x) overruns slice",
				sec.Segment, sec.Name, sec.Offset, sec.Size)
		}
		// Section must sit inside its segment's VM range.
		for _, seg := range s.Segments {
			if seg.Name != sec.Segment {
				continue
			}
			if sec.Size > 0 && (sec.Addr < seg.VMAddr || sec.Addr+sec.Size > seg.VMAddr+seg.VMSize) {
				errf("MACH033", "section %s,%s vm range [%#x, +%#x) escapes segment [%#x, +%#x)",
					sec.Segment, sec.Name, sec.Addr, sec.Size, seg.VMAddr, seg.VMSize)
			}
		}
	}

	// Entry point.
	if s.EntryOff != nil {
		entry := *s.EntryOff
		if entry >= uint64(s.Size) {
			errf("MACH040", "LC_MAIN entryoff %#x is past end of slice (%#x)", entry, s.Size)
		} else if textSeg != nil && (entry < textSeg.FileOff || entry >= textSeg.FileOff+textSeg.FileSize) {
			errf("MACH041", "LC_MAIN entryoff %#x is outside __TEXT file range [%#x, +%#x)",
				entry, textSeg.FileOff, textSeg.FileSize)
		}
	}
	if s.FileType == 2 && s.EntryOff == nil {
		warnf("MACH042", "executable without LC_MAIN (legacy LC_UNIXTHREAD entry?)")
	}

	// Libraries and rpaths.
	seenLib := map[string]bool{}
	for _, d := range s.Dylibs {
		if d.Name == "" {
			errf("MACH050", "%s with empty install name", d.Kind)
		}
		if seenLib[d.Name] && d.Kind != "LC_ID_DYLIB" {
			warnf("MACH051", "duplicate library load: %s", d.Name)
		}
		seenLib[d.Name] = true
	}
	seenRpath := map[string]bool{}
	for _, rp := range s.Rpaths {
		if rp == "" {
			errf("MACH052", "empty LC_RPATH")
		}
		if seenRpath[rp] {
			warnf("MACH053", "duplicate LC_RPATH %s", rp)
		}
		seenRpath[rp] = true
	}

	// Versions.
	if bv := s.BuildVersion; bv != nil {
		if strings.HasPrefix(PlatformName(bv.Platform), "platform(") {
			warnf("MACH060", "unknown LC_BUILD_VERSION platform %d", bv.Platform)
		}
		if versionGreater(bv.MinOS, bv.SDK) {
			warnf("MACH061", "LC_BUILD_VERSION minos %s is newer than sdk %s", bv.MinOS, bv.SDK)
		}
	}
	if mv := s.MinVersion; mv != nil && versionGreater(mv.Version, mv.SDK) {
		warnf("MACH062", "LC_VERSION_MIN %s version %s is newer than sdk %s", mv.Platform, mv.Version, mv.SDK)
	}

	// Symbols.
	if s.Symtab != nil {
		for _, sym := range s.Symbols {
			if sym.Strx >= s.Symtab.StrSize && sym.Strx != 0 {
				errf("MACH070", "symbol strx %d is outside the %d-byte string table",
					sym.Strx, s.Symtab.StrSize)
			}
			if sym.Sect != 0 && int(sym.Sect) > len(s.Sections) {
				errf("MACH071", "symbol %q n_sect %d but only %d sections exist",
					sym.Name, sym.Sect, len(s.Sections))
			}
			if sym.Type&0x0e == 0x0e && sym.Sect == 0 && sym.Type&0xe0 == 0 {
				errf("MACH072", "symbol %q is N_SECT but n_sect is NO_SECT", sym.Name)
			}
		}
		if d := s.Dysymtab; d != nil {
			total := uint64(d.NLocalSym) + uint64(d.NExtDefSym) + uint64(d.NUndefSym)
			if total > uint64(s.Symtab.NSyms) {
				errf("MACH073", "LC_DYSYMTAB partitions sum to %d, more than %d symbols",
					total, s.Symtab.NSyms)
			}
			if uint64(d.IndirectSymOff)+uint64(d.NIndirectSyms)*4 > uint64(s.Size) {
				errf("MACH074", "indirect symbol table overruns slice")
			}
		}
	}

	// Link-edit ranges and encryption.
	checkRange := func(code, what string, off, size uint32) {
		if uint64(off)+uint64(size) > uint64(s.Size) {
			errf(code, "%s range [%#x, +%#x) overruns slice size %#x", what, off, size, s.Size)
		}
	}
	if cs := s.CodeSignature; cs != nil {
		checkRange("MACH080", "code signature", cs.DataOff, cs.DataSize)
		if uint64(cs.DataOff)+uint64(cs.DataSize) != uint64(s.Size) {
			warnf("MACH081", "code signature does not end at EOF (ends %#x, slice %#x); trailing data breaks signing",
				uint64(cs.DataOff)+uint64(cs.DataSize), s.Size)
		}
	}
	if fs := s.FunctionStarts; fs != nil {
		checkRange("MACH082", "function starts", fs.DataOff, fs.DataSize)
		if _, err := s.FunctionStartOffsets(); err != nil {
			errf("MACH083", "function-starts stream is malformed: %v", err)
		}
	}
	if di := s.DyldInfo; di != nil {
		checkRange("MACH084", "dyld rebase stream", di.RebaseOff, di.RebaseSize)
		checkRange("MACH084", "dyld bind stream", di.BindOff, di.BindSize)
		checkRange("MACH084", "dyld weak-bind stream", di.WeakBindOff, di.WeakBindSize)
		checkRange("MACH084", "dyld lazy-bind stream", di.LazyBindOff, di.LazyBindSize)
		checkRange("MACH084", "dyld export trie", di.ExportOff, di.ExportSize)
	}
	if enc := s.Encryption; enc != nil {
		if uint64(enc.CryptOff)+uint64(enc.CryptSize) > uint64(s.Size) {
			errf("MACH085", "encryption range [%#x, +%#x) overruns slice", enc.CryptOff, enc.CryptSize)
		}
		if enc.CryptID > 1 {
			warnf("MACH086", "cryptid %d is not 0 or 1", enc.CryptID)
		}
		if enc.CryptSize%4096 != 0 {
			warnf("MACH087", "cryptsize %#x is not a multiple of the 4096-byte page size", enc.CryptSize)
		}
	}
}

func versionGreater(a, b string) bool {
	pa, pb := parseVersion(a), parseVersion(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parseVersion(v string) [3]int {
	var out [3]int
	fmt.Sscanf(v, "%d.%d.%d", &out[0], &out[1], &out[2])
	return out
}
