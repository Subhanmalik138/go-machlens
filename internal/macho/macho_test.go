package macho

import (
	"encoding/binary"
	"strings"
	"testing"
)

func parseDemo(t *testing.T) (*File, []byte) {
	t.Helper()
	data := BuildDemo(cpuArm64)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse(demo): %v", err)
	}
	return f, data
}

func TestParseDemoHeader(t *testing.T) {
	f, _ := parseDemo(t)
	if f.Fat || len(f.Slices) != 1 {
		t.Fatalf("fat=%v slices=%d", f.Fat, len(f.Slices))
	}
	s := f.Slices[0]
	if !s.Is64 || s.BigEndian || s.Arch() != "arm64" || s.FileType != 2 {
		t.Errorf("is64=%v be=%v arch=%s filetype=%d", s.Is64, s.BigEndian, s.Arch(), s.FileType)
	}
	if s.NCmds != 16 || len(s.Commands) != 16 {
		t.Errorf("ncmds=%d commands=%d", s.NCmds, len(s.Commands))
	}
	flags := strings.Join(FlagNames(s.Flags), ",")
	if !strings.Contains(flags, "PIE") || !strings.Contains(flags, "TWOLEVEL") {
		t.Errorf("flags = %s", flags)
	}
}

func TestParseDemoSegmentsAndSections(t *testing.T) {
	f, _ := parseDemo(t)
	s := f.Slices[0]
	if len(s.Segments) != 4 || len(s.Sections) != 2 {
		t.Fatalf("segments=%d sections=%d", len(s.Segments), len(s.Sections))
	}
	if s.Segments[0].Name != "__PAGEZERO" || s.Segments[1].Name != "__TEXT" {
		t.Errorf("segments %s, %s", s.Segments[0].Name, s.Segments[1].Name)
	}
	text := s.Sections[0]
	if text.Name != "__text" || text.Segment != "__TEXT" || text.Index != 1 {
		t.Errorf("section %+v", text)
	}
	if ProtString(s.Segments[1].InitProt) != "r-x" {
		t.Errorf("__TEXT prot = %s", ProtString(s.Segments[1].InitProt))
	}
	if s.EntryOff == nil || *s.EntryOff != uint64(text.Offset) {
		t.Errorf("entryoff = %v, want %d", s.EntryOff, text.Offset)
	}
}

func TestParseDemoMetadata(t *testing.T) {
	f, _ := parseDemo(t)
	s := f.Slices[0]
	if s.UUID != "4d616368-4c65-6e73-4465-6d6f00000001" {
		t.Errorf("uuid = %s", s.UUID)
	}
	if s.Dylinker != "/usr/lib/dyld" {
		t.Errorf("dylinker = %s", s.Dylinker)
	}
	if len(s.Dylibs) != 1 || s.Dylibs[0].Name != "/usr/lib/libSystem.B.dylib" ||
		s.Dylibs[0].CurrentVersion != "1319.0.0" || s.Dylibs[0].CompatVersion != "1.0.0" {
		t.Errorf("dylibs = %+v", s.Dylibs)
	}
	if len(s.Rpaths) != 1 || s.Rpaths[0] != "@executable_path/../lib" {
		t.Errorf("rpaths = %v", s.Rpaths)
	}
	if s.BuildVersion == nil || PlatformName(s.BuildVersion.Platform) != "macOS" ||
		s.BuildVersion.MinOS != "14.0.0" || s.BuildVersion.SDK != "14.2.0" {
		t.Errorf("build version = %+v", s.BuildVersion)
	}
	if s.SourceVersion != "1.0.0.0.0" {
		t.Errorf("source version = %s", s.SourceVersion)
	}
}

func TestParseDemoSymbols(t *testing.T) {
	f, _ := parseDemo(t)
	s := f.Slices[0]
	if len(s.Symbols) != 3 {
		t.Fatalf("symbols = %d", len(s.Symbols))
	}
	byName := map[string]Symbol{}
	for _, sym := range s.Symbols {
		byName[sym.Name] = sym
	}
	if m := byName["_main"]; m.Kind() != "text/data-ext" || m.Sect != 1 {
		t.Errorf("_main = %+v kind %s", m, m.Kind())
	}
	if p := byName["_printf"]; p.Kind() != "undef" || p.Sect != 0 {
		t.Errorf("_printf = %+v kind %s", p, p.Kind())
	}
	if s.Dysymtab == nil || s.Dysymtab.NLocalSym != 1 || s.Dysymtab.NUndefSym != 1 {
		t.Errorf("dysymtab = %+v", s.Dysymtab)
	}
}

func TestFunctionStarts(t *testing.T) {
	f, _ := parseDemo(t)
	s := f.Slices[0]
	offs, err := s.FunctionStartOffsets()
	if err != nil {
		t.Fatal(err)
	}
	if len(offs) != 2 || offs[1]-offs[0] != 32 {
		t.Errorf("function starts = %v", offs)
	}
	if uint64(s.Sections[0].Offset) != offs[0] {
		t.Errorf("first function at %#x, __text at %#x", offs[0], s.Sections[0].Offset)
	}
}

func TestAuditDemoClean(t *testing.T) {
	f, _ := parseDemo(t)
	if issues := Audit(f); len(issues) != 0 {
		t.Errorf("demo audit issues: %+v", issues)
	}
	fat, err := Parse(BuildFatDemo())
	if err != nil {
		t.Fatal(err)
	}
	if issues := Audit(fat); len(issues) != 0 {
		t.Errorf("fat demo audit issues: %+v", issues)
	}
}

func TestParseFatDemo(t *testing.T) {
	f, err := Parse(BuildFatDemo())
	if err != nil {
		t.Fatal(err)
	}
	if !f.Fat || len(f.Slices) != 2 {
		t.Fatalf("fat=%v slices=%d", f.Fat, len(f.Slices))
	}
	if f.Slices[0].Arch() != "arm64" || f.Slices[1].Arch() != "x86_64" {
		t.Errorf("archs %s, %s", f.Slices[0].Arch(), f.Slices[1].Arch())
	}
	for _, s := range f.Slices {
		if s.Offset%4096 != 0 {
			t.Errorf("slice %s offset %d not 4096-aligned", s.Arch(), s.Offset)
		}
	}
}

func TestParseRejectsBadMagic(t *testing.T) {
	if _, err := Parse([]byte("MZ\x90\x00 this is a PE")); err == nil {
		t.Fatal("expected error for PE magic")
	}
	if _, err := Parse([]byte{0xcf, 0xfa}); err == nil {
		t.Fatal("expected error for tiny file")
	}
}

func TestParseRejectsTruncatedCommands(t *testing.T) {
	_, data := parseDemo(t)
	if _, err := Parse(data[:40]); err == nil {
		t.Fatal("expected error for truncated load commands")
	}
	// Corrupt the first command's cmdsize to zero.
	bad := append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(bad[36:40], 0)
	if _, err := Parse(bad); err == nil || !strings.Contains(err.Error(), "cmdsize") {
		t.Fatalf("expected cmdsize error, got %v", err)
	}
}

func TestAuditCatchesMutations(t *testing.T) {
	codes := func(data []byte) map[string]bool {
		f, err := Parse(data)
		if err != nil {
			t.Fatalf("Parse(mutated): %v", err)
		}
		out := map[string]bool{}
		for _, is := range Audit(f) {
			out[is.Code] = true
		}
		return out
	}
	_, data := parseDemo(t)

	// Drop MH_PIE -> MACH016.
	mut := append([]byte(nil), data...)
	flags := binary.LittleEndian.Uint32(mut[24:28])
	binary.LittleEndian.PutUint32(mut[24:28], flags&^0x200000)
	if !codes(mut)["MACH016"] {
		t.Error("expected MACH016 for non-PIE executable")
	}

	// Make __DATA writable+executable (initprot at its command +60).
	f, _ := parseDemo(t)
	var dataSeg *Segment
	for _, seg := range f.Slices[0].Segments {
		if seg.Name == "__DATA" {
			dataSeg = seg
		}
	}
	mut = append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(mut[dataSeg.Offset+56:], 7) // maxprot rwx
	binary.LittleEndian.PutUint32(mut[dataSeg.Offset+60:], 7) // initprot rwx
	if !codes(mut)["MACH023"] {
		t.Error("expected MACH023 for W+X segment")
	}

	// Point LC_MAIN into __DATA -> MACH041.
	mut = append([]byte(nil), data...)
	binary.LittleEndian.PutUint64(mut[f.Slices[0].EntryCmd+8:], demoDataOff)
	if !codes(mut)["MACH041"] {
		t.Error("expected MACH041 for entry outside __TEXT")
	}

	// Corrupt a symbol's strx -> MACH070.
	mut = append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(mut[f.Slices[0].Symtab.SymOff:], 9999)
	if !codes(mut)["MACH070"] {
		t.Error("expected MACH070 for bad strx")
	}
}

func TestAuditFatOverlap(t *testing.T) {
	data := BuildFatDemo()
	// Move the x86_64 slice offset onto the arm64 slice.
	binary.BigEndian.PutUint32(data[28+8:], 4096)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, is := range Audit(f) {
		if is.Code == "MACH003" {
			found = true
		}
	}
	if !found {
		t.Error("expected MACH003 for overlapping fat slices")
	}
}

func TestBigEndian32Bit(t *testing.T) {
	// Hand-build a minimal big-endian 32-bit object: header + LC_SYMTAB.
	data := make([]byte, 28+24)
	be := binary.BigEndian
	be.PutUint32(data[0:4], 0xfeedface)
	be.PutUint32(data[4:8], cpuPPC)
	be.PutUint32(data[12:16], 1) // MH_OBJECT
	be.PutUint32(data[16:20], 1)
	be.PutUint32(data[20:24], 24)
	be.PutUint32(data[28:32], lcSymtab)
	be.PutUint32(data[32:36], 24)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	s := f.Slices[0]
	if s.Is64 || !s.BigEndian || s.Arch() != "ppc" {
		t.Errorf("is64=%v be=%v arch=%s", s.Is64, s.BigEndian, s.Arch())
	}
}

func TestVersionAndNames(t *testing.T) {
	if VersionString(14<<16|2<<8|1) != "14.2.1" {
		t.Error("version decode")
	}
	if CommandName(lcMain) != "LC_MAIN" || CommandName(0x999) != "LC_UNKNOWN(0x999)" {
		t.Error("command names")
	}
	if SectionTypeName(2) != "S_CSTRING_LITERALS" {
		t.Error("section type name")
	}
	if FileTypeName(6) != "dylib" {
		t.Error("file type name")
	}
}
