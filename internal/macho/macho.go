// Package macho parses Mach-O binaries — thin (32/64-bit, either byte
// order) and universal ("fat") — and audits them for structural problems.
//
// The parser is strict about framing: every load command, segment, section
// and symbol-table entry is bounds-checked against the slice it lives in,
// and errors carry the byte offset of the offending field. Semantic
// problems that dyld would tolerate (or reject later, at load time) are
// reported separately by Audit so `check` can act as a CI gate.
package macho

import "fmt"

// Error is a parse failure at a known byte offset in the input.
type Error struct {
	Offset int64
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("offset %d: %s", e.Offset, e.Msg) }

func errAt(off int64, format string, args ...any) *Error {
	return &Error{Offset: off, Msg: fmt.Sprintf(format, args...)}
}

// File is a parsed Mach-O file: one slice for a thin binary, several for a
// universal binary.
type File struct {
	Fat    bool     `json:"fat"`
	Fat64  bool     `json:"fat64,omitempty"`
	Size   int      `json:"size"`
	Slices []*Slice `json:"slices"`
}

// Slice is one architecture slice of a Mach-O file.
type Slice struct {
	Offset    int64  `json:"offset"` // byte offset of the slice within the file
	Size      int64  `json:"size"`   // bytes occupied by the slice
	Align     uint32 `json:"align,omitempty"`
	Is64      bool   `json:"is64"`
	BigEndian bool   `json:"bigEndian"`
	Magic     uint32 `json:"magic"`

	CPUType    uint32 `json:"cpuType"`
	CPUSubtype uint32 `json:"cpuSubtype"`
	FileType   uint32 `json:"fileType"`
	Flags      uint32 `json:"flags"`
	NCmds      uint32 `json:"ncmds"`
	SizeOfCmds uint32 `json:"sizeofcmds"`

	Commands []Command  `json:"commands"`
	Segments []*Segment `json:"segments"`
	Sections []*Section `json:"sections"`
	Dylibs   []Dylib    `json:"dylibs,omitempty"`
	Rpaths   []string   `json:"rpaths,omitempty"`
	UUID     string     `json:"uuid,omitempty"`
	UUIDCmds int        `json:"-"`

	Dylinker string  `json:"dylinker,omitempty"`
	EntryOff *uint64 `json:"entryOff,omitempty"` // LC_MAIN entry offset
	EntryCmd int64   `json:"-"`

	BuildVersion  *BuildVersion `json:"buildVersion,omitempty"`
	MinVersion    *MinVersion   `json:"minVersion,omitempty"`
	SourceVersion string        `json:"sourceVersion,omitempty"`

	Symtab   *Symtab   `json:"symtab,omitempty"`
	Dysymtab *Dysymtab `json:"dysymtab,omitempty"`
	Symbols  []Symbol  `json:"symbols,omitempty"`

	Encryption     *Encryption `json:"encryption,omitempty"`
	CodeSignature  *LinkEdit   `json:"codeSignature,omitempty"`
	FunctionStarts *LinkEdit   `json:"functionStarts,omitempty"`
	DyldInfo       *DyldInfo   `json:"dyldInfo,omitempty"`

	data []byte // the slice bytes, for audit cross-checks
}

// Command is one load command.
type Command struct {
	Type   uint32 `json:"type"`
	Name   string `json:"name"`
	Offset int64  `json:"offset"` // relative to slice start
	Size   uint32 `json:"size"`
	Detail string `json:"detail,omitempty"`
}

// Segment is an LC_SEGMENT / LC_SEGMENT_64.
type Segment struct {
	Name      string     `json:"name"`
	VMAddr    uint64     `json:"vmaddr"`
	VMSize    uint64     `json:"vmsize"`
	FileOff   uint64     `json:"fileoff"`
	FileSize  uint64     `json:"filesize"`
	MaxProt   uint32     `json:"maxprot"`
	InitProt  uint32     `json:"initprot"`
	NSections uint32     `json:"nsects"`
	Flags     uint32     `json:"flags"`
	Offset    int64      `json:"offset"`
	Sections  []*Section `json:"sections,omitempty"`
}

// Section is one section inside a segment.
type Section struct {
	Name      string `json:"name"`
	Segment   string `json:"segment"`
	Addr      uint64 `json:"addr"`
	Size      uint64 `json:"size"`
	Offset    uint32 `json:"offset"`
	Align     uint32 `json:"align"` // log2
	RelOff    uint32 `json:"reloff"`
	NReloc    uint32 `json:"nreloc"`
	Flags     uint32 `json:"flags"`
	Reserved1 uint32 `json:"reserved1"`
	Reserved2 uint32 `json:"reserved2"`
	Index     int    `json:"index"` // 1-based, as n_sect refers to it
}

// Dylib is a library load command (LC_LOAD_DYLIB and friends).
type Dylib struct {
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	Timestamp      uint32 `json:"timestamp"`
	CurrentVersion string `json:"currentVersion"`
	CompatVersion  string `json:"compatVersion"`
	Offset         int64  `json:"-"`
}

// BuildVersion is LC_BUILD_VERSION.
type BuildVersion struct {
	Platform uint32 `json:"platform"`
	MinOS    string `json:"minos"`
	SDK      string `json:"sdk"`
	NTools   uint32 `json:"ntools"`
	Tools    []Tool `json:"tools,omitempty"`
}

// Tool is one build tool entry inside LC_BUILD_VERSION.
type Tool struct {
	Tool    uint32 `json:"tool"`
	Version string `json:"version"`
}

// MinVersion is an LC_VERSION_MIN_* command.
type MinVersion struct {
	Platform string `json:"platform"`
	Version  string `json:"version"`
	SDK      string `json:"sdk"`
}

// Symtab is LC_SYMTAB.
type Symtab struct {
	SymOff  uint32 `json:"symoff"`
	NSyms   uint32 `json:"nsyms"`
	StrOff  uint32 `json:"stroff"`
	StrSize uint32 `json:"strsize"`
	Offset  int64  `json:"-"`
}

// Dysymtab is LC_DYSYMTAB (the fields an auditor cares about).
type Dysymtab struct {
	ILocalSym      uint32 `json:"ilocalsym"`
	NLocalSym      uint32 `json:"nlocalsym"`
	IExtDefSym     uint32 `json:"iextdefsym"`
	NExtDefSym     uint32 `json:"nextdefsym"`
	IUndefSym      uint32 `json:"iundefsym"`
	NUndefSym      uint32 `json:"nundefsym"`
	IndirectSymOff uint32 `json:"indirectsymoff"`
	NIndirectSyms  uint32 `json:"nindirectsyms"`
}

// Symbol is one nlist entry with its name resolved.
type Symbol struct {
	Name  string `json:"name"`
	Type  uint8  `json:"type"`
	Sect  uint8  `json:"sect"`
	Desc  uint16 `json:"desc"`
	Value uint64 `json:"value"`
	Strx  uint32 `json:"-"`
}

// Encryption is LC_ENCRYPTION_INFO[_64].
type Encryption struct {
	CryptOff  uint32 `json:"cryptoff"`
	CryptSize uint32 `json:"cryptsize"`
	CryptID   uint32 `json:"cryptid"`
}

// LinkEdit is a link-edit data range (code signature, function starts, ...).
type LinkEdit struct {
	DataOff  uint32 `json:"dataoff"`
	DataSize uint32 `json:"datasize"`
	Offset   int64  `json:"-"`
}

// DyldInfo holds the LC_DYLD_INFO[_ONLY] stream ranges.
type DyldInfo struct {
	RebaseOff    uint32 `json:"rebaseOff"`
	RebaseSize   uint32 `json:"rebaseSize"`
	BindOff      uint32 `json:"bindOff"`
	BindSize     uint32 `json:"bindSize"`
	WeakBindOff  uint32 `json:"weakBindOff"`
	WeakBindSize uint32 `json:"weakBindSize"`
	LazyBindOff  uint32 `json:"lazyBindOff"`
	LazyBindSize uint32 `json:"lazyBindSize"`
	ExportOff    uint32 `json:"exportOff"`
	ExportSize   uint32 `json:"exportSize"`
}

// Arch returns a human-readable architecture name for the slice.
func (s *Slice) Arch() string {
	base := cpuTypeName(s.CPUType)
	sub := s.CPUSubtype &^ 0xff000000 // strip capability bits
	switch s.CPUType {
	case cpuArm64:
		switch sub {
		case 1:
			return "arm64v8"
		case 2:
			return "arm64e"
		}
	case cpuArm:
		switch sub {
		case 6:
			return "armv6"
		case 9:
			return "armv7"
		case 11:
			return "armv7s"
		case 12:
			return "armv7k"
		}
	case cpuX86_64:
		if sub == 8 {
			return "x86_64h"
		}
	}
	return base
}

const (
	cpuX86      = 7
	cpuX86_64   = 0x01000007
	cpuArm      = 12
	cpuArm64    = 0x0100000c
	cpuArm64_32 = 0x0200000c
	cpuPPC      = 18
	cpuPPC64    = 0x01000012
)

func cpuTypeName(t uint32) string {
	switch t {
	case cpuX86:
		return "i386"
	case cpuX86_64:
		return "x86_64"
	case cpuArm:
		return "arm"
	case cpuArm64:
		return "arm64"
	case cpuArm64_32:
		return "arm64_32"
	case cpuPPC:
		return "ppc"
	case cpuPPC64:
		return "ppc64"
	}
	return fmt.Sprintf("cpu(0x%x)", t)
}

// FileTypeName names an MH_* file type.
func FileTypeName(t uint32) string {
	switch t {
	case 1:
		return "object"
	case 2:
		return "execute"
	case 3:
		return "fvmlib"
	case 4:
		return "core"
	case 5:
		return "preloaded"
	case 6:
		return "dylib"
	case 7:
		return "dylinker"
	case 8:
		return "bundle"
	case 10:
		return "dSYM"
	case 11:
		return "kext"
	case 12:
		return "fileset"
	}
	return fmt.Sprintf("filetype(%d)", t)
}

var headerFlags = []struct {
	bit  uint32
	name string
}{
	{0x1, "NOUNDEFS"}, {0x2, "INCRLINK"}, {0x4, "DYLDLINK"}, {0x8, "BINDATLOAD"},
	{0x10, "PREBOUND"}, {0x20, "SPLIT_SEGS"}, {0x40, "LAZY_INIT"}, {0x80, "TWOLEVEL"},
	{0x100, "FORCE_FLAT"}, {0x200, "NOMULTIDEFS"}, {0x400, "NOFIXPREBINDING"},
	{0x800, "PREBINDABLE"}, {0x1000, "ALLMODSBOUND"}, {0x2000, "SUBSECTIONS_VIA_SYMBOLS"},
	{0x4000, "CANONICAL"}, {0x8000, "WEAK_DEFINES"}, {0x10000, "BINDS_TO_WEAK"},
	{0x20000, "ALLOW_STACK_EXECUTION"}, {0x40000, "ROOT_SAFE"}, {0x80000, "SETUID_SAFE"},
	{0x100000, "NO_REEXPORTED_DYLIBS"}, {0x200000, "PIE"}, {0x400000, "DEAD_STRIPPABLE_DYLIB"},
	{0x800000, "HAS_TLV_DESCRIPTORS"}, {0x1000000, "NO_HEAP_EXECUTION"},
	{0x2000000, "APP_EXTENSION_SAFE"}, {0x4000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"},
	{0x8000000, "SIM_SUPPORT"}, {0x80000000, "DYLIB_IN_CACHE"},
}

// FlagNames decodes MH_* header flags.
func FlagNames(f uint32) []string {
	var out []string
	for _, hf := range headerFlags {
		if f&hf.bit != 0 {
			out = append(out, hf.name)
		}
	}
	return out
}

// ProtString renders VM protection bits as rwx.
func ProtString(p uint32) string {
	b := []byte("---")
	if p&1 != 0 {
		b[0] = 'r'
	}
	if p&2 != 0 {
		b[1] = 'w'
	}
	if p&4 != 0 {
		b[2] = 'x'
	}
	return string(b)
}

// VersionString decodes a packed xxxx.yy.zz version (LC_BUILD_VERSION style).
func VersionString(v uint32) string {
	return fmt.Sprintf("%d.%d.%d", v>>16, (v>>8)&0xff, v&0xff)
}

// DylibVersionString decodes a packed dylib version.
func DylibVersionString(v uint32) string { return VersionString(v) }

// PlatformName names an LC_BUILD_VERSION platform.
func PlatformName(p uint32) string {
	switch p {
	case 1:
		return "macOS"
	case 2:
		return "iOS"
	case 3:
		return "tvOS"
	case 4:
		return "watchOS"
	case 5:
		return "bridgeOS"
	case 6:
		return "Mac Catalyst"
	case 7:
		return "iOS Simulator"
	case 8:
		return "tvOS Simulator"
	case 9:
		return "watchOS Simulator"
	case 10:
		return "DriverKit"
	case 11:
		return "visionOS"
	case 12:
		return "visionOS Simulator"
	}
	return fmt.Sprintf("platform(%d)", p)
}

// SectionTypeName names the S_* type in a section's flags.
func SectionTypeName(flags uint32) string {
	names := []string{
		"S_REGULAR", "S_ZEROFILL", "S_CSTRING_LITERALS", "S_4BYTE_LITERALS",
		"S_8BYTE_LITERALS", "S_LITERAL_POINTERS", "S_NON_LAZY_SYMBOL_POINTERS",
		"S_LAZY_SYMBOL_POINTERS", "S_SYMBOL_STUBS", "S_MOD_INIT_FUNC_POINTERS",
		"S_MOD_TERM_FUNC_POINTERS", "S_COALESCED", "S_GB_ZEROFILL", "S_INTERPOSING",
		"S_16BYTE_LITERALS", "S_DTRACE_DOF", "S_LAZY_DYLIB_SYMBOL_POINTERS",
		"S_THREAD_LOCAL_REGULAR", "S_THREAD_LOCAL_ZEROFILL", "S_THREAD_LOCAL_VARIABLES",
		"S_THREAD_LOCAL_VARIABLE_POINTERS", "S_THREAD_LOCAL_INIT_FUNCTION_POINTERS",
		"S_INIT_FUNC_OFFSETS",
	}
	if t := flags & 0xff; int(t) < len(names) {
		return names[t]
	}
	return fmt.Sprintf("S_(%d)", flags&0xff)
}

// SymbolKind classifies an nlist type byte for display.
func (s Symbol) Kind() string {
	if s.Type&0xe0 != 0 {
		return "stab"
	}
	ext := s.Type&0x01 != 0
	switch s.Type & 0x0e {
	case 0x0:
		if s.Value != 0 {
			return "common"
		}
		return "undef"
	case 0x2:
		if ext {
			return "abs-ext"
		}
		return "abs"
	case 0xe:
		if ext {
			return "text/data-ext"
		}
		return "sect"
	case 0xc:
		return "prebound"
	case 0xa:
		return "indirect"
	}
	return fmt.Sprintf("type(0x%x)", s.Type)
}
