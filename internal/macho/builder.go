package macho

import (
	"bytes"
	"encoding/binary"
)

// This file builds small, deterministic, structurally valid Mach-O files.
// They power the `demo` command and the tests, so the tool can be tried
// and verified on any OS — no Mac required. The layout mirrors what ld64
// emits for a tiny arm64/x86_64 executable: __PAGEZERO, __TEXT with
// __text, __DATA with __data, and __LINKEDIT holding the symbol table,
// function-starts stream and a (placeholder) code signature at EOF.

const (
	demoPage     = 0x1000
	demoTextVM   = 0x100000000
	demoDataOff  = 0x1000
	demoLinkOff  = 0x2000
	demoTextSize = 64
	demoDataSize = 32
)

func align8(n int) int { return (n + 7) &^ 7 }

type cmdBuilder struct{ buf bytes.Buffer }

func (c *cmdBuilder) u32(v uint32) { binary.Write(&c.buf, binary.LittleEndian, v) }
func (c *cmdBuilder) u64(v uint64) { binary.Write(&c.buf, binary.LittleEndian, v) }
func (c *cmdBuilder) name16(s string) {
	var b [16]byte
	copy(b[:], s)
	c.buf.Write(b[:])
}
func (c *cmdBuilder) strCmd(cmdType uint32, s string) {
	size := align8(12 + len(s) + 1)
	c.u32(cmdType)
	c.u32(uint32(size))
	c.u32(12)
	c.buf.WriteString(s)
	c.buf.WriteByte(0)
	for c.buf.Len()%8 != 0 {
		c.buf.WriteByte(0)
	}
}

// BuildDemo returns a valid 64-bit little-endian executable slice for the
// given CPU type (cpuArm64 or cpuX86_64).
func BuildDemo(cpuType uint32) []byte {
	subtype := uint32(0)
	if cpuType == cpuX86_64 {
		subtype = 3 // CPU_SUBTYPE_X86_64_ALL
	}

	// Link-edit contents, laid out first so command fields can point at them.
	strtab := []byte("\x00_helper\x00_main\x00_printf\x00")
	// strx: _helper=1, _main=9, _printf=15
	type sym struct {
		strx  uint32
		typ   byte
		sect  byte
		value uint64
	}
	textOffPlaceholder := 0 // patched below once sizeofcmds is known
	_ = textOffPlaceholder

	// First pass: measure the load commands. Sizes are fixed except the
	// string-carrying commands, whose sizes align8() computes exactly.
	dylinker := "/usr/lib/dyld"
	libSystem := "/usr/lib/libSystem.B.dylib"
	rpath := "@executable_path/../lib"
	cmdSizes := []int{
		72,      // __PAGEZERO
		72 + 80, // __TEXT + __text
		72 + 80, // __DATA + __data
		72,      // __LINKEDIT
		48,      // LC_DYLD_INFO_ONLY
		24,      // LC_SYMTAB
		80,      // LC_DYSYMTAB
		align8(12 + len(dylinker) + 1),
		24, // LC_UUID
		32, // LC_BUILD_VERSION + 1 tool
		16, // LC_SOURCE_VERSION
		24, // LC_MAIN
		align8(24 + len(libSystem) + 1),
		align8(12 + len(rpath) + 1),
		16, // LC_FUNCTION_STARTS
		16, // LC_CODE_SIGNATURE
	}
	sizeofcmds := 0
	for _, n := range cmdSizes {
		sizeofcmds += n
	}
	textOff := align8(32 + sizeofcmds)
	textAddr := uint64(demoTextVM + textOff)

	syms := []sym{
		{1, 0x0e, 1, textAddr + 32}, // _helper, local, in __text
		{9, 0x0f, 1, textAddr},      // _main, external, in __text
		{15, 0x01, 0, 0},            // _printf, external undefined
	}
	var symtab bytes.Buffer
	for _, s := range syms {
		binary.Write(&symtab, binary.LittleEndian, s.strx)
		symtab.WriteByte(s.typ)
		symtab.WriteByte(s.sect)
		binary.Write(&symtab, binary.LittleEndian, uint16(0))
		binary.Write(&symtab, binary.LittleEndian, s.value)
	}
	funcStarts := append(uleb(uint64(textOff)), uleb(32)...)
	funcStarts = append(funcStarts, 0) // terminator padding
	// Placeholder superblob: magic + length, as in a real signature.
	codeSig := make([]byte, 16)
	binary.BigEndian.PutUint32(codeSig[0:4], 0xfade0cc0)
	binary.BigEndian.PutUint32(codeSig[4:8], 16)

	symOff := demoLinkOff
	strOff := symOff + symtab.Len()
	funcOff := strOff + len(strtab)
	sigOff := funcOff + len(funcStarts)
	linkEditSize := sigOff + len(codeSig) - demoLinkOff

	c := &cmdBuilder{}
	segment := func(name string, vmaddr, vmsize, fileoff, filesize uint64, maxprot, initprot uint32, sections int) {
		c.u32(lcSegment64)
		c.u32(uint32(72 + sections*80))
		c.name16(name)
		c.u64(vmaddr)
		c.u64(vmsize)
		c.u64(fileoff)
		c.u64(filesize)
		c.u32(maxprot)
		c.u32(initprot)
		c.u32(uint32(0))
		c.u32(0)
	}
	// __PAGEZERO
	segment("__PAGEZERO", 0, demoTextVM, 0, 0, 0, 0, 0)
	// __TEXT + __text
	c.u32(lcSegment64)
	c.u32(72 + 80)
	c.name16("__TEXT")
	c.u64(demoTextVM)
	c.u64(demoPage)
	c.u64(0)
	c.u64(demoPage)
	c.u32(5)
	c.u32(5)
	c.u32(1)
	c.u32(0)
	c.name16("__text")
	c.name16("__TEXT")
	c.u64(textAddr)
	c.u64(demoTextSize)
	c.u32(uint32(textOff))
	c.u32(2) // align 2^2
	c.u32(0)
	c.u32(0)
	c.u32(0x80000400) // S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
	c.u32(0)
	c.u32(0)
	c.u32(0)
	// __DATA + __data
	c.u32(lcSegment64)
	c.u32(72 + 80)
	c.name16("__DATA")
	c.u64(demoTextVM + demoPage)
	c.u64(demoPage)
	c.u64(demoDataOff)
	c.u64(demoDataSize)
	c.u32(3)
	c.u32(3)
	c.u32(1)
	c.u32(0)
	c.name16("__data")
	c.name16("__DATA")
	c.u64(demoTextVM + demoPage)
	c.u64(demoDataSize)
	c.u32(demoDataOff)
	c.u32(3)
	c.u32(0)
	c.u32(0)
	c.u32(0)
	c.u32(0)
	c.u32(0)
	c.u32(0)
	// __LINKEDIT
	segment("__LINKEDIT", demoTextVM+2*demoPage, demoPage, demoLinkOff, uint64(linkEditSize), 1, 1, 0)
	// LC_DYLD_INFO_ONLY (all streams empty)
	c.u32(lcDyldInfoOnly)
	c.u32(48)
	for i := 0; i < 10; i++ {
		c.u32(0)
	}
	// LC_SYMTAB
	c.u32(lcSymtab)
	c.u32(24)
	c.u32(uint32(symOff))
	c.u32(uint32(len(syms)))
	c.u32(uint32(strOff))
	c.u32(uint32(len(strtab)))
	// LC_DYSYMTAB: 1 local, 1 external defined, 1 undefined
	c.u32(lcDysymtab)
	c.u32(80)
	for _, v := range []uint32{0, 1, 1, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} {
		c.u32(v)
	}
	c.strCmd(lcLoadDylinker, dylinker)
	// LC_UUID
	c.u32(lcUUID)
	c.u32(24)
	c.buf.Write([]byte{
		0x4d, 0x61, 0x63, 0x68, 0x4c, 0x65, 0x6e, 0x73,
		0x44, 0x65, 0x6d, 0x6f, 0x00, 0x00, 0x00, 0x01,
	})
	// LC_BUILD_VERSION: macOS 14.0, SDK 14.2, clang 15.0.0
	c.u32(lcBuildVersion)
	c.u32(32)
	c.u32(1)
	c.u32(14 << 16)
	c.u32(14<<16 | 2<<8)
	c.u32(1)
	c.u32(3) // TOOL_CLANG
	c.u32(15 << 16)
	// LC_SOURCE_VERSION 1.0
	c.u32(lcSourceVersion)
	c.u32(16)
	c.u64(1 << 40)
	// LC_MAIN
	c.u32(lcMain)
	c.u32(24)
	c.u64(uint64(textOff))
	c.u64(0)
	// LC_LOAD_DYLIB libSystem
	dylibSize := align8(24 + len(libSystem) + 1)
	c.u32(lcLoadDylib)
	c.u32(uint32(dylibSize))
	c.u32(24)
	c.u32(2)          // timestamp
	c.u32(1319 << 16) // current version 1319.0.0
	c.u32(1 << 16)    // compatibility version 1.0.0
	c.buf.WriteString(libSystem)
	c.buf.WriteByte(0)
	for c.buf.Len()%8 != 0 {
		c.buf.WriteByte(0)
	}
	c.strCmd(lcRpath, rpath)
	// LC_FUNCTION_STARTS
	c.u32(lcFunctionStarts)
	c.u32(16)
	c.u32(uint32(funcOff))
	c.u32(uint32(len(funcStarts)))
	// LC_CODE_SIGNATURE
	c.u32(lcCodeSignature)
	c.u32(16)
	c.u32(uint32(sigOff))
	c.u32(uint32(len(codeSig)))

	if c.buf.Len() != sizeofcmds {
		panic("builder: sizeofcmds mismatch")
	}

	out := make([]byte, sigOff+len(codeSig))
	le := binary.LittleEndian
	le.PutUint32(out[0:4], 0xfeedfacf)
	le.PutUint32(out[4:8], cpuType)
	le.PutUint32(out[8:12], subtype)
	le.PutUint32(out[12:16], 2) // MH_EXECUTE
	le.PutUint32(out[16:20], uint32(len(cmdSizes)))
	le.PutUint32(out[20:24], uint32(sizeofcmds))
	le.PutUint32(out[24:28], 0x4|0x80|0x200000) // DYLDLINK | TWOLEVEL | PIE
	copy(out[32:], c.buf.Bytes())
	// __text: ret-filled placeholder code.
	for i := 0; i < demoTextSize; i += 4 {
		le.PutUint32(out[textOff+i:], 0xd65f03c0) // arm64 ret
	}
	copy(out[demoDataOff:], []byte("MachLens demo data\x00"))
	copy(out[symOff:], symtab.Bytes())
	copy(out[strOff:], strtab)
	copy(out[funcOff:], funcStarts)
	copy(out[sigOff:], codeSig)
	return out
}

func uleb(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			return out
		}
	}
}

// BuildFatDemo returns a universal binary wrapping arm64 and x86_64 demo
// slices, each aligned to a 4096-byte boundary as lipo would emit.
func BuildFatDemo() []byte {
	arm := BuildDemo(cpuArm64)
	x86 := BuildDemo(cpuX86_64)
	const alignLog2 = 12
	headerSize := 8 + 2*20
	armOff := alignUp(headerSize, 1<<alignLog2)
	x86Off := alignUp(armOff+len(arm), 1<<alignLog2)
	out := make([]byte, x86Off+len(x86))
	be := binary.BigEndian
	be.PutUint32(out[0:4], 0xcafebabe)
	be.PutUint32(out[4:8], 2)
	writeArch := func(off int, cpu, subtype uint32, sliceOff, sliceSize int) {
		be.PutUint32(out[off:], cpu)
		be.PutUint32(out[off+4:], subtype)
		be.PutUint32(out[off+8:], uint32(sliceOff))
		be.PutUint32(out[off+12:], uint32(sliceSize))
		be.PutUint32(out[off+16:], alignLog2)
	}
	writeArch(8, cpuArm64, 0, armOff, len(arm))
	writeArch(28, cpuX86_64, 3, x86Off, len(x86))
	copy(out[armOff:], arm)
	copy(out[x86Off:], x86)
	return out
}

func alignUp(n, a int) int { return (n + a - 1) &^ (a - 1) }
