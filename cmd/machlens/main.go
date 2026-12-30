// Command machlens inspects and audits Mach-O binaries (thin and
// universal) on any platform.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Subhanmalik138/go-machlens/internal/macho"
)

const usage = `machlens — Mach-O inspector & auditor

Usage:
  machlens info     [--json] <file|->
  machlens segments [--json] <file|->
  machlens sections [--json] <file|->
  machlens symbols  [--json] <file|->
  machlens libs     [--json] <file|->
  machlens check    [--json] [--strict] <file|->
  machlens demo     [--fat] [-o <file>]

Exit codes: 0 ok, 1 check found errors (or warnings with --strict),
2 usage or parse error. "-" reads the binary from stdin.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	jsonOut, strict, fat := false, false, false
	outFile := ""
	var positional []string
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--json":
			jsonOut = true
		case "--strict":
			strict = true
		case "--fat":
			fat = true
		case "-o":
			i++
			if i >= len(rest) {
				fmt.Fprintln(stderr, "machlens: -o needs a file name")
				return 2
			}
			outFile = rest[i]
		default:
			positional = append(positional, rest[i])
		}
	}

	if cmd == "demo" {
		data := macho.BuildDemo(0x0100000c) // arm64
		if fat {
			data = macho.BuildFatDemo()
		}
		if outFile == "" {
			stdout.Write(data)
			return 0
		}
		if err := os.WriteFile(outFile, data, 0o755); err != nil {
			fmt.Fprintln(stderr, "machlens:", err)
			return 2
		}
		fmt.Fprintf(stderr, "wrote %d bytes to %s\n", len(data), outFile)
		return 0
	}

	switch cmd {
	case "info", "segments", "sections", "symbols", "libs", "check":
	default:
		fmt.Fprintf(stderr, "machlens: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "machlens: %s needs exactly one file\n", cmd)
		return 2
	}
	data, err := readInput(positional[0])
	if err != nil {
		fmt.Fprintln(stderr, "machlens:", err)
		return 2
	}
	f, err := macho.Parse(data)
	if err != nil {
		fmt.Fprintln(stderr, "machlens: parse error:", err)
		return 2
	}

	switch cmd {
	case "info":
		if jsonOut {
			return emitJSON(stdout, f)
		}
		printInfo(stdout, f)
	case "segments":
		if jsonOut {
			return emitJSON(stdout, sliceField(f, func(s *macho.Slice) any { return s.Segments }))
		}
		for _, s := range f.Slices {
			fmt.Fprintf(stdout, "== %s ==\n", s.Arch())
			for _, seg := range s.Segments {
				fmt.Fprintf(stdout, "%-16s vm [%#x, +%#x) file [%#x, +%#x) max %s init %s, %d sections\n",
					seg.Name, seg.VMAddr, seg.VMSize, seg.FileOff, seg.FileSize,
					macho.ProtString(seg.MaxProt), macho.ProtString(seg.InitProt), seg.NSections)
			}
		}
	case "sections":
		if jsonOut {
			return emitJSON(stdout, sliceField(f, func(s *macho.Slice) any { return s.Sections }))
		}
		for _, s := range f.Slices {
			fmt.Fprintf(stdout, "== %s ==\n", s.Arch())
			for _, sec := range s.Sections {
				fmt.Fprintf(stdout, "%2d %-16s %-16s addr %#x size %#x off %#x align 2^%d %s\n",
					sec.Index, sec.Segment, sec.Name, sec.Addr, sec.Size, sec.Offset,
					sec.Align, macho.SectionTypeName(sec.Flags))
			}
		}
	case "symbols":
		if jsonOut {
			return emitJSON(stdout, sliceField(f, func(s *macho.Slice) any { return s.Symbols }))
		}
		for _, s := range f.Slices {
			fmt.Fprintf(stdout, "== %s ==\n", s.Arch())
			for _, sym := range s.Symbols {
				fmt.Fprintf(stdout, "%#018x %-14s sect %-3d %s\n", sym.Value, sym.Kind(), sym.Sect, sym.Name)
			}
		}
	case "libs":
		if jsonOut {
			type libs struct {
				Arch   string        `json:"arch"`
				Dylibs []macho.Dylib `json:"dylibs"`
				Rpaths []string      `json:"rpaths"`
			}
			var out []libs
			for _, s := range f.Slices {
				out = append(out, libs{s.Arch(), s.Dylibs, s.Rpaths})
			}
			return emitJSON(stdout, out)
		}
		for _, s := range f.Slices {
			fmt.Fprintf(stdout, "== %s ==\n", s.Arch())
			for _, d := range s.Dylibs {
				fmt.Fprintf(stdout, "%-24s %s (current %s, compat %s)\n",
					d.Kind, d.Name, d.CurrentVersion, d.CompatVersion)
			}
			for _, rp := range s.Rpaths {
				fmt.Fprintf(stdout, "%-24s %s\n", "LC_RPATH", rp)
			}
		}
	case "check":
		issues := macho.Audit(f)
		if jsonOut {
			if issues == nil {
				issues = []macho.Issue{}
			}
			emitJSON(stdout, issues)
		} else if len(issues) == 0 {
			fmt.Fprintln(stdout, "check OK: no issues")
		} else {
			for _, is := range issues {
				fmt.Fprintf(stdout, "%s %-7s [%s] %s\n", is.Code, is.Severity, is.Arch, is.Message)
			}
		}
		for _, is := range issues {
			if is.Severity == macho.SevError || strict {
				return 1
			}
		}
	}
	return 0
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func emitJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 2
	}
	return 0
}

func sliceField(f *macho.File, pick func(*macho.Slice) any) []any {
	out := make([]any, 0, len(f.Slices))
	for _, s := range f.Slices {
		out = append(out, map[string]any{"arch": s.Arch(), "items": pick(s)})
	}
	return out
}

func printInfo(w io.Writer, f *macho.File) {
	kind := "thin"
	if f.Fat {
		kind = "universal (fat)"
		if f.Fat64 {
			kind = "universal (fat64)"
		}
	}
	fmt.Fprintf(w, "Mach-O %s, %d bytes, %d slice(s)\n", kind, f.Size, len(f.Slices))
	for _, s := range f.Slices {
		bits := 32
		if s.Is64 {
			bits = 64
		}
		endian := "little-endian"
		if s.BigEndian {
			endian = "big-endian"
		}
		fmt.Fprintf(w, "\n== %s ==\n", s.Arch())
		fmt.Fprintf(w, "  %d-bit %s %s, offset %d, size %d\n", bits, endian,
			macho.FileTypeName(s.FileType), s.Offset, s.Size)
		fmt.Fprintf(w, "  flags: %s\n", strings.Join(macho.FlagNames(s.Flags), " "))
		if s.UUID != "" {
			fmt.Fprintf(w, "  uuid: %s\n", s.UUID)
		}
		if s.BuildVersion != nil {
			fmt.Fprintf(w, "  platform: %s min %s (sdk %s)\n",
				macho.PlatformName(s.BuildVersion.Platform), s.BuildVersion.MinOS, s.BuildVersion.SDK)
		}
		if s.MinVersion != nil {
			fmt.Fprintf(w, "  platform: %s min %s (sdk %s)\n",
				s.MinVersion.Platform, s.MinVersion.Version, s.MinVersion.SDK)
		}
		if s.EntryOff != nil {
			fmt.Fprintf(w, "  entry: LC_MAIN entryoff %#x\n", *s.EntryOff)
		}
		fmt.Fprintf(w, "  %d load commands, %d segments, %d sections, %d symbols, %d libraries\n",
			s.NCmds, len(s.Segments), len(s.Sections), len(s.Symbols), len(s.Dylibs))
		for _, c := range s.Commands {
			if c.Detail != "" {
				fmt.Fprintf(w, "    %-28s %s\n", c.Name, c.Detail)
			} else {
				fmt.Fprintf(w, "    %s\n", c.Name)
			}
		}
	}
}
