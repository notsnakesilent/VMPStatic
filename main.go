package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type cliOptions struct {
	inputPath    string
	outputPath   string
	noIAT        bool
	emulate      bool
	keepVMP      bool
	stripVMP     bool
	workers      int
	verbose      bool
	help         bool
}

func printUsage() {
	fmt.Println("VMPStatic - Static & Unicorn-assisted VMProtect unpacker and IAT fixer")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  vmpstatic [options] <input.exe> [output.exe]")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  -o, --output <path>   Output file path (default: <name>_unpacked<ext>)")
	fmt.Println("  --emulate             Force Unicorn emulation (needed for ImportProtection on 2.x-3.10)")
	fmt.Println("  --no-iat              Skip IAT reconstruction and OEP patching")
	fmt.Println("  --keep-vmp            Keep VMProtect sections in output PE")
	fmt.Println("  --strip-vmp           Strip VMProtect sections if safe")
	fmt.Println("  --workers <n>         Worker threads for IAT thunk resolution (default: auto)")
	fmt.Println("  -v, --verbose         Print detailed section and emulation info")
	fmt.Println("  -h, --help            Show this help message")
}

func parseCLI(args []string) (cliOptions, error) {
	var opts cliOptions
	var pos []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			opts.help = true
		case a == "-v" || a == "--verbose":
			opts.verbose = true
		case a == "--no-iat":
			opts.noIAT = true
		case a == "--emulate":
			opts.emulate = true
		case a == "--keep-vmp":
			opts.keepVMP = true
		case a == "--strip-vmp":
			opts.stripVMP = true
		case a == "-o" || a == "--output":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing path after %s", a)
			}
			i++
			opts.outputPath = args[i]
		case strings.HasPrefix(a, "--workers="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--workers="))
			if err != nil || n < 0 {
				return opts, fmt.Errorf("invalid workers count: %s", a)
			}
			opts.workers = n
		case a == "--workers":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing count after --workers")
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 0 {
				return opts, fmt.Errorf("invalid workers count: %s", args[i])
			}
			opts.workers = n
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag: %s", a)
		default:
			pos = append(pos, a)
		}
	}

	if opts.keepVMP && opts.stripVMP {
		return opts, fmt.Errorf("--keep-vmp and --strip-vmp cannot be used together")
	}
	if opts.help {
		return opts, nil
	}
	if len(pos) < 1 {
		return opts, fmt.Errorf("input PE file required")
	}
	if len(pos) > 2 {
		return opts, fmt.Errorf("too many positional arguments")
	}
	opts.inputPath = pos[0]
	if opts.outputPath == "" {
		if len(pos) == 2 {
			opts.outputPath = pos[1]
		} else {
			ext := filepath.Ext(opts.inputPath)
			base := strings.TrimSuffix(opts.inputPath, ext)
			opts.outputPath = base + "_unpacked" + ext
		}
	}
	return opts, nil
}

func main() {
	opts, err := parseCLI(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		printUsage()
		os.Exit(1)
	}
	if opts.help {
		printUsage()
		return
	}

	if err := runPipeline(opts); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func runPipeline(opts cliOptions) error {
	raw, err := os.ReadFile(opts.inputPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", opts.inputPath, err)
	}

	pe, err := parsePE(raw)
	if err != nil {
		return fmt.Errorf("parse PE: %w", err)
	}

	arch := "x86"
	if pe.is64 {
		arch = "x64"
	}
	fmt.Printf("File: %s (%s, %d bytes, %d sections)\n", opts.inputPath, arch, len(raw), len(pe.sections))

	layout := classifySections(pe)
	vmp := detectVMProtectPE(pe, layout)
	if !vmp.Detected {
		return fmt.Errorf("VMProtect signature not detected")
	}

	optsStr := "none"
	if vmp.Options != "" {
		optsStr = vmp.Options
	}
	fmt.Printf("Detected: VMProtect %s (options: %s)\n", vmp.Version, optsStr)

	if opts.verbose {
		printSectionSummary(pe, layout)
	}

	unp, err := unpackPE(pe, layout, vmp, opts.emulate, opts.verbose)
	if err != nil {
		return fmt.Errorf("unpack failed: %w", err)
	}

	if unp.method == "none" {
		fmt.Printf("Unpack: skipped (binary is not packed; EP=0x%08X)\n", unp.oep)
	} else {
		fmt.Printf("Unpack: %s -> OEP=0x%08X\n", unp.method, unp.oep)
		if unp.emuNote != "" {
			fmt.Printf("Note: CRT OEP fallback used after late emulation stop (%s)\n", unp.emuNote)
		}
		if strings.HasPrefix(unp.method, "static-") && layout.HasImportProt && !opts.noIAT {
			fmt.Println("Note: unpacked statically; re-run with --emulate to resolve ImportProtection thunks")
		}
	}

	iatRes, err := fixImportsAndOEP(unp, iatFixOptions{
		skipIAT:  opts.noIAT,
		keepVMP:  opts.keepVMP,
		stripVMP: opts.stripVMP,
		workers:  opts.workers,
		verbose:  opts.verbose,
	})
	if err != nil {
		return fmt.Errorf("IAT fix failed: %w", err)
	}

	if opts.noIAT {
		fmt.Println("IAT: skipped (--no-iat)")
	} else {
		fmt.Printf("IAT: mode=%s, direct=%d, thunks=%d, trampolines=%d",
			iatRes.mode, iatRes.directRestored, iatRes.thunksResolved, iatRes.trampolinesUsed)
		if iatRes.unresolvedSites > 0 {
			fmt.Printf(", unresolved=%d", iatRes.unresolvedSites)
		}
		if len(iatRes.apis) > 0 {
			fmt.Printf(", unique APIs=%d", len(iatRes.apis))
		}
		fmt.Println()
		if iatRes.tlsRelocated {
			fmt.Println("TLS: relocated directory/callbacks into .iatfix")
		}
	}

	if len(unp.layout.VMPIndices) > 0 {
		if iatRes.vmpStripped {
			fmt.Printf("Sections: stripped %d VMP section(s)\n", len(iatRes.dropSections))
		} else if iatRes.stripReason != "" {
			fmt.Printf("Sections: kept VMP section(s) (%s)\n", iatRes.stripReason)
		}
	}

	outBytes, err := unp.pe.rebuildPE(rebuildConfig{
		dropSections:           iatRes.dropSections,
		extraRelocs:            iatRes.extraRelocs,
		clearDynamicBaseIfLost: iatRes.clearDynBase,
	})
	if err != nil {
		return fmt.Errorf("rebuild PE: %w", err)
	}

	if err := os.WriteFile(opts.outputPath, outBytes, 0644); err != nil {
		return fmt.Errorf("write %s: %w", opts.outputPath, err)
	}
	fmt.Printf("Wrote: %s (%d bytes)\n", opts.outputPath, len(outBytes))
	return nil
}

func printSectionSummary(pe *PEFile, layout SectionLayout) {
	fmt.Println("Sections:")
	for i, s := range pe.sections {
		role := "orig"
		if layout.isVMP(i) {
			role = "vmp"
		}
		fmt.Printf("  [%2d] %-8s VA=0x%08X VSize=0x%06X Raw=0x%06X Chars=0x%08X (%s)\n",
			i, s.Name, s.VirtualAddress, s.VirtualSize, s.SizeOfRawData, s.Characteristics, role)
	}
}
