# Active content to interpreter (external tools and parsers)

Status: **checklist adopted 2026-12-16**, after the post-mortem of CVE-2026-151084 (ExifTool RCE in an upload sanitizer). Companion example: `notes/audit-plans/postmortem-cve-2026-151084.md`.

## 1. Why this checklist exists

An attacker-controlled file, upload, archive, message or URL often reaches an external binary or a library that is more than a passive parser. The content itself can be executed or interpreted as code, directives, templates or configuration:

- ExifTool evaluates Perl through `Struct`/`ValueConv` when copying tags (`-tagsFromFile`);
- Ghostscript executes PostScript (Turing-complete by design) and has repeated `-dSAFER` bypasses;
- ImageMagick/GraphicsMagick, libvips and ffmpeg load delegates, protocols and pseudo-formats driven by the input;
- PDF readers run JavaScript/actions and have long histories of parser memory-corruption bugs;
- LibreOffice can run document macros; TeX, groff and Pandoc can read/write files or run filters;
- SVG/XML can pull external references; archives can exploit filters, symlinks and path handling.

Constant `argv` and content on stdin do **not** protect against this class: the payload is the content interpreted by the tool. A third-party binary absent from `Gemfile`, `go.mod` or `yarn.lock` is still part of the attack surface, and its real version comes from the product image/Omnibus/chart/package, not from the repository manifest.

## 2. When to run

- **Intake / first sweep**: build the inventory of external binaries and file-processing libraries reachable from attacker input (section 3).
- **Every audit hypothesis** involving a file format, upload, archive, parser, converter, renderer, preview, metadata extractor, AV/scanner, template engine or shell-out.
- **Pre-repro and CE**: before writing or accepting a finding, verify the real version/flags in the shipped product and whether a protective flag/policy is enabled by default.
- **Post-mortem / watch**: when a security commit or vendor advisory touches a bundled dependency, inspect the pre-fix parent against the audited baseline; do not count a post-fix read as a detection.

## 3. Step 1: external binary and library inventory

List every call site that shells out or delegates to an external tool/library while consuming untrusted bytes, filenames, headers, URLs or config:

```text
Go:     exec.Command, os/exec, syscall.Exec, C.go
Python: subprocess, os.system, os.popen, shutil.which, PIL/ImageMagick bindings
Ruby:   system, exec, spawn, Open3, %x, backticks, IO.popen
Node:   child_process (exec, spawn, execFile), shell: true
Java:   Runtime.exec, ProcessBuilder
Shell:  any wrapper invoking another tool or delegate
```

Also inspect configuration that silently activates delegates or filters: ImageMagick `policy.xml`/`delegates.xml`, Ghostscript flags, ffmpeg protocols, LibreOffice headless filters, Pandoc filters, TeX shell-escape settings, archive/extract helpers, preview generators.

For each entry record in the audit note:

1. **Call site** (file:line) and product feature (avatar, attachment, import, preview, archive, webhook, URL fetch...).
2. **Tool / library** and the exact **version provenance**: repository lock, base image, Omnibus, chart, package manager, remote service, or documentation-only default.
3. **Invocation / default flags** and the dangerous modes enabled by default (or reachable through product options).
4. **Untrusted input** (file bytes, metadata, filename, archive member name, URL, template, config) and whether it reaches stdin, a file path, a URL or an argument.
5. **Protective controls**: sandbox/flag/policy (`-dSAFER`, ImageMagick policy, seccomp, network isolation, resource limits, user), whether they are enabled by default, and whether the version has known bypasses.
6. **Verdict**: active-content risk (eval/code/directive execution, file read/write, SSRF, denial of service) and evidence pointer.

## 4. Step 2: active-content audit questions

Ask these for every external tool or parser:

1. **Is content code or data?** Does the file contain a script, macro, template, expression, command language, plugin descriptor, external reference or configuration directive? Which language/feature is the payload written in?
2. **Are dangerous modes active by default?** A convenience option can turn a metadata tool into an evaluator: `-tagsFromFile` activating `Struct`/`ValueConv`, a filter parameter, `-dSAFER` omitted, shell-escape enabled, auto-execute macros enabled, protocol allowlist missing.
3. **What is the sandbox posture and version?** A flag is not a proof: check its default, product configuration, and upstream security history (sandbox bypasses, delegate escapes, parser CVEs). Fail-open defaults are findings.
4. **Where does the content enter?** File bytes, metadata, headers, filenames, archive paths/symlinks, URLs, HTML/SVG/PDF objects, config snippets. Constant argv is irrelevant if the content itself is interpreted.
5. **Transitive chain**: does tool A invoke tool B or a delegate? Does the chain preserve the attacker content? Does a temp file, symlink, archive extraction or preview step change trust?
6. **Version provenance**: compare the version actually shipped (image/Omnibus/chart/package) with upstream fixed versions and advisories. Repo manifests can be clean while the bundled runtime binary is vulnerable.
7. **What is the observable security impact?** Arbitrary code execution as the service user, file read/write, SSRF, template/expression injection, or parser crash/DoS only. Match the program threat model and scope before writing a finding; a Critical/High third-party RCE remains in scope even when lower-severity privacy/DoS classes in the same subsystem are excluded.

## 5. Step 3: known families and what to look for

| Family | Active-content surface / historical traps |
| --- | --- |
| ExifTool / metadata extractors | `Struct` + `ValueConv` Perl `eval` via JSON in EXIF tags; `-tagsFromFile @`; script/plugin options. |
| PostScript / Ghostscript | Turing-complete PostScript, `%pipe%`, devices, file operators; repeated `-dSAFER` bypasses; PDF-to-image delegates. |
| PDF stacks (poppler, mupdf, pdfium, pdf.js) | JavaScript, OpenAction/Launch/URI actions, embedded files, forms; parser memory corruption in native libraries. |
| ImageMagick / GraphicsMagick / libvips | `delegates.xml`, `policy.xml`, MVG, `label:@`, pseudo-protocols, SVG/MSL, external coders. |
| ffmpeg / media probes | Protocol whitelist (`concat:`, `http:`, `rtmp:`, `subfile:`), demuxer bugs, external references, SSRF/file read. |
| Office / LibreOffice | Macros, formulas, external links, filters; headless conversion of untrusted documents. |
| TeX / groff / Pandoc / AsciiDoc | Shell escape, `\write18`, `.so`, Lua filters, include/read primitives, URL filters. |
| Archives / compressors | Path traversal, symlinks, hardlinks, nested/extraction bombs, filter options, external helpers invoked by wrappers. |
| XML / SVG / HTML renderers | XXE, XSLT extensions, external images/fonts/scripts, SSRF, local file references. |
| Config/format loaders | YAML/JSON unsafe load with object constructors, expression languages, plugin autoload, environment interpolation. |

## 6. Step 4: verification and evidence

- Confirm the exact shipped version and flags; record the version/commit and the product source (image, Omnibus, chart, package).
- For a positive, use a minimal test payload in a disposable environment; do not run attacker code on the host or shared infrastructure. Use official packages/images only and follow the repro playbook.
- For a negative, record the protective flag/policy, version and why it blocks the payload (or why the path is not reachable).
- Apply the threat-model pre-check and dedup: if a public CVE already covers the issue, write a post-mortem or watch note, never a submission.
- Do not rely on "the command is constant" or "the file is only passed on stdin" as proof of safety: test the content in the actual interpreter mode.

## 7. Step 5: outputs

- Add the inventory and hypotheses to the audit note and coverage map (`coverage-add`), including the external binaries/libraries swept.
- For an exploitable issue, create a claim/finding with the exact mechanism, version provenance, required flags/defaults and impact; use appropriate CWE (CWE-95 eval injection, CWE-94 code injection, CWE-78 OS command injection, CWE-611/XXE, etc.).
- If a runtime dependency is missing from the audit coverage, create a process action: add it to the target's runtime inventory, watch the upstream security feed and the product's bundled-dependency advisories.
