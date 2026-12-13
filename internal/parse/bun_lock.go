package parse

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/cyberdetails/cdgate/internal/model"
)

// --- bun.lock (bun 1.2+, JSONC) ---
//
// Trivy v0.76.2 reads bun.lock with its JSONC filter (pkg/x/json/jsonc.go)
// and Go 1.27's encoding/json/v2. cdgate must build with Go 1.22, so the
// v2 rules that decide whether a file is read are written out here and were
// measured against the trivy binary: names match case-sensitively, a
// duplicate name in any object, invalid UTF-8, a lone surrogate escape,
// trailing data or nesting deeper than 10000 fails the file; a number read
// into `any` must fit a float64, lockfileVersion must be an int64 literal.
//
// Deliberate differences from Trivy (its output is wrong here, measured with
// real bun 1.4 lockfiles): the name and version come from the package's own
// identifier ("debug@2.6.9"), not from its key, so nested copies
// ("express/debug") and aliases ("my-lodash" -> lodash) are the real
// packages; workspace members and file/link/git/tarball packages are the
// user's own or not from the registry: counted, not sent. Without dev
// dependencies a package is kept when Trivy keeps it or when bun's own key
// resolution reaches it from a workspace's production dependencies, so the
// result is never smaller than Trivy's.

const bunMaxDepth = 10000

// jsoncToRFC8259 is Trivy's ToRFC8259: comments become spaces (newlines,
// tabs and CRs kept) and commas before a closing bracket are blanked.
func jsoncToRFC8259(src []byte) []byte {
	dst := make([]byte, len(src))
	copy(dst, src)
	const (
		normal = iota
		str
		line
		block
	)
	state, escaped, last, pos := normal, false, byte(0), 0
	keep := func(c byte) bool { return c == '\n' || c == '\t' || c == '\r' }
	for i := 0; i < len(src); i++ {
		b := src[i]
		switch state {
		case str:
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				state = normal
			}
		case line:
			if b == '\n' {
				state = normal
			} else if !keep(b) {
				dst[pos] = ' '
			}
		case block:
			if last == '*' && b == '/' {
				state = normal
				dst[pos] = ' '
			} else if !keep(b) {
				dst[pos] = ' '
			}
		default:
			switch b {
			case '"':
				state = str
			case '/':
				if i+1 >= len(src) {
					return dst // a lone '/' at the end stays, and fails the decode
				}
				if next := src[i+1]; next == '/' || next == '*' {
					if next == '/' {
						state = line
					} else {
						state = block
					}
					dst[pos], dst[pos+1] = ' ', ' '
					last = next
					pos += 2
					i++
					continue
				}
			case ']', '}':
				for j := pos - 1; j >= 0; j-- {
					c := dst[j]
					if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
						continue
					}
					if c != ',' {
						break
					}
					dst[j] = ' '
				}
			}
		}
		last = b
		pos++
	}
	return dst
}

// jv is a decoded JSON value. Objects keep member order; numbers keep their text.
type jv struct {
	kind byte // 'o' object, 'a' array, 's' string, 'n' number, 'b' bool, 'z' null
	str  string
	keys []string
	vals []*jv
	arr  []*jv
}

func (v *jv) get(name string) *jv {
	for i, k := range v.keys {
		if k == name {
			return v.vals[i]
		}
	}
	return nil
}

type jsonReader struct {
	b     []byte
	i     int
	depth int
}

var errJSON = errors.New("invalid JSON")

// decodeStrictJSON follows encoding/json/v2's defaults for well-formedness.
func decodeStrictJSON(b []byte) (*jv, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("invalid UTF-8")
	}
	r := &jsonReader{b: b}
	r.space()
	v, err := r.value()
	if err != nil {
		return nil, err
	}
	r.space()
	if r.i != len(b) {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

func (r *jsonReader) space() {
	for r.i < len(r.b) {
		switch r.b[r.i] {
		case ' ', '\t', '\n', '\r':
			r.i++
		default:
			return
		}
	}
}

func (r *jsonReader) value() (*jv, error) {
	if r.i >= len(r.b) {
		return nil, errJSON
	}
	switch c := r.b[r.i]; {
	case c == '{' || c == '[':
		r.depth++
		if r.depth > bunMaxDepth {
			return nil, errors.New("nesting too deep")
		}
		r.i++
		v := &jv{kind: 'o'}
		if c == '[' {
			v.kind = 'a'
		}
		end := byte('}')
		if c == '[' {
			end = ']'
		}
		r.space()
		if r.i < len(r.b) && r.b[r.i] == end {
			r.i++
			r.depth--
			return v, nil
		}
		seen := map[string]bool{}
		for {
			r.space()
			if c == '{' {
				if r.i >= len(r.b) || r.b[r.i] != '"' {
					return nil, errJSON
				}
				k, err := r.string()
				if err != nil {
					return nil, err
				}
				if seen[k] {
					return nil, fmt.Errorf("duplicate name %q", k)
				}
				seen[k] = true
				r.space()
				if r.i >= len(r.b) || r.b[r.i] != ':' {
					return nil, errJSON
				}
				r.i++
				r.space()
				x, err := r.value()
				if err != nil {
					return nil, err
				}
				v.keys, v.vals = append(v.keys, k), append(v.vals, x)
			} else {
				x, err := r.value()
				if err != nil {
					return nil, err
				}
				v.arr = append(v.arr, x)
			}
			r.space()
			if r.i >= len(r.b) {
				return nil, errJSON
			}
			if r.b[r.i] == ',' {
				r.i++
				continue
			}
			if r.b[r.i] != end {
				return nil, errJSON
			}
			r.i++
			r.depth--
			return v, nil
		}
	case c == '"':
		s, err := r.string()
		return &jv{kind: 's', str: s}, err
	case c == '-' || (c >= '0' && c <= '9'):
		start := r.i
		if r.b[r.i] == '-' {
			r.i++
		}
		if r.i < len(r.b) && r.b[r.i] == '0' {
			r.i++
		} else if !r.digits() {
			return nil, errJSON
		}
		if r.i < len(r.b) && r.b[r.i] == '.' {
			r.i++
			if !r.digits() {
				return nil, errJSON
			}
		}
		if r.i < len(r.b) && (r.b[r.i] == 'e' || r.b[r.i] == 'E') {
			r.i++
			if r.i < len(r.b) && (r.b[r.i] == '+' || r.b[r.i] == '-') {
				r.i++
			}
			if !r.digits() {
				return nil, errJSON
			}
		}
		return &jv{kind: 'n', str: string(r.b[start:r.i])}, nil
	default:
		for _, lit := range []struct {
			s    string
			kind byte
		}{{"true", 'b'}, {"false", 'b'}, {"null", 'z'}} {
			if strings.HasPrefix(string(r.b[r.i:min(len(r.b), r.i+5)]), lit.s) {
				r.i += len(lit.s)
				return &jv{kind: lit.kind, str: lit.s}, nil
			}
		}
		return nil, errJSON
	}
}

func (r *jsonReader) digits() bool {
	start := r.i
	for r.i < len(r.b) && r.b[r.i] >= '0' && r.b[r.i] <= '9' {
		r.i++
	}
	return r.i > start
}

func (r *jsonReader) string() (string, error) {
	r.i++ // opening quote
	var sb strings.Builder
	for r.i < len(r.b) {
		c := r.b[r.i]
		switch {
		case c == '"':
			r.i++
			return sb.String(), nil
		case c < 0x20:
			return "", errors.New("control character in a string")
		case c == '\\':
			if r.i+1 >= len(r.b) {
				return "", errJSON
			}
			e := r.b[r.i+1]
			r.i += 2
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				u, ok := r.hex4()
				if !ok {
					return "", errJSON
				}
				if utf16.IsSurrogate(u) {
					if u >= 0xdc00 || r.i+1 >= len(r.b) || r.b[r.i] != '\\' || r.b[r.i+1] != 'u' {
						return "", errors.New("lone surrogate escape")
					}
					r.i += 2
					lo, ok := r.hex4()
					if !ok {
						return "", errJSON
					}
					u = utf16.DecodeRune(u, lo)
					if u == utf8.RuneError {
						return "", errors.New("lone surrogate escape")
					}
				}
				sb.WriteRune(u)
			default:
				return "", errJSON
			}
		default:
			sb.WriteByte(c)
			r.i++
		}
	}
	return "", errJSON
}

func (r *jsonReader) hex4() (rune, bool) {
	if r.i+4 > len(r.b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(r.b[r.i:r.i+4]), 16, 32)
	if err != nil || strings.ContainsAny(string(r.b[r.i:r.i+4]), "+-") {
		return 0, false
	}
	r.i += 4
	return rune(n), true
}

// bunAny checks a value decoded into `any`: every number must fit a float64.
func bunAny(v *jv) error {
	stack := []*jv{v}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x.kind {
		case 'n':
			f, err := strconv.ParseFloat(x.str, 64)
			if err != nil || math.IsInf(f, 0) {
				return fmt.Errorf("number %s does not fit a float64", x.str)
			}
		case 'o':
			stack = append(stack, x.vals...)
		case 'a':
			stack = append(stack, x.arr...)
		}
	}
	return nil
}

// bunStringMap is map[string]string: an object (or null) of strings (or nulls).
func bunStringMap(v *jv) ([]string, error) {
	if v == nil || v.kind == 'z' {
		return nil, nil
	}
	if v.kind != 'o' {
		return nil, errors.New("expected an object")
	}
	for _, x := range v.vals {
		if x.kind != 's' && x.kind != 'z' {
			return nil, errors.New("expected a string")
		}
	}
	return v.keys, nil
}

type bunPkg struct {
	ident string
	meta  *jv // object or nil
}

type bunWorkspace struct {
	name string
	prod []string // dependencies, optionalDependencies, peerDependencies
}

func readBunLock(r io.Reader) (map[string]bunPkg, map[string]bunWorkspace, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	doc, err := decodeStrictJSON(jsoncToRFC8259(data))
	if err != nil {
		return nil, nil, err
	}
	pkgs := map[string]bunPkg{}
	wss := map[string]bunWorkspace{}
	if doc.kind == 'z' {
		return pkgs, wss, nil
	}
	if doc.kind != 'o' {
		return nil, nil, errors.New("not a JSON object")
	}
	if v := doc.get("lockfileVersion"); v != nil && v.kind != 'z' {
		if v.kind != 'n' {
			return nil, nil, errors.New("lockfileVersion: not a number")
		}
		if _, err := strconv.ParseInt(v.str, 10, 64); err != nil {
			return nil, nil, errors.New("lockfileVersion: not an int")
		}
	}
	if v := doc.get("workspaces"); v != nil && v.kind != 'z' {
		if v.kind != 'o' {
			return nil, nil, errors.New("workspaces: not an object")
		}
		for i, key := range v.keys {
			w := v.vals[i]
			var ws bunWorkspace
			if w.kind != 'z' {
				if w.kind != 'o' {
					return nil, nil, errors.New("workspace: not an object")
				}
				for _, f := range []string{"name", "version"} {
					if x := w.get(f); x != nil && x.kind != 's' && x.kind != 'z' {
						return nil, nil, fmt.Errorf("workspace %s: not a string", f)
					}
				}
				if x := w.get("name"); x != nil {
					ws.name = x.str
				}
				for _, f := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
					names, err := bunStringMap(w.get(f))
					if err != nil {
						return nil, nil, fmt.Errorf("workspace %s: %w", f, err)
					}
					if f != "devDependencies" {
						ws.prod = append(ws.prod, names...)
					}
				}
			}
			wss[key] = ws
		}
	}
	if v := doc.get("packages"); v != nil && v.kind != 'z' {
		if v.kind != 'o' {
			return nil, nil, errors.New("packages: not an object")
		}
		for i, key := range v.keys {
			raw := v.vals[i]
			if raw.kind != 'a' || len(raw.arr) == 0 { // Trivy's ParsedPackage: an array, at least the identifier
				return nil, nil, fmt.Errorf("package %q: expected [identifier, ...]", key)
			}
			p := bunPkg{}
			switch id := raw.arr[0]; id.kind {
			case 's':
				p.ident = id.str
			case 'z':
			default:
				return nil, nil, fmt.Errorf("package %q: identifier is not a string", key)
			}
			if len(raw.arr) > 1 {
				meta := raw.arr[1]
				if len(raw.arr) > 3 {
					meta = raw.arr[2]
				}
				switch meta.kind {
				case 'o':
					if err := bunAny(meta); err != nil {
						return nil, nil, err
					}
					p.meta = meta
				case 'z':
				default:
					return nil, nil, fmt.Errorf("package %q: package info is not an object", key)
				}
			}
			pkgs[key] = p
		}
	}
	return pkgs, wss, nil
}

// bunSegments splits a package key into package names: "@babel/core/debug" -> [@babel/core debug].
func bunSegments(key string) []string {
	parts := strings.Split(key, "/")
	var out []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			out = append(out, parts[i]+"/"+parts[i+1])
			i++
			continue
		}
		out = append(out, parts[i])
	}
	return out
}

// bunResolve finds the key bun installed `dep` at for a package at `from`:
// the nearest enclosing copy, as in node_modules.
func bunResolve(pkgs map[string]bunPkg, from []string, dep string) (string, bool) {
	for i := len(from); i >= 0; i-- {
		k := strings.Join(append(append([]string{}, from[:i]...), dep), "/")
		if _, ok := pkgs[k]; ok {
			return k, true
		}
	}
	return "", false
}

func bunMetaNames(meta *jv, fields ...string) []string {
	var out []string
	if meta == nil {
		return nil
	}
	for _, f := range fields {
		if m := meta.get(f); m != nil && m.kind == 'o' {
			out = append(out, m.keys...)
		}
	}
	return out
}

// bunProd: the keys installed for production.
func bunProd(pkgs map[string]bunPkg, wss map[string]bunWorkspace) map[string]bool {
	prod := map[string]bool{}
	var stack []string
	mark := func(k string) {
		if !prod[k] {
			prod[k] = true
			stack = append(stack, k)
		}
	}
	// bun's own resolution, from each workspace's production dependencies.
	for _, ws := range wss {
		var from []string
		if _, ok := pkgs[ws.name]; ok && ws.name != "" {
			from = bunSegments(ws.name)
		}
		for _, d := range ws.prod {
			if k, ok := bunResolve(pkgs, from, d); ok {
				mark(k)
			}
		}
	}
	for len(stack) > 0 {
		k := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, d := range bunMetaNames(pkgs[k].meta, "dependencies", "optionalDependencies", "peerDependencies") {
			if r, ok := bunResolve(pkgs, bunSegments(k), d); ok {
				mark(r)
			}
		}
	}
	// Trivy's walk: direct production names, then `dependencies` by plain key.
	direct := map[string]bool{}
	for _, ws := range wss {
		for _, d := range ws.prod {
			direct[d] = true
		}
	}
	seen := map[string]bool{}
	var walk func(k string)
	walk = func(k string) {
		if seen[k] {
			return
		}
		seen[k] = true
		if _, ok := pkgs[k]; ok {
			prod[k] = true
		}
		for _, d := range bunMetaNames(pkgs[k].meta, "dependencies") {
			walk(d)
		}
	}
	for k := range pkgs {
		if _, isWS := wss[k]; direct[k] && !isWS {
			walk(k)
		}
	}
	return prod
}

func parseBunLock(r io.Reader, opt Options) ([]model.Package, error) {
	pkgs, wss, err := readBunLock(r)
	if err != nil {
		return nil, fmt.Errorf("bun.lock: %w", err)
	}
	var prod map[string]bool
	if !opt.IncludeDev {
		prod = bunProd(pkgs, wss)
	}
	keys := make([]string, 0, len(pkgs))
	for k := range pkgs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := map[[2]string]bool{}
	var out []model.Package
	for _, k := range keys {
		at := strings.LastIndex(pkgs[k].ident, "@")
		if at <= 0 {
			continue // no "name@version"
		}
		name, version := pkgs[k].ident[:at], pkgs[k].ident[at+1:]
		if _, isWS := wss[k]; isWS || version == "" || strings.ContainsAny(version, ":/#") {
			countLocal(opt) // a workspace member, or a file/link/git/tarball package
			continue
		}
		if prod != nil && !prod[k] {
			continue
		}
		p, ok := pkg(name, version, false)
		if !ok || seen[[2]string{p.Name, p.Version}] {
			continue
		}
		seen[[2]string{p.Name, p.Version}] = true
		out = append(out, p)
	}
	return out, nil
}
