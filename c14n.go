package saml2

import (
	"slices"
	"strings"
)

// C14NMode identifies a W3C Exclusive XML Canonicalization 1.0 algorithm mode.
type C14NMode int

const (
	// C14NModeExclusive is http://www.w3.org/2001/10/xml-exc-c14n# (comments omitted).
	C14NModeExclusive C14NMode = iota + 1
	// C14NModeExclusiveWithComments is http://www.w3.org/2001/10/xml-exc-c14n#WithComments (comments preserved).
	C14NModeExclusiveWithComments
)

// ParseC14NMode parses a W3C Exclusive C14N algorithm URI, rejecting inclusive C14N and unknown URIs.
func ParseC14NMode(uri string) (C14NMode, error) {
	switch uri {
	case C14NExclusive:
		return C14NModeExclusive, nil
	case C14NExclusiveWithComments:
		return C14NModeExclusiveWithComments, nil
	default:
		return 0, newErrorf(ErrUnsupportedAlgorithm, "%q", uri)
	}
}

// URI returns the W3C algorithm URI for m.
func (m C14NMode) URI() string {
	switch m {
	case C14NModeExclusive:
		return C14NExclusive
	case C14NModeExclusiveWithComments:
		return C14NExclusiveWithComments
	default:
		return ""
	}
}

// ParsePrefixList splits an InclusiveNamespaces/@PrefixList attribute value into prefix tokens.
func ParsePrefixList(raw string) []string {
	var out []string
	start := -1
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		ws := b == ' ' || b == '\t' || b == '\r' || b == '\n'
		if ws {
			if start >= 0 {
				out = append(out, raw[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, raw[start:])
	}
	return out
}

// CanonicalizeXML parses raw with ParseStrictXMLDefault and canonicalizes its root element
// using W3C Exclusive XML Canonicalization 1.0.
//
// PHP equivalent: DOMNode::C14N(true, $withComments, null, $inclusivePrefixes).
func CanonicalizeXML(raw string, mode C14NMode, inclusivePrefixes []string) (string, error) {
	doc, err := ParseStrictXMLDefault(raw)
	if err != nil {
		return "", err
	}
	out, err := CanonicalizeNode(doc.Root, mode, inclusivePrefixes, nil)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// CanonicalizeElementByID parses raw with ParseStrictXMLDefault and canonicalizes the unique
// element whose unprefixed ID attribute equals id.
func CanonicalizeElementByID(raw, id string, mode C14NMode, inclusivePrefixes []string) (string, error) {
	doc, err := ParseStrictXMLDefault(raw)
	if err != nil {
		return "", err
	}
	var target *XMLNode
	doc.Root.WalkElements(func(n *XMLNode) bool {
		if v, ok := n.Attr("ID"); ok && v == id {
			target = n
			return false
		}
		return true
	})
	if target == nil {
		return "", newErrorf(ErrCanonicalization, "no element found with ID %q", id)
	}
	out, err := CanonicalizeNode(target, mode, inclusivePrefixes, nil)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// CanonicalizeNode canonicalizes a parsed XML element node using W3C Exclusive XML
// Canonicalization 1.0 (xml-exc-c14n# and xml-exc-c14n#WithComments).
//
// - inclusivePrefixes is the InclusiveNamespaces/@PrefixList list ("#default" denotes the default namespace).
// - excludedNodeIDs lists node IDs whose subtrees are omitted (used by the enveloped-signature transform).
// - Enforces Canonical XML 1.0 §2.1 (relative namespace URIs fail canonicalization; empty URI allowed only for xmlns="").
// - Bounds depth to MaxXMLDepth, PrefixList to MaxPrefixListEntries, and output to max(MinC14NOutputBudget, 4*len(raw)).
func CanonicalizeNode(node *XMLNode, mode C14NMode, inclusivePrefixes []string, excludedNodeIDs []int) ([]byte, error) {
	if node == nil || node.Kind != XMLNodeElement {
		return nil, newError(ErrCanonicalization, "Exclusive C14N target node must be an XML element")
	}
	if mode != C14NModeExclusive && mode != C14NModeExclusiveWithComments {
		return nil, newError(ErrCanonicalization, "invalid C14N mode")
	}
	if len(inclusivePrefixes) > MaxPrefixListEntries {
		return nil, newErrorf(ErrCanonicalization, "InclusiveNamespaces PrefixList has more than %d entries", MaxPrefixListEntries)
	}

	// Check every namespace URI currently in scope at node (including inherited ancestor declarations).
	checked := make(map[string]struct{})
	for s := node.scope; s != nil; s = s.parent {
		for prefix, uri := range s.decls {
			if _, done := checked[prefix]; done {
				continue
			}
			checked[prefix] = struct{}{}
			if err := checkC14NNamespaceURI(prefix, uri); err != nil {
				return nil, err
			}
		}
	}

	budget := MinC14NOutputBudget
	if node.doc != nil {
		if quad := len(node.doc.RawInput) * 4; quad > budget {
			budget = quad
		}
	}

	var excluded map[int]struct{}
	if len(excludedNodeIDs) > 0 {
		excluded = make(map[int]struct{}, len(excludedNodeIDs))
		for _, id := range excludedNodeIDs {
			excluded[id] = struct{}{}
		}
	}

	ctx := c14nRenderCtx{
		mode:              mode,
		inclusivePrefixes: inclusivePrefixes,
		excluded:          excluded,
		budget:            budget,
	}

	var out strings.Builder
	if err := renderC14NElement(node, &ctx, nil, 1, &out); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

type c14nScope struct {
	parent   *c14nScope
	rendered map[string]string
}

func (s *c14nScope) lookup(prefix string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if uri, ok := cur.rendered[prefix]; ok {
			return uri, true
		}
	}
	return "", false
}

type c14nRenderCtx struct {
	mode              C14NMode
	inclusivePrefixes []string
	excluded          map[int]struct{}
	budget            int
}

func renderC14NElement(node *XMLNode, ctx *c14nRenderCtx, parentScope *c14nScope, depth int, out *strings.Builder) error {
	if _, skip := ctx.excluded[node.ID]; skip {
		return nil
	}
	if depth > MaxXMLDepth {
		return newErrorf(ErrXMLLimitExceeded, "canonicalization nesting exceeds %d levels", MaxXMLDepth)
	}

	// Validate all namespace declarations written on this element itself (O(len(NSDecls))).
	for _, decl := range node.NSDecls {
		if decl.Prefix == "xml" {
			continue
		}
		if err := checkC14NNamespaceURI(decl.Prefix, decl.URI); err != nil {
			return err
		}
	}

	// 1. Collect visibly utilized prefixes (W3C Exclusive C14N §3).
	utilizedSet := make(map[string]struct{}, len(node.Attrs)+len(ctx.inclusivePrefixes)+2)
	if node.Prefix != "xml" {
		utilizedSet[node.Prefix] = struct{}{}
	}
	for _, a := range node.Attrs {
		if a.Prefix != "" && a.Prefix != "xml" {
			utilizedSet[a.Prefix] = struct{}{}
		}
	}
	for _, inc := range ctx.inclusivePrefixes {
		switch inc {
		case "#default":
			utilizedSet[""] = struct{}{}
		case "", "xml", "xmlns":
		default:
			utilizedSet[inc] = struct{}{}
		}
	}

	utilized := make([]string, 0, len(utilizedSet))
	for p := range utilizedSet {
		utilized = append(utilized, p)
	}
	slices.Sort(utilized)

	// 2. Determine namespace declarations to render relative to the nearest output ancestor.
	scope := &c14nScope{parent: parentScope}
	type nsPair struct {
		prefix string
		uri    string
	}
	var toRender []nsPair
	for _, prefix := range utilized {
		if prefix == "" {
			curURI, _ := node.LookupNamespaceURI("")
			prevURI := ""
			if parentScope != nil {
				if u, ok := parentScope.lookup(""); ok {
					prevURI = u
				}
			}
			if curURI != prevURI {
				if scope.rendered == nil {
					scope.rendered = make(map[string]string, len(utilized))
				}
				scope.rendered[""] = curURI
				toRender = append(toRender, nsPair{prefix: "", uri: curURI})
			}
		} else {
			curURI, ok := node.LookupNamespaceURI(prefix)
			if !ok || curURI == "" {
				continue
			}
			prevURI, hadPrev := "", false
			if parentScope != nil {
				prevURI, hadPrev = parentScope.lookup(prefix)
			}
			if !hadPrev || prevURI != curURI {
				if scope.rendered == nil {
					scope.rendered = make(map[string]string, len(utilized))
				}
				scope.rendered[prefix] = curURI
				toRender = append(toRender, nsPair{prefix: prefix, uri: curURI})
			}
		}
	}

	// 3. Sort non-namespace attributes by (Namespace, Local) where absent namespace is "".
	attrs := make([]XMLAttr, len(node.Attrs))
	copy(attrs, node.Attrs)
	slices.SortFunc(attrs, func(a, b XMLAttr) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Local, b.Local)
	})

	// 4. Emit opening tag, sorted namespace bindings, sorted attributes, children, expanded end tag.
	qname := node.QName()
	out.WriteByte('<')
	out.WriteString(qname)

	for _, ns := range toRender {
		if out.Len()+len(ns.prefix)+len(ns.uri)+10 > ctx.budget {
			return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
		}
		if ns.prefix == "" {
			out.WriteString(` xmlns="`)
		} else {
			out.WriteString(` xmlns:`)
			out.WriteString(ns.prefix)
			out.WriteString(`="`)
		}
		writeC14NAttrValue(out, ns.uri)
		out.WriteByte('"')
		if out.Len() > ctx.budget {
			return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
		}
	}

	for _, a := range attrs {
		if out.Len()+len(a.Prefix)+len(a.Local)+len(a.Value)+5 > ctx.budget {
			return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
		}
		out.WriteByte(' ')
		out.WriteString(a.QName())
		out.WriteString(`="`)
		writeC14NAttrValue(out, a.Value)
		out.WriteByte('"')
		if out.Len() > ctx.budget {
			return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
		}
	}

	out.WriteByte('>')
	if out.Len() > ctx.budget {
		return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
	}

	childScope := parentScope
	if scope.rendered != nil {
		childScope = scope
	}

	for _, child := range node.Children {
		if _, skip := ctx.excluded[child.ID]; skip {
			continue
		}
		switch child.Kind {
		case XMLNodeElement:
			if err := renderC14NElement(child, ctx, childScope, depth+1, out); err != nil {
				return err
			}
		case XMLNodeText:
			if out.Len()+len(child.Text) > ctx.budget {
				return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
			}
			writeC14NText(out, child.Text)
			if out.Len() > ctx.budget {
				return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
			}
		case XMLNodeComment:
			if ctx.mode == C14NModeExclusiveWithComments {
				if out.Len()+len(child.Text)+7 > ctx.budget {
					return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
				}
				out.WriteString("<!--")
				writeC14NComment(out, child.Text)
				out.WriteString("-->")
				if out.Len() > ctx.budget {
					return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
				}
			}
		}
	}

	out.WriteString("</")
	out.WriteString(qname)
	out.WriteByte('>')
	if out.Len() > ctx.budget {
		return newErrorf(ErrXMLLimitExceeded, "canonical output exceeds %d bytes", ctx.budget)
	}
	return nil
}

func checkC14NNamespaceURI(prefix, uri string) error {
	if uri == "" {
		if prefix == "" {
			return nil
		}
		return newErrorf(ErrCanonicalization, "empty namespace URI for prefix %q", prefix)
	}
	if !isAbsoluteURI(uri) {
		label := prefix
		if label == "" {
			label = "#default"
		}
		return newErrorf(ErrCanonicalization, "relative namespace URI %q for prefix %q (Canonical XML 1.0 §2.1)", uri, label)
	}
	return nil
}

// isAbsoluteURI returns true when uri starts with an RFC 3986 scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":".
func isAbsoluteURI(uri string) bool {
	colon := strings.IndexByte(uri, ':')
	if colon <= 0 {
		return false
	}
	first := uri[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
		return false
	}
	for i := 1; i < colon; i++ {
		c := uri[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func writeC14NAttrValue(out *strings.Builder, val string) {
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '&':
			out.WriteString("&amp;")
		case '<':
			out.WriteString("&lt;")
		case '"':
			out.WriteString("&quot;")
		case '\t':
			out.WriteString("&#x9;")
		case '\n':
			out.WriteString("&#xA;")
		case '\r':
			out.WriteString("&#xD;")
		default:
			out.WriteByte(val[i])
		}
	}
}

func writeC14NText(out *strings.Builder, text string) {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '&':
			out.WriteString("&amp;")
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '\r':
			out.WriteString("&#xD;")
		default:
			out.WriteByte(text[i])
		}
	}
}

func writeC14NComment(out *strings.Builder, comment string) {
	for i := 0; i < len(comment); i++ {
		if comment[i] == '\r' {
			out.WriteString("&#xD;")
		} else {
			out.WriteByte(comment[i])
		}
	}
}
