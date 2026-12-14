package saml2

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode/utf8"
)

// XMLNodeKind classifies a node inside an XMLDocument.
type XMLNodeKind int

const (
	// XMLNodeElement is an XML element node.
	XMLNodeElement XMLNodeKind = iota + 1
	// XMLNodeText is a character data (or expanded CDATA) text node.
	XMLNodeText
	// XMLNodeComment is an XML comment node.
	XMLNodeComment
)

// XMLAttr represents a non-namespace XML attribute on an element.
type XMLAttr struct {
	// Prefix is the raw namespace prefix written in the source XML, or "" if unprefixed.
	Prefix string
	// Local is the attribute's local name.
	Local string
	// Namespace is the resolved namespace URI, or "" if unprefixed.
	Namespace string
	// Value is the decoded attribute value.
	Value string
}

// QName returns the raw qualified attribute name (`prefix:local` or `local`).
func (a XMLAttr) QName() string {
	if a.Prefix == "" {
		return a.Local
	}
	return a.Prefix + ":" + a.Local
}

// XMLNamespaceDecl represents an explicit `xmlns` or `xmlns:prefix` declaration on an element.
type XMLNamespaceDecl struct {
	// Prefix is "" for the default namespace (`xmlns="..."`), or the declared prefix.
	Prefix string
	// URI is the declared namespace URI (may be "" only for default namespace undeclaration).
	URI string
}

type nsFrame struct {
	parent *nsFrame
	decls  map[string]string
}

func (s *nsFrame) lookup(prefix string) (string, bool) {
	if prefix == "xml" {
		return NSXML, true
	}
	for cur := s; cur != nil; cur = cur.parent {
		if uri, ok := cur.decls[prefix]; ok {
			return uri, true
		}
	}
	return "", false
}

// XMLNode is a node in a strictly parsed XMLDocument.
type XMLNode struct {
	// ID is a unique dense node identifier within the document.
	ID int
	// Kind identifies whether this node is an element, text, or comment.
	Kind XMLNodeKind
	// Prefix is the raw prefix written on an element ("" if unprefixed).
	Prefix string
	// Local is the local name of an element.
	Local string
	// Namespace is the resolved namespace URI of an element ("" if no namespace).
	Namespace string
	// Text holds character data for XMLNodeText or comment body for XMLNodeComment.
	Text string
	// Attrs holds non-namespace attributes in document order.
	Attrs []XMLAttr
	// NSDecls holds namespace declarations written directly on this element.
	NSDecls []XMLNamespaceDecl
	// Children holds direct child nodes in document order.
	Children []*XMLNode
	// Parent points to the enclosing element, or nil for the root element.
	Parent *XMLNode
	// StartOffset is the approximate byte offset of the element's start tag in the raw input.
	StartOffset int
	// EndOffset is the byte offset just past the element's closing tag (or `/>`) in the raw input.
	EndOffset int

	doc   *XMLDocument
	scope *nsFrame
}

// QName returns the raw qualified tag name (`prefix:local` or `local`).
func (n *XMLNode) QName() string {
	if n.Prefix == "" {
		return n.Local
	}
	return n.Prefix + ":" + n.Local
}

// LookupNamespaceURI resolves prefix (or "" for the default namespace) in n's in-scope declarations.
func (n *XMLNode) LookupNamespaceURI(prefix string) (string, bool) {
	if n == nil {
		return "", false
	}
	return n.scope.lookup(prefix)
}

// Attr returns the value of the first unprefixed attribute with local name name, and whether it existed.
func (n *XMLNode) Attr(name string) (string, bool) {
	if n == nil {
		return "", false
	}
	for _, a := range n.Attrs {
		if a.Namespace == "" && a.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

// AttrValue returns the value of the unprefixed attribute name, or "" if absent.
func (n *XMLNode) AttrValue(name string) string {
	v, _ := n.Attr(name)
	return v
}

// DirectChildren returns direct child elements matching (namespace, localName).
func (n *XMLNode) DirectChildren(namespace, localName string) []*XMLNode {
	if n == nil {
		return nil
	}
	var out []*XMLNode
	for _, child := range n.Children {
		if child.Kind == XMLNodeElement && child.Namespace == namespace && child.Local == localName {
			out = append(out, child)
		}
	}
	return out
}

// ElementChildren returns all direct child elements in document order.
func (n *XMLNode) ElementChildren() []*XMLNode {
	if n == nil {
		return nil
	}
	var out []*XMLNode
	for _, child := range n.Children {
		if child.Kind == XMLNodeElement {
			out = append(out, child)
		}
	}
	return out
}

// WalkElements invokes fn on n and every descendant element in pre-order until fn returns false.
func (n *XMLNode) WalkElements(fn func(*XMLNode) bool) {
	if n == nil || n.Kind != XMLNodeElement {
		return
	}
	stack := []*XMLNode{n}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !fn(cur) {
			return
		}
		for i := len(cur.Children) - 1; i >= 0; i-- {
			if cur.Children[i].Kind == XMLNodeElement {
				stack = append(stack, cur.Children[i])
			}
		}
	}
}

// XMLDocument is an immutable strictly parsed XML document.
// Formatting, logging, and JSON marshaling redact RawInput.
type XMLDocument struct {
	// Root is the single root XML element.
	Root *XMLNode
	// RawInput is the original XML string passed to ParseStrictXML.
	RawInput string
	// NodeCount is the total number of parsed nodes.
	NodeCount int
}

// String returns a redacted representation of d (omitting RawInput).
func (d XMLDocument) String() string {
	rootName := ""
	if d.Root != nil {
		rootName = d.Root.QName()
	}
	return fmt.Sprintf("saml2.XMLDocument{Root:%q, RawLen:%d, NodeCount:%d}", rootName, len(d.RawInput), d.NodeCount)
}

// GoString returns a redacted Go-syntax representation of d.
func (d XMLDocument) GoString() string { return d.String() }

// Format writes the redacted representation for every fmt verb.
func (d XMLDocument) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, d.String()) }

// LogValue returns a redacted slog value.
func (d XMLDocument) LogValue() slog.Value { return slog.StringValue(d.String()) }

// MarshalJSON encodes only root name and counts, never RawInput.
func (d XMLDocument) MarshalJSON() ([]byte, error) {
	rootName := ""
	if d.Root != nil {
		rootName = d.Root.QName()
	}
	return json.Marshal(struct {
		Root      string `json:"root,omitempty"`
		RawLen    int    `json:"raw_len"`
		NodeCount int    `json:"node_count"`
	}{rootName, len(d.RawInput), d.NodeCount})
}

// ParseStrictXMLDefault parses xml with strict security controls using DefaultMaxPayloadBytes.
//
// PHP equivalent: hardened replacement for OneLogin\Saml2\Utils::loadXML().
func ParseStrictXMLDefault(raw string) (*XMLDocument, error) {
	return ParseStrictXML(raw, DefaultMaxPayloadBytes)
}

// ParseStrictXML parses an XML document with strict security controls:
//   - enforces maxBytes payload cap;
//   - rejects <!DOCTYPE and <!ENTITY in any letter case (ErrDTDForbidden);
//   - rejects element nesting deeper than MaxXMLDepth and namespace inheritance above
//     MaxXMLNamespaceCopies in a lexical pre-scan before building any tree;
//   - caps total tree nodes at DefaultMaxXMLNodes;
//   - rejects non-XML-declaration processing instructions (ErrProcessingInstructionForbidden);
//   - rejects prefixes bound to an empty namespace (`xmlns:p=""`), unbound prefixes,
//     and duplicate attributes;
//   - rejects duplicate ID, Id, id, or xml:id attribute values anywhere in the document (ErrDuplicateID).
//
// PHP equivalent: hardened replacement for OneLogin\Saml2\Utils::loadXML().
func ParseStrictXML(raw string, maxBytes int) (*XMLDocument, error) {
	if len(raw) > maxBytes {
		return nil, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(raw), maxBytes)
	}
	if !utf8.ValidString(raw) {
		return nil, newError(ErrInvalidXML, "input is not valid UTF-8")
	}
	if err := checkRawXMLChars(raw); err != nil {
		return nil, err
	}

	rawBytes, origOffsets := normalizeXML10InputWithMap([]byte(raw))
	mapOffset := func(normPos int) int {
		if origOffsets == nil {
			return normPos
		}
		if normPos < 0 {
			return 0
		}
		if normPos >= len(origOffsets) {
			return len(raw)
		}
		return origOffsets[normPos]
	}
	if containsASCIICaseInsensitive(rawBytes, []byte("<!doctype")) ||
		containsASCIICaseInsensitive(rawBytes, []byte("<!entity")) {
		return nil, newError(ErrDTDForbidden, "")
	}

	if err := prescanStructure(rawBytes); err != nil {
		return nil, err
	}

	doc := &XMLDocument{RawInput: raw}
	dec := xml.NewDecoder(bytes.NewReader(rawBytes))
	dec.Strict = true
	dec.AutoClose = nil
	dec.Entity = nil

	type parseFrame struct {
		node    *XMLNode
		textBuf *strings.Builder
	}
	var (
		stack       []parseFrame
		root        *XMLNode
		seenIDs     = make(map[string]struct{})
		uriToID     = map[string]int{"": 0, NSXML: 1}
		nextURIID   = 2
		seenXMLDecl = false
		seenBefore  = false
		nextID      = 1
	)
	internURI := func(uri string) int {
		if id, ok := uriToID[uri]; ok {
			return id
		}
		id := nextURIID
		nextURIID++
		uriToID[uri] = id
		return id
	}

	addNode := func() (int, error) {
		if doc.NodeCount >= DefaultMaxXMLNodes {
			return 0, newErrorf(ErrXMLLimitExceeded, "XML node count exceeds %d", DefaultMaxXMLNodes)
		}
		doc.NodeCount++
		id := nextID
		nextID++
		return id, nil
	}

	flushText := func(frame *parseFrame) error {
		if frame == nil || frame.textBuf == nil {
			return nil
		}
		text := frame.textBuf.String()
		frame.textBuf = nil
		if text == "" {
			return nil
		}
		id, err := addNode()
		if err != nil {
			return err
		}
		frame.node.Children = append(frame.node.Children, &XMLNode{
			ID:     id,
			Kind:   XMLNodeText,
			Text:   text,
			Parent: frame.node,
			doc:    doc,
		})
		return nil
	}

	for {
		tokStart := int(dec.InputOffset())
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, newError(ErrInvalidXML, err.Error())
		}
		tokEnd := int(dec.InputOffset())

		switch t := tok.(type) {
		case xml.ProcInst:
			// Allow at most one leading <?xml ...?> declaration at the very start of the document.
			if t.Target == "xml" && !seenXMLDecl && !seenBefore && root == nil && len(stack) == 0 {
				if err := validateXMLDecl(raw[:mapOffset(tokStart)], string(t.Inst)); err != nil {
					return nil, err
				}
				seenXMLDecl = true
				continue
			}
			return nil, newError(ErrProcessingInstructionForbidden, "")

		case xml.Directive:
			if containsASCIICaseInsensitive(t, []byte("doctype")) ||
				containsASCIICaseInsensitive(t, []byte("entity")) {
				return nil, newError(ErrDTDForbidden, "")
			}
			return nil, newError(ErrInvalidXML, "XML directives are forbidden")

		case xml.StartElement:
			seenBefore = true
			if root != nil && len(stack) == 0 {
				return nil, newError(ErrInvalidXML, "multiple root elements")
			}
			if len(stack)+1 > MaxXMLDepth {
				return nil, newErrorf(ErrXMLLimitExceeded, "element nesting exceeds %d levels", MaxXMLDepth)
			}

			var parent *XMLNode
			var scope *nsFrame
			if len(stack) > 0 {
				if err := flushText(&stack[len(stack)-1]); err != nil {
					return nil, err
				}
				parent = stack[len(stack)-1].node
				scope = parent.scope
			}

			id, err := addNode()
			if err != nil {
				return nil, err
			}

			// First pass over attributes: extract and validate namespace declarations, checking for duplicate raw names.
			var nsDecls []XMLNamespaceDecl
			var localNS map[string]string
			seenRawAttrs := make(map[string]struct{}, len(t.Attr))
			for _, a := range t.Attr {
				rawAttrName := a.Name.Local
				if a.Name.Space != "" {
					rawAttrName = a.Name.Space + ":" + a.Name.Local
				}
				if _, dup := seenRawAttrs[rawAttrName]; dup {
					return nil, newErrorf(ErrInvalidXML, "duplicate attribute %q", rawAttrName)
				}
				seenRawAttrs[rawAttrName] = struct{}{}

				switch {
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					if a.Value == NSXML || a.Value == NSXMLNS {
						return nil, newErrorf(ErrInvalidXML, "reserved namespace URI %q cannot be bound as default namespace", a.Value)
					}
					nsDecls = append(nsDecls, XMLNamespaceDecl{Prefix: "", URI: a.Value})
					if localNS == nil {
						localNS = make(map[string]string)
					}
					localNS[""] = a.Value

				case a.Name.Space == "xmlns":
					prefix := a.Name.Local
					if prefix == "" || prefix == "xmlns" {
						return nil, newErrorf(ErrInvalidXML, "invalid namespace prefix %q", prefix)
					}
					if prefix == "xml" {
						if a.Value != NSXML {
							return nil, newError(ErrInvalidXML, "prefix xml must be bound to the XML namespace")
						}
					} else {
						if a.Value == "" {
							return nil, newErrorf(ErrInvalidXML, "namespace prefix %q cannot be bound to an empty URI", prefix)
						}
						if a.Value == NSXML || a.Value == NSXMLNS {
							return nil, newErrorf(ErrInvalidXML, "reserved namespace URI %q cannot be bound to prefix %q", a.Value, prefix)
						}
					}
					nsDecls = append(nsDecls, XMLNamespaceDecl{Prefix: prefix, URI: a.Value})
					if localNS == nil {
						localNS = make(map[string]string)
					}
					localNS[prefix] = a.Value
				}
			}
			if localNS != nil {
				scope = &nsFrame{parent: scope, decls: localNS}
			}

			// Resolve element namespace.
			elemPrefix := t.Name.Space
			if elemPrefix == "xmlns" {
				return nil, newError(ErrInvalidXML, "element name cannot use reserved prefix xmlns")
			}
			elemNS := ""
			if elemPrefix != "" {
				uri, ok := scope.lookup(elemPrefix)
				if !ok || uri == "" {
					return nil, newErrorf(ErrInvalidXML, "element prefix %q is unbound or bound to an empty namespace", elemPrefix)
				}
				elemNS = uri
			} else if uri, ok := scope.lookup(""); ok {
				elemNS = uri
			}

			// Second pass over attributes: resolve non-namespace attributes, check expanded duplicates and ID uniqueness.
			type expandedAttrKey struct {
				nsID  int
				local string
			}
			seenExpanded := make(map[expandedAttrKey]struct{}, len(t.Attr))
			var attrs []XMLAttr
			for _, a := range t.Attr {
				if (a.Name.Space == "" && a.Name.Local == "xmlns") || a.Name.Space == "xmlns" {
					continue
				}
				attrNS := ""
				if a.Name.Space != "" {
					uri, ok := scope.lookup(a.Name.Space)
					if !ok || uri == "" {
						return nil, newErrorf(ErrInvalidXML, "attribute prefix %q is unbound or bound to an empty namespace", a.Name.Space)
					}
					attrNS = uri
				}
				ek := expandedAttrKey{nsID: internURI(attrNS), local: a.Name.Local}
				if _, dup := seenExpanded[ek]; dup {
					return nil, newErrorf(ErrInvalidXML, "duplicate expanded attribute {%s}%s", attrNS, a.Name.Local)
				}
				seenExpanded[ek] = struct{}{}

				attr := XMLAttr{
					Prefix:    a.Name.Space,
					Local:     a.Name.Local,
					Namespace: attrNS,
					Value:     a.Value,
				}
				if isIDAttribute(attr) {
					if _, dup := seenIDs[attr.Value]; dup {
						return nil, newErrorf(ErrDuplicateID, "%q", attr.Value)
					}
					seenIDs[attr.Value] = struct{}{}
				}
				attrs = append(attrs, attr)
			}

			// Find exact '<' start of this start tag within [tokStart, tokEnd).
			tagStart := tokStart
			if idx := bytes.IndexByte(rawBytes[tokStart:tokEnd], '<'); idx >= 0 {
				tagStart = tokStart + idx
			}

			node := &XMLNode{
				ID:          id,
				Kind:        XMLNodeElement,
				Prefix:      elemPrefix,
				Local:       t.Name.Local,
				Namespace:   elemNS,
				Attrs:       attrs,
				NSDecls:     nsDecls,
				Parent:      parent,
				StartOffset: mapOffset(tagStart),
				EndOffset:   mapOffset(tokEnd),
				doc:         doc,
				scope:       scope,
			}

			if parent != nil {
				parent.Children = append(parent.Children, node)
			} else {
				root = node
			}
			stack = append(stack, parseFrame{node: node})

		case xml.EndElement:
			if len(stack) == 0 {
				return nil, newError(ErrInvalidXML, "unexpected closing tag")
			}
			topFrame := &stack[len(stack)-1]
			if err := flushText(topFrame); err != nil {
				return nil, err
			}
			top := topFrame.node
			if top.Prefix != t.Name.Space || top.Local != t.Name.Local {
				return nil, newErrorf(ErrInvalidXML, "mismatched closing tag </%s>", qualifiedName(t.Name.Space, t.Name.Local))
			}
			top.EndOffset = mapOffset(tokEnd)
			stack = stack[:len(stack)-1]

		case xml.CharData:
			if len(stack) == 0 {
				text := string(t)
				if !isXMLWhitespaceOnly(text) {
					return nil, newError(ErrInvalidXML, "non-whitespace character data outside root element")
				}
				if len(text) > 0 {
					seenBefore = true
				}
				continue
			}
			if len(t) == 0 {
				continue
			}
			// Merge adjacent text chunks (e.g., text + CDATA + text) in linear O(N) time.
			topFrame := &stack[len(stack)-1]
			if topFrame.textBuf == nil {
				topFrame.textBuf = &strings.Builder{}
			}
			topFrame.textBuf.Write(t)

		case xml.Comment:
			seenBefore = true
			if len(stack) == 0 {
				// Top-level comments outside root are allowed in XML 1.0 (e.g. before root);
				// C14N of root element omits comments outside root.
				continue
			}
			topFrame := &stack[len(stack)-1]
			if err := flushText(topFrame); err != nil {
				return nil, err
			}
			id, err := addNode()
			if err != nil {
				return nil, err
			}
			parent := topFrame.node
			parent.Children = append(parent.Children, &XMLNode{
				ID:     id,
				Kind:   XMLNodeComment,
				Text:   string(t),
				Parent: parent,
				doc:    doc,
			})
		}
	}

	if len(stack) != 0 {
		return nil, newError(ErrInvalidXML, "unclosed XML element")
	}
	if root == nil {
		return nil, newError(ErrInvalidXML, "empty XML document")
	}

	doc.Root = root
	return doc, nil
}

// StrictElementText extracts text content from node while defending against XML comment-splitting
// attacks. It rejects any comment child with ErrCommentSplitting and any unexpected element child
// with ErrInvalidXML.
func StrictElementText(node *XMLNode, elementLabel string) (string, error) {
	if node == nil {
		return "", newErrorf(ErrInvalidXML, "missing element %q", elementLabel)
	}
	var out strings.Builder
	for _, child := range node.Children {
		switch child.Kind {
		case XMLNodeText:
			out.WriteString(child.Text)
		case XMLNodeComment:
			return "", newErrorf(ErrCommentSplitting, "comment inside %q", elementLabel)
		case XMLNodeElement:
			return "", newErrorf(ErrInvalidXML, "unexpected child element <%s> inside %q", child.Local, elementLabel)
		}
	}
	return out.String(), nil
}

func validateXMLDecl(prefixBefore, inst string) error {
	trimmed := strings.TrimPrefix(prefixBefore, "\uFEFF")
	if trimmed != "" {
		return newError(ErrProcessingInstructionForbidden, "XML declaration must appear at byte 0")
	}
	if !strings.Contains(inst, "version") {
		return newError(ErrInvalidXML, "XML declaration is missing version attribute")
	}
	return nil
}

func isIDAttribute(attr XMLAttr) bool {
	if attr.Namespace == NSXML {
		return attr.Local == "id"
	}
	if attr.Namespace == "" {
		return attr.Local == "ID" || attr.Local == "Id" || attr.Local == "id"
	}
	return false
}

func qualifiedName(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

// isXMLWhitespaceOnly returns true when every byte in text is one of the four XML 1.0 §2.3
// whitespace characters (#x20, #x9, #xD, #xA). Unicode spaces such as U+00A0 return false.
func isXMLWhitespaceOnly(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return false
		}
	}
	return true
}

func checkRawXMLChars(raw string) error {
	for _, r := range raw {
		if !isValidXML10Char(r) {
			return newError(ErrInvalidXML, "input contains an illegal XML 1.0 character")
		}
	}
	return nil
}

func isValidXML10Char(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func ensureXMLChars(label, value string) error {
	for _, r := range value {
		if !isValidXML10Char(r) {
			return newErrorf(ErrConfiguration, "%q contains a character that is not allowed in XML", label)
		}
	}
	return nil
}

// EscapeXMLText escapes text for safe inclusion in an XML text node.
func EscapeXMLText(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeXMLAttr escapes text for safe inclusion in a double-quoted XML attribute value.
func EscapeXMLAttr(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func containsASCIICaseInsensitive(haystack, needleLower []byte) bool {
	n := len(needleLower)
	if n == 0 || len(haystack) < n {
		return false
	}
	for i := 0; i <= len(haystack)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needleLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// normalizeXML10Input applies XML 1.0 §2.11 end-of-line normalization (\r\n and lone \r -> \n)
// across the entire document (including comments, which Go's encoding/xml leaves unnormalized)
// and XML 1.0 §3.3.3 attribute-value normalization (literal \t and \n inside start-tag attribute
// values -> 0x20, while preserving character references such as &#x9;, &#xA;, and &#xD;).
func normalizeXML10Input(data []byte) []byte {
	out, _ := normalizeXML10InputWithMap(data)
	return out
}

// normalizeXML10InputWithMap performs normalizeXML10Input and also returns a mapping from each
// byte offset in the normalized slice back to its byte offset in data when CRLF sequences
// shortened the buffer (otherwise nil, meaning normalized and original offsets are identical).
func normalizeXML10InputWithMap(data []byte) ([]byte, []int) {
	// Pass 1: XML 1.0 §2.11 EOL normalization.
	hasCR := bytes.IndexByte(data, '\r') >= 0
	var (
		out         []byte
		origOffsets []int
	)
	if !hasCR {
		out = make([]byte, len(data))
		copy(out, data)
	} else {
		out = make([]byte, 0, len(data))
		origOffsets = make([]int, 0, len(data)+1)
		for i := 0; i < len(data); i++ {
			origOffsets = append(origOffsets, i)
			if data[i] == '\r' {
				out = append(out, '\n')
				if i+1 < len(data) && data[i+1] == '\n' {
					i++
				}
			} else {
				out = append(out, data[i])
			}
		}
		origOffsets = append(origOffsets, len(data))
	}

	// Pass 2: XML 1.0 §3.3.3 literal whitespace in start-tag quoted attribute values -> ' '.
	// Every replacement is 1-to-1 in byte length, so origOffsets remains exact.
	n := len(out)
	for i := 0; i < n; {
		if out[i] != '<' {
			i++
			continue
		}
		rest := out[i:]
		if bytes.HasPrefix(rest, []byte("<!--")) {
			i = skipPast(out, i+4, []byte("-->"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<![CDATA[")) {
			i = skipPast(out, i+9, []byte("]]>"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<?")) {
			i = skipPast(out, i+2, []byte("?>"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<!")) {
			i = skipPast(out, i+2, []byte(">"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("</")) {
			i = skipPast(out, i+2, []byte(">"))
			continue
		}

		// Start tag: normalize literal '\t' and '\n' inside quoted attribute values.
		j := i + 1
		var quote byte
		for j < n {
			b := out[j]
			if quote != 0 {
				if b == quote {
					quote = 0
				} else if b == '\t' || b == '\n' {
					out[j] = ' '
				}
			} else {
				if b == '"' || b == '\'' {
					quote = b
				} else if b == '>' {
					j++
					break
				}
			}
			j++
		}
		i = j
	}
	return out, origOffsets
}

// prescanStructure runs a linear lexical pre-scan before tree allocation to reject
// nesting deeper than MaxXMLDepth and quadratic namespace-inheritance fanout above
// MaxXMLNamespaceCopies.
func prescanStructure(data []byte) error {
	inScope := make([]int, 0, 16)
	copies := 0
	i := 0
	n := len(data)

	for i < n {
		if data[i] != '<' {
			i++
			continue
		}
		rest := data[i:]
		if bytes.HasPrefix(rest, []byte("<!--")) {
			i = skipPast(data, i+4, []byte("-->"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<![CDATA[")) {
			i = skipPast(data, i+9, []byte("]]>"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<?")) {
			i = skipPast(data, i+2, []byte("?>"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("<!")) {
			i = skipPast(data, i+2, []byte(">"))
			continue
		}
		if bytes.HasPrefix(rest, []byte("</")) {
			if len(inScope) > 0 {
				inScope = inScope[:len(inScope)-1]
			}
			i = skipPast(data, i+2, []byte(">"))
			continue
		}

		j := i + 1
		var quote byte
		declared := 0
		prevWS := false
		selfClosing := false
		for j < n {
			b := data[j]
			if quote != 0 {
				if b == quote {
					quote = 0
				}
			} else {
				switch b {
				case '"', '\'':
					quote = b
				case '>':
					selfClosing = j > i+1 && data[j-1] == '/'
					goto tagDone
				default:
					if prevWS && bytes.HasPrefix(data[j:], []byte("xmlns")) {
						if j+5 < n {
							after := data[j+5]
							if after == ':' || after == '=' || after == ' ' || after == '\t' || after == '\r' || after == '\n' {
								declared++
							}
						}
					}
				}
			}
			prevWS = quote == 0 && (b == ' ' || b == '\t' || b == '\r' || b == '\n')
			j++
		}
	tagDone:
		parent := 1
		if len(inScope) > 0 {
			parent = inScope[len(inScope)-1]
		}
		here := parent + declared
		if declared > 0 {
			copies += here
			if copies > MaxXMLNamespaceCopies {
				return newErrorf(ErrXMLLimitExceeded, "namespace declarations exceed the %d-binding budget", MaxXMLNamespaceCopies)
			}
		}
		if !selfClosing {
			inScope = append(inScope, here)
			if len(inScope) > MaxXMLDepth {
				return newErrorf(ErrXMLLimitExceeded, "element nesting exceeds %d levels", MaxXMLDepth)
			}
		}
		i = j + 1
	}
	return nil
}

func skipPast(haystack []byte, from int, needle []byte) int {
	if from >= len(haystack) {
		return len(haystack)
	}
	idx := bytes.Index(haystack[from:], needle)
	if idx < 0 {
		return len(haystack)
	}
	return from + idx + len(needle)
}

// scanStartTagEnd scans an element start tag (starting at '<') and returns the
// offset just past its closing '>' and whether it is self-closing ('/>').
// Quoted attribute values are skipped so '>' or '/' inside attributes is ignored.
func scanStartTagEnd(tag string) (int, bool, error) {
	if len(tag) == 0 || tag[0] != '<' {
		return 0, false, fmt.Errorf("start tag does not begin with '<'")
	}
	var quote byte
	var lastSig byte = '<'
	for i := 1; i < len(tag); i++ {
		b := tag[i]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'':
			quote = b
		case '>':
			return i + 1, lastSig == '/', nil
		default:
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				lastSig = b
			}
		}
	}
	return 0, false, fmt.Errorf("unterminated start tag")
}
