package mapping

import (
	"sort"
	"strings"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

// Common attribute keys used by libsecret clients
const (
	AttrService  = "service"
	AttrUsername = "username"
	AttrUser     = "user"
	AttrDomain   = "domain"
	AttrServer   = "server"
	AttrProtocol = "protocol"
	AttrPort     = "port"
	AttrPath     = "path"
	AttrSchema   = "xdg:schema"
)

// Common schemas
const (
	SchemaGenericSecret   = "org.freedesktop.Secret.Generic"
	SchemaNetworkPassword = "org.gnome.keyring.NetworkPassword"
)

// CoreAttributes are derived from item properties rather than custom fields
var CoreAttributes = map[string]bool{
	"label":      true,
	AttrSchema:   true,
	AttrService:  true,
	AttrUsername: true,
	AttrUser:     true,
	AttrDomain:   true,
	AttrServer:   true,
	AttrProtocol: true,
	AttrPort:     true,
	AttrPath:     true,
}

// ItemToAttributes converts a Bitwarden item to libsecret attributes
func ItemToAttributes(item *bitwarden.Item) map[string]string {
	attrs := make(map[string]string)

	if item.Login != nil {
		if item.Login.Username != nil {
			attrs[AttrUsername] = *item.Login.Username
		}

		// Use the first URI as the service/domain
		if len(item.Login.URIs) > 0 {
			uri := item.Login.URIs[0].URI
			attrs[AttrService] = uri
			attrs[AttrDomain] = extractDomain(uri)

			// Extract URI components for round-trip compatibility
			protocol, port, path := extractURIComponents(uri)
			if protocol != "" {
				attrs[AttrProtocol] = protocol
			}
			if port != "" {
				attrs[AttrPort] = port
			}
			if path != "" && path != "/" {
				attrs[AttrPath] = path
			}
		}
	}

	// Add item name as a searchable attribute
	attrs["label"] = item.Name

	attrs[AttrSchema] = SchemaGenericSecret

	// Add custom text fields as attributes; they must not override core attributes
	for _, field := range item.Fields {
		if field.Type != 0 {
			continue
		}
		if field.Name == AttrSchema {
			if field.Value != "" {
				attrs[AttrSchema] = field.Value
			}
			continue
		}
		if !CoreAttributes[field.Name] {
			attrs[field.Name] = field.Value
		}
	}

	return attrs
}

// MatchesAttributes checks if a Bitwarden item matches the given attributes
func MatchesAttributes(item *bitwarden.Item, attrs map[string]string) bool {
	// Only match login items for now
	if item.Login == nil {
		return false
	}

	hasURIAttrs := false
	for key, value := range attrs {
		switch key {
		case AttrSchema:
			// Skip schema matching for now - we handle all schemas
			continue

		case AttrService, AttrDomain, AttrServer, AttrProtocol, AttrPort, AttrPath:
			// Checked together below so a single URI must satisfy all of them
			hasURIAttrs = true

		case AttrUsername, AttrUser:
			// Match against username
			if item.Login.Username == nil || *item.Login.Username != value {
				return false
			}

		case "label":
			// Match against item name
			if !strings.EqualFold(item.Name, value) {
				return false
			}

		default:
			// Check custom fields
			if !matchesField(item, key, value) {
				return false
			}
		}
	}

	if hasURIAttrs && !anyURI(item, func(uri string) bool { return uriMatchesAttributes(uri, attrs) }) {
		return false
	}

	return true
}

// uriMatchesAttributes checks if a single URI satisfies every URI-related attribute
func uriMatchesAttributes(uri string, attrs map[string]string) bool {
	for key, value := range attrs {
		// Empty components are ignored, as in BuildURIFromAttributes
		if value == "" && (key == AttrProtocol || key == AttrPort || key == AttrPath) {
			continue
		}
		switch key {
		case AttrService, AttrDomain, AttrServer:
			if !uriMatchesValue(uri, value) {
				return false
			}
		case AttrProtocol:
			scheme, _, _, _ := splitURI(uri)
			if scheme == "" || !strings.EqualFold(scheme, value) {
				return false
			}
		case AttrPort:
			if !matchesPort(uri, value) {
				return false
			}
		case AttrPath:
			if !matchesPath(uri, value) {
				return false
			}
		}
	}
	return true
}

// anyURI reports whether any of the item's non-blank URIs satisfies match
func anyURI(item *bitwarden.Item, match func(uri string) bool) bool {
	for _, uri := range item.Login.URIs {
		if strings.TrimSpace(uri.URI) != "" && match(uri.URI) {
			return true
		}
	}
	return false
}

// uriMatchesValue checks if a stored URI equals value or shares its host with
// compatible ports (equal, or absent on either side)
func uriMatchesValue(stored, value string) bool {
	stored = strings.TrimSpace(stored)
	value = strings.TrimSpace(value)
	if stored == "" || value == "" {
		return false
	}
	if strings.EqualFold(stored, value) {
		return true
	}
	_, valueHost, valuePort, _ := splitURI(value)
	if valueHost == "" {
		return false
	}
	_, storedHost, storedPort, _ := splitURI(stored)
	if !strings.EqualFold(storedHost, valueHost) {
		return false
	}
	return valuePort == "" || storedPort == "" || valuePort == storedPort
}

// matchesField checks if an item has a custom text field matching the given key/value
func matchesField(item *bitwarden.Item, key, value string) bool {
	for _, field := range item.Fields {
		if field.Type == 0 && field.Name == key && field.Value == value {
			return true
		}
	}
	return false
}

// matchesPort checks if a URI contains the given port
func matchesPort(uri, port string) bool {
	scheme, _, uriPort, _ := splitURI(uri)
	if uriPort != "" {
		return uriPort == port
	}
	// No port in URI - check for default ports
	switch strings.ToLower(scheme) {
	case "https":
		return port == "443"
	case "http":
		return port == "80"
	}
	return false
}

// matchesPath checks if a URI contains the given path (exact match per Secret Service spec)
func matchesPath(uri, path string) bool {
	_, _, _, uriPath := splitURI(uri)
	if uriPath == "" {
		// No path in URI - only match if expected path is empty or "/"
		return path == "" || path == "/"
	}
	expectedPath := path
	if !strings.HasPrefix(expectedPath, "/") {
		expectedPath = "/" + expectedPath
	}
	// Exact match: paths must match exactly, or URI path must be a sub-path
	// (e.g., expectedPath="/api" matches uriPath="/api" or "/api/v1", but not "/api2")
	return uriPath == expectedPath || strings.HasPrefix(uriPath, expectedPath+"/")
}

// splitURI splits a URI into scheme, host, port and path. Userinfo, query and
// fragment are dropped; IPv6 hosts keep their brackets.
func splitURI(uri string) (scheme, host, port, path string) {
	rest := strings.TrimSpace(uri)
	if before, after, found := strings.Cut(rest, "://"); found {
		scheme, rest = before, after
	}

	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx != -1 {
		authority = rest[:idx]
		if rest[idx] == '/' {
			path = rest[idx:]
			if end := strings.IndexAny(path, "?#"); end != -1 {
				path = path[:end]
			}
		}
	}

	if idx := strings.LastIndex(authority, "@"); idx != -1 {
		authority = authority[idx+1:]
	}

	if strings.HasPrefix(authority, "[") {
		if idx := strings.Index(authority, "]"); idx != -1 {
			host = authority[:idx+1]
			if after, found := strings.CutPrefix(authority[idx+1:], ":"); found {
				port = after
			}
			return scheme, host, port, path
		}
		return scheme, authority, "", path
	}

	host = authority
	if idx := strings.LastIndex(authority, ":"); idx != -1 {
		host, port = authority[:idx], authority[idx+1:]
	}
	return scheme, host, port, path
}

// extractDomain extracts the lowercase host from a URL or returns the input if not a URL
func extractDomain(uri string) string {
	_, host, _, _ := splitURI(uri)
	return strings.ToLower(host)
}

// extractURIComponents extracts protocol, port, and path from a URI
func extractURIComponents(uri string) (protocol, port, path string) {
	protocol, _, port, path = splitURI(uri)
	return protocol, port, path
}

// BuildURIFromAttributes constructs a URI from libsecret attributes
func BuildURIFromAttributes(attrs map[string]string) string {
	// Try service first
	service := attrs[AttrService]
	// If service already has a scheme, use as-is
	if scheme, _, found := strings.Cut(service, "://"); found && scheme != "" {
		return service
	}
	service, _ = strings.CutPrefix(service, "://")
	if service != "" {
		// Otherwise, treat as hostname and build full URI with components
		protocol := "https"
		if p, ok := attrs[AttrProtocol]; ok && p != "" {
			protocol = p
		}
		uri := protocol + "://" + service
		// Only add port if service doesn't already contain a port
		if port, ok := attrs[AttrPort]; ok && port != "" {
			// Check if service already has a port (hostname:port pattern)
			// Handle IPv6 (e.g., [::1]:8080) by checking after brackets
			hasPort := false
			if strings.HasPrefix(service, "[") {
				// IPv6: check for port after closing bracket
				if idx := strings.Index(service, "]:"); idx != -1 {
					hasPort = true
				}
			} else if strings.Contains(service, ":") {
				hasPort = true
			}
			if !hasPort {
				uri += ":" + port
			}
		}
		if path, ok := attrs[AttrPath]; ok && path != "" {
			if !strings.HasPrefix(path, "/") {
				uri += "/"
			}
			uri += path
		}
		return uri
	}

	// Try domain/server
	domain := ""
	if d, ok := attrs[AttrDomain]; ok {
		domain = d
	} else if s, ok := attrs[AttrServer]; ok {
		domain = s
	}

	if domain == "" {
		return ""
	}

	// Add protocol if specified
	protocol := "https"
	if p, ok := attrs[AttrProtocol]; ok && p != "" {
		protocol = p
	}

	uri := protocol + "://" + domain

	// Add port if specified
	if port, ok := attrs[AttrPort]; ok && port != "" {
		uri += ":" + port
	}

	// Add path if specified
	if path, ok := attrs[AttrPath]; ok && path != "" {
		if !strings.HasPrefix(path, "/") {
			uri += "/"
		}
		uri += path
	}

	return uri
}

// GetUsername extracts username from attributes
func GetUsername(attrs map[string]string) string {
	if u, ok := attrs[AttrUsername]; ok {
		return u
	}
	if u, ok := attrs[AttrUser]; ok {
		return u
	}
	return ""
}

// ReservedAttributes are system attributes that should not be stored as custom fields
var ReservedAttributes = map[string]bool{
	"label":    true,
	AttrSchema: true,
	"created":  true,
	"modified": true,
	"locked":   true,
}

// UpdateItemFromAttributes updates a Bitwarden item with D-Bus attributes.
// It maps known attributes to their corresponding Bitwarden fields and stores
// unknown attributes as custom fields.
// Note: This merges attributes (adds/updates) rather than replacing.
func UpdateItemFromAttributes(item *bitwarden.Item, attrs map[string]string) {
	// Track which attributes we've handled to avoid duplicate URI processing
	handledURI := false

	// Handle username with explicit precedence: AttrUsername takes priority over AttrUser
	if username, ok := attrs[AttrUsername]; ok {
		if item.Login == nil {
			item.Login = &bitwarden.Login{}
		}
		item.Login.Username = &username
	} else if user, ok := attrs[AttrUser]; ok {
		if item.Login == nil {
			item.Login = &bitwarden.Login{}
		}
		item.Login.Username = &user
	}

	for key, value := range attrs {
		switch key {
		case AttrUsername, AttrUser:
			// Already handled above with deterministic precedence
			continue

		case AttrService, AttrDomain, AttrServer:
			// Only process URI once even if multiple URI-related attrs present
			if !handledURI {
				uri := BuildURIFromAttributes(attrs)
				if uri != "" {
					if item.Login == nil {
						item.Login = &bitwarden.Login{}
					}
					if len(item.Login.URIs) > 0 {
						item.Login.URIs[0].URI = uri
					} else {
						item.Login.URIs = []bitwarden.URI{{URI: uri}}
					}
				}
				handledURI = true
			}

		case AttrProtocol, AttrPort, AttrPath:
			// These are handled as part of URI building, skip individual processing
			continue

		case AttrSchema:
			updateOrAddField(item, key, value)

		default:
			if ReservedAttributes[key] {
				continue // Skip system attributes
			}
			updateOrAddField(item, key, value)
		}
	}
}

// ReplaceItemAttributes replaces the item's attributes with attrs: username,
// the primary URI and all text fields are reset; other URIs and non-text
// fields are kept.
func ReplaceItemAttributes(item *bitwarden.Item, attrs map[string]string) {
	_, hasUsername := attrs[AttrUsername]
	_, hasUser := attrs[AttrUser]
	uri := BuildURIFromAttributes(attrs)
	if item.Login == nil && (hasUsername || hasUser || uri != "") {
		item.Login = &bitwarden.Login{}
	}

	if item.Login != nil {
		item.Login.Username = nil
		if hasUsername || hasUser {
			username := GetUsername(attrs)
			item.Login.Username = &username
		}

		if uri != "" {
			if len(item.Login.URIs) > 0 {
				item.Login.URIs[0].URI = uri
			} else {
				item.Login.URIs = []bitwarden.URI{{URI: uri}}
			}
		} else if len(item.Login.URIs) > 0 {
			item.Login.URIs = item.Login.URIs[1:]
		}
	}

	fields := make([]bitwarden.Field, 0, len(item.Fields))
	for _, f := range item.Fields {
		if f.Type != 0 {
			fields = append(fields, f)
		}
	}
	item.Fields = fields

	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		if key == AttrSchema || (!CoreAttributes[key] && !ReservedAttributes[key]) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		item.Fields = append(item.Fields, bitwarden.Field{Name: key, Value: attrs[key], Type: 0})
	}
}

// updateOrAddField updates an existing custom field or adds a new one
func updateOrAddField(item *bitwarden.Item, name, value string) {
	// Find existing field with same name
	for i, f := range item.Fields {
		if f.Name == name {
			item.Fields[i].Value = value
			return
		}
	}
	// Add new field
	item.Fields = append(item.Fields, bitwarden.Field{
		Name:  name,
		Value: value,
		Type:  0, // text
	})
}
