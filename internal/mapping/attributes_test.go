package mapping

import (
	"testing"

	"github.com/joe/bitwarden-keyring/internal/bitwarden"
)

func TestUpdateItemFromAttributes(t *testing.T) {
	tests := []struct {
		name     string
		initial  *bitwarden.Item
		attrs    map[string]string
		validate func(*testing.T, *bitwarden.Item)
	}{
		{
			name:    "updates username",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"username": "newuser"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if i.Login.Username == nil || *i.Login.Username != "newuser" {
					t.Errorf("expected username 'newuser', got %v", i.Login.Username)
				}
			},
		},
		{
			name:    "updates user attr same as username",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"user": "testuser"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if i.Login.Username == nil || *i.Login.Username != "testuser" {
					t.Errorf("expected username 'testuser', got %v", i.Login.Username)
				}
			},
		},
		{
			name:    "adds custom field",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"custom_key": "custom_value"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Fields) != 1 {
					t.Errorf("expected 1 field, got %d", len(i.Fields))
					return
				}
				if i.Fields[0].Name != "custom_key" || i.Fields[0].Value != "custom_value" {
					t.Errorf("expected field custom_key=custom_value, got %s=%s", i.Fields[0].Name, i.Fields[0].Value)
				}
			},
		},
		{
			name:    "skips reserved attributes except schema",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"xdg:schema": "org.example.Schema", "label": "ignored"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Fields) != 1 || i.Fields[0].Name != "xdg:schema" || i.Fields[0].Value != "org.example.Schema" {
					t.Errorf("expected only xdg:schema field, got %v", i.Fields)
				}
			},
		},
		{
			name:    "builds URI from domain",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"domain": "example.com"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Login.URIs) != 1 {
					t.Errorf("expected 1 URI, got %d", len(i.Login.URIs))
					return
				}
				if i.Login.URIs[0].URI != "https://example.com" {
					t.Errorf("expected URI 'https://example.com', got '%s'", i.Login.URIs[0].URI)
				}
			},
		},
		{
			name:    "builds URI with port and path",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}},
			attrs:   map[string]string{"server": "example.com", "port": "8080", "path": "/api"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Login.URIs) != 1 {
					t.Errorf("expected 1 URI, got %d", len(i.Login.URIs))
					return
				}
				expected := "https://example.com:8080/api"
				if i.Login.URIs[0].URI != expected {
					t.Errorf("expected URI '%s', got '%s'", expected, i.Login.URIs[0].URI)
				}
			},
		},
		{
			name:    "updates existing field",
			initial: &bitwarden.Item{Login: &bitwarden.Login{}, Fields: []bitwarden.Field{{Name: "existing", Value: "old", Type: 0}}},
			attrs:   map[string]string{"existing": "new"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Fields) != 1 {
					t.Errorf("expected 1 field, got %d", len(i.Fields))
					return
				}
				if i.Fields[0].Value != "new" {
					t.Errorf("expected field value 'new', got '%s'", i.Fields[0].Value)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			UpdateItemFromAttributes(tt.initial, tt.attrs)
			tt.validate(t, tt.initial)
		})
	}
}

func TestMatchesAttributes_URIComponents(t *testing.T) {
	tests := []struct {
		name    string
		item    *bitwarden.Item
		attrs   map[string]string
		matches bool
	}{
		{
			name: "matches protocol https",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com:8080/path"}},
				},
			},
			attrs:   map[string]string{"protocol": "https"},
			matches: true,
		},
		{
			name: "does not match wrong protocol",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com"}},
				},
			},
			attrs:   map[string]string{"protocol": "http"},
			matches: false,
		},
		{
			name: "matches port",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com:8080/path"}},
				},
			},
			attrs:   map[string]string{"port": "8080"},
			matches: true,
		},
		{
			name: "does not match wrong port",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com:8080"}},
				},
			},
			attrs:   map[string]string{"port": "443"},
			matches: false,
		},
		{
			name: "matches default https port",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com"}},
				},
			},
			attrs:   map[string]string{"port": "443"},
			matches: true,
		},
		{
			name: "matches IPv6 port",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://[::1]:8080/path"}},
				},
			},
			attrs:   map[string]string{"port": "8080"},
			matches: true,
		},
		{
			name: "matches path with sub-path",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com:8080/api/v1"}},
				},
			},
			attrs:   map[string]string{"path": "/api"},
			matches: true,
		},
		{
			name: "does not match path prefix without separator",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com/api2"}},
				},
			},
			attrs:   map[string]string{"path": "/api"},
			matches: false,
		},
		{
			name: "matches exact path",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com/api"}},
				},
			},
			attrs:   map[string]string{"path": "/api"},
			matches: true,
		},
		{
			name: "matches domain",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					URIs: []bitwarden.URI{{URI: "https://example.com:8080/path"}},
				},
			},
			attrs:   map[string]string{"domain": "example.com"},
			matches: true,
		},
		{
			name: "matches username",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					Username: strPtr("testuser"),
					URIs:     []bitwarden.URI{{URI: "https://example.com"}},
				},
			},
			attrs:   map[string]string{"username": "testuser"},
			matches: true,
		},
		{
			name: "does not match wrong username",
			item: &bitwarden.Item{
				Login: &bitwarden.Login{
					Username: strPtr("testuser"),
					URIs:     []bitwarden.URI{{URI: "https://example.com"}},
				},
			},
			attrs:   map[string]string{"username": "otheruser"},
			matches: false,
		},
		{
			name: "matches custom field",
			item: &bitwarden.Item{
				Login:  &bitwarden.Login{URIs: []bitwarden.URI{{URI: "https://example.com"}}},
				Fields: []bitwarden.Field{{Name: "custom", Value: "value", Type: 0}},
			},
			attrs:   map[string]string{"custom": "value"},
			matches: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchesAttributes(tt.item, tt.attrs)
			if got != tt.matches {
				t.Errorf("MatchesAttributes() = %v, want %v", got, tt.matches)
			}
		})
	}
}

func TestItemToAttributes_ExtractsURIComponents(t *testing.T) {
	item := &bitwarden.Item{
		Name: "Test Item",
		Login: &bitwarden.Login{
			Username: strPtr("testuser"),
			URIs:     []bitwarden.URI{{URI: "https://example.com:8080/api/v1"}},
		},
	}

	attrs := ItemToAttributes(item)

	tests := []struct {
		key      string
		expected string
	}{
		{"username", "testuser"},
		{"service", "https://example.com:8080/api/v1"},
		{"domain", "example.com"},
		{"protocol", "https"},
		{"port", "8080"},
		{"path", "/api/v1"},
		{"label", "Test Item"},
		{"xdg:schema", SchemaGenericSecret},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			got, ok := attrs[tt.key]
			if !ok {
				t.Errorf("expected attribute '%s' to exist", tt.key)
				return
			}
			if got != tt.expected {
				t.Errorf("attrs[%s] = '%s', want '%s'", tt.key, got, tt.expected)
			}
		})
	}
}

func TestExtractURIComponents(t *testing.T) {
	tests := []struct {
		uri      string
		protocol string
		port     string
		path     string
	}{
		{"https://example.com", "https", "", ""},
		{"https://example.com:8080", "https", "8080", ""},
		{"https://example.com/path", "https", "", "/path"},
		{"https://example.com:8080/api/v1", "https", "8080", "/api/v1"},
		{"http://localhost:3000/test", "http", "3000", "/test"},
		// IPv6 addresses
		{"https://[::1]:8080/path", "https", "8080", "/path"},
		{"https://[::1]/path", "https", "", "/path"},
		{"https://[2001:db8::1]:443/api", "https", "443", "/api"},
	}

	for _, tt := range tests {
		t.Run(tt.uri, func(t *testing.T) {
			protocol, port, path := extractURIComponents(tt.uri)
			if protocol != tt.protocol {
				t.Errorf("protocol = '%s', want '%s'", protocol, tt.protocol)
			}
			if port != tt.port {
				t.Errorf("port = '%s', want '%s'", port, tt.port)
			}
			if path != tt.path {
				t.Errorf("path = '%s', want '%s'", path, tt.path)
			}
		})
	}
}

// Helper function for creating string pointers
func strPtr(s string) *string {
	return &s
}

func TestExtractDomain_IPv6(t *testing.T) {
	tests := []struct {
		uri  string
		want string
	}{
		// IPv6 addresses
		{"https://[::1]:8080/path", "[::1]"},
		{"http://[::1]/api", "[::1]"},
		{"https://[2001:db8::1]:443/api", "[2001:db8::1]"},
		{"https://[fe80::1%eth0]:8080", "[fe80::1%eth0]"},
		{"[::1]:8080", "[::1]"},
		{"[::1]", "[::1]"},
		// Regular domains (ensure IPv6 fix doesn't break these)
		{"https://example.com:8080/path", "example.com"},
		{"http://example.com", "example.com"},
		{"example.com:8080", "example.com"},
		{"example.com", "example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.uri, func(t *testing.T) {
			got := extractDomain(tt.uri)
			if got != tt.want {
				t.Errorf("extractDomain(%q) = %q, want %q", tt.uri, got, tt.want)
			}
		})
	}
}

func TestBuildURIFromAttributes_ServiceWithComponents(t *testing.T) {
	tests := []struct {
		name  string
		attrs map[string]string
		want  string
	}{
		{
			name:  "service with scheme is used as-is",
			attrs: map[string]string{"service": "https://example.com/existing"},
			want:  "https://example.com/existing",
		},
		{
			name:  "service without scheme gets protocol/port/path applied",
			attrs: map[string]string{"service": "example.com", "protocol": "http", "port": "8080", "path": "/api"},
			want:  "http://example.com:8080/api",
		},
		{
			name:  "service without scheme defaults to https",
			attrs: map[string]string{"service": "example.com"},
			want:  "https://example.com",
		},
		{
			name:  "service with port only",
			attrs: map[string]string{"service": "example.com", "port": "3000"},
			want:  "https://example.com:3000",
		},
		{
			name:  "service with path only",
			attrs: map[string]string{"service": "example.com", "path": "api/v1"},
			want:  "https://example.com/api/v1",
		},
		{
			name:  "service with path starting with slash",
			attrs: map[string]string{"service": "example.com", "path": "/api/v1"},
			want:  "https://example.com/api/v1",
		},
		{
			name:  "domain with protocol/port/path",
			attrs: map[string]string{"domain": "example.com", "protocol": "http", "port": "8080", "path": "/api"},
			want:  "http://example.com:8080/api",
		},
		{
			name:  "empty attrs returns empty",
			attrs: map[string]string{},
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BuildURIFromAttributes(tt.attrs)
			if got != tt.want {
				t.Errorf("BuildURIFromAttributes(%v) = %q, want %q", tt.attrs, got, tt.want)
			}
		})
	}
}

func TestExtractDomain_Schemes(t *testing.T) {
	tests := []struct {
		inputURI       string
		expectedDomain string
	}{
		{"ssh://git@github.com:22/x", "github.com"},
		{"ftp://files.example.org/p", "files.example.org"},
		{"smtp://user:p@ss@mail.example.com:587", "mail.example.com"},
		{"https://[::1]:8080/a", "[::1]"},
		{"Example.COM", "example.com"},
		{"https://h.example?q=1", "h.example"},
		{"androidapp://com.example.app", "com.example.app"},
	}

	for _, tt := range tests {
		t.Run(tt.inputURI, func(t *testing.T) {
			// Act
			actualDomain := extractDomain(tt.inputURI)

			// Assert
			if actualDomain != tt.expectedDomain {
				t.Errorf("extractDomain(%q) = %q, want %q", tt.inputURI, actualDomain, tt.expectedDomain)
			}
		})
	}
}

func TestMatchesURI_NoSubstringFalsePositives(t *testing.T) {
	tests := []struct {
		name          string
		inputStored   string
		inputValue    string
		expectedMatch bool
	}{
		{"prefixed host", "https://github.com", "notgithub.com", false},
		{"suffixed host", "https://github.com", "github.com.evil.io", false},
		{"bare host", "https://github.com", "github.com", true},
		{"same host with path", "https://github.com", "https://github.com/login", true},
		{"empty stored URI", "", "anything", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			actualMatch := uriMatchesValue(tt.inputStored, tt.inputValue)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("uriMatchesValue(%q, %q) = %v, want %v", tt.inputStored, tt.inputValue, actualMatch, tt.expectedMatch)
			}
		})
	}
}

func TestMatchesAttributes_BlankStoredURINeverMatches(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{
		Login: &bitwarden.Login{URIs: []bitwarden.URI{{URI: ""}}},
	}

	// Act
	actualMatch := MatchesAttributes(inputItem, map[string]string{"server": "anything"})

	// Assert
	if actualMatch {
		t.Error("MatchesAttributes(blank URI, server=anything) = true, want false")
	}
}

func TestMatchesAttributes_SingleURISatisfiesAll(t *testing.T) {
	tests := []struct {
		name          string
		inputAttrs    map[string]string
		expectedMatch bool
	}{
		{"protocol", map[string]string{"protocol": "ssh"}, true},
		{"port", map[string]string{"port": "2222"}, true},
		{"path", map[string]string{"path": "/repo"}, true},
		{"all on ssh URI", map[string]string{"protocol": "ssh", "server": "gitlab.example", "port": "2222", "path": "/repo"}, true},
		{"split across URIs", map[string]string{"protocol": "ssh", "server": "github.com", "port": "2222"}, false},
		{"protocol mismatch", map[string]string{"protocol": "ftp"}, false},
		{"port mismatch", map[string]string{"port": "2223"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			inputItem := &bitwarden.Item{
				Login: &bitwarden.Login{URIs: []bitwarden.URI{
					{URI: "https://github.com"},
					{URI: "ssh://gitlab.example:2222/repo"},
				}},
			}

			// Act
			actualMatch := MatchesAttributes(inputItem, tt.inputAttrs)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("MatchesAttributes(%v) = %v, want %v", tt.inputAttrs, actualMatch, tt.expectedMatch)
			}
		})
	}
}

func TestMatchesAttributes_EmptyValuesDoNotMatchBlankURIs(t *testing.T) {
	tests := []struct {
		name       string
		inputURI   string
		inputAttrs map[string]string
	}{
		{"empty protocol vs blank URI", "", map[string]string{"protocol": ""}},
		{"empty port vs blank URI", "  ", map[string]string{"port": ""}},
		{"empty path vs blank URI", "", map[string]string{"path": ""}},
		{"blank server value", "https://example.com", map[string]string{"server": "   "}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			inputItem := &bitwarden.Item{
				Login: &bitwarden.Login{URIs: []bitwarden.URI{{URI: tt.inputURI}}},
			}

			// Act
			actualMatch := MatchesAttributes(inputItem, tt.inputAttrs)

			// Assert
			if actualMatch {
				t.Errorf("MatchesAttributes(%q, %v) = true, want false", tt.inputURI, tt.inputAttrs)
			}
		})
	}
}

func TestMatchesURI_HostFallbackRequiresPortAgreement(t *testing.T) {
	tests := []struct {
		name          string
		inputStored   string
		inputValue    string
		expectedMatch bool
	}{
		{"different ports scheme-less", "myapp:dev", "myapp:prod", false},
		{"different ports with scheme", "http://localhost:8080", "localhost:3000", false},
		{"value without port", "https://github.com:443", "github.com", true},
		{"stored without port", "github.com", "https://github.com", true},
		{"exact match", "myapp:dev", "MYAPP:dev", true},
		{"blank value", "https://github.com", "  ", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			actualMatch := uriMatchesValue(tt.inputStored, tt.inputValue)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("uriMatchesValue(%q, %q) = %v, want %v", tt.inputStored, tt.inputValue, actualMatch, tt.expectedMatch)
			}
		})
	}
}

func TestMatchesPort_IPv6(t *testing.T) {
	tests := []struct {
		inputURI      string
		inputPort     string
		expectedMatch bool
	}{
		{"https://[::1]:8080", "8080", true},
		{"https://[::1]", "443", true},
	}

	for _, tt := range tests {
		t.Run(tt.inputURI, func(t *testing.T) {
			// Act
			actualMatch := matchesPort(tt.inputURI, tt.inputPort)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("matchesPort(%q, %q) = %v, want %v", tt.inputURI, tt.inputPort, actualMatch, tt.expectedMatch)
			}
		})
	}
}

func TestMatchesPath_IgnoresQuery(t *testing.T) {
	// Act
	actualMatch := matchesPath("https://example.com/a?x=1", "/a")

	// Assert
	if !actualMatch {
		t.Error("matchesPath(\"https://example.com/a?x=1\", \"/a\") = false, want true")
	}
}

func TestSplitURI_TrimsWhitespace(t *testing.T) {
	// Act
	actualScheme, actualHost, actualPort, actualPath := splitURI("  https://example.com:8080/a  ")

	// Assert
	if actualScheme != "https" || actualHost != "example.com" || actualPort != "8080" || actualPath != "/a" {
		t.Errorf("splitURI() = %q, %q, %q, %q", actualScheme, actualHost, actualPort, actualPath)
	}
}

func TestMatchesPort_Userinfo(t *testing.T) {
	tests := []struct {
		inputPort     string
		expectedMatch bool
	}{
		{"587", true},
		{"25", false},
	}

	for _, tt := range tests {
		t.Run(tt.inputPort, func(t *testing.T) {
			// Act
			actualMatch := matchesPort("smtp://u:pw@mail.x:587", tt.inputPort)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("matchesPort(%q) = %v, want %v", tt.inputPort, actualMatch, tt.expectedMatch)
			}
		})
	}
}

func TestItemToAttributes_SchemaRoundTrip(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{Login: &bitwarden.Login{}}
	expectedSchema := SchemaNetworkPassword

	// Act
	UpdateItemFromAttributes(inputItem, map[string]string{AttrSchema: expectedSchema})
	actualSchema := ItemToAttributes(inputItem)[AttrSchema]
	actualDefault := ItemToAttributes(&bitwarden.Item{Login: &bitwarden.Login{}})[AttrSchema]

	// Assert
	if actualSchema != expectedSchema {
		t.Errorf("expected schema %q, got %q", expectedSchema, actualSchema)
	}
	if actualDefault != SchemaGenericSecret {
		t.Errorf("expected default schema %q, got %q", SchemaGenericSecret, actualDefault)
	}
}

func TestItemToAttributes_CustomFieldCannotOverrideCore(t *testing.T) {
	// Arrange
	inputUsername := "alice"
	inputItem := &bitwarden.Item{
		Name:  "real",
		Login: &bitwarden.Login{Username: &inputUsername},
		Fields: []bitwarden.Field{
			{Name: "username", Value: "mallory", Type: 0},
			{Name: "label", Value: "fake", Type: 0},
		},
	}

	// Act
	actualAttrs := ItemToAttributes(inputItem)

	// Assert
	if actualAttrs[AttrUsername] != "alice" {
		t.Errorf("expected username 'alice', got %q", actualAttrs[AttrUsername])
	}
	if actualAttrs["label"] != "real" {
		t.Errorf("expected label 'real', got %q", actualAttrs["label"])
	}
}

func TestReplaceItemAttributes(t *testing.T) {
	// Arrange
	inputUsername := "a"
	inputItem := &bitwarden.Item{
		Login: &bitwarden.Login{
			Username: &inputUsername,
			URIs:     []bitwarden.URI{{URI: "https://old.example"}, {URI: "https://keep.example"}},
		},
		Fields: []bitwarden.Field{
			{Name: "app", Value: "x", Type: 0},
			{Name: "stale", Value: "y", Type: 0},
			{Name: "pin", Value: "1", Type: 1},
		},
	}
	expectedURIs := []string{"https://new.example", "https://keep.example"}

	// Act
	ReplaceItemAttributes(inputItem, map[string]string{"service": "new.example", "app": "z"})

	// Assert
	if inputItem.Login.Username != nil {
		t.Errorf("expected nil username, got %q", *inputItem.Login.Username)
	}
	if len(inputItem.Login.URIs) != len(expectedURIs) {
		t.Fatalf("expected URIs %v, got %v", expectedURIs, inputItem.Login.URIs)
	}
	for i, expectedURI := range expectedURIs {
		if inputItem.Login.URIs[i].URI != expectedURI {
			t.Errorf("URI[%d]: expected %q, got %q", i, expectedURI, inputItem.Login.URIs[i].URI)
		}
	}
	actualText := map[string]string{}
	actualHidden := map[string]string{}
	for _, f := range inputItem.Fields {
		switch f.Type {
		case 0:
			actualText[f.Name] = f.Value
		case 1:
			actualHidden[f.Name] = f.Value
		}
	}
	if len(actualText) != 1 || actualText["app"] != "z" {
		t.Errorf("expected text fields {app:z}, got %v", actualText)
	}
	if actualHidden["pin"] != "1" {
		t.Errorf("expected hidden pin kept, got %v", actualHidden)
	}
}

func TestBuildURIFromAttributes_EmptyProtocol(t *testing.T) {
	// Arrange
	inputAttrs := map[string]string{"domain": "h.example", "protocol": ""}

	// Act
	actualURI := BuildURIFromAttributes(inputAttrs)

	// Assert
	if actualURI != "https://h.example" {
		t.Errorf("expected 'https://h.example', got %q", actualURI)
	}
}

func TestCreateThenSearchRoundTrip(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{Login: &bitwarden.Login{}}
	inputAttrs := map[string]string{"application": "org.app", "account": "me", "service": "svc.example", "username": "u"}

	// Act
	UpdateItemFromAttributes(inputItem, inputAttrs)
	actualMatch := MatchesAttributes(inputItem, inputAttrs)

	// Assert
	if !actualMatch {
		t.Errorf("expected created item to match its attributes, item: %+v", inputItem)
	}
}

func TestCreateThenSearchRoundTrip_EmptyURIComponents(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{Login: &bitwarden.Login{}}
	inputAttrs := map[string]string{"domain": "h.example", "protocol": "", "port": "", "username": "u"}

	// Act
	UpdateItemFromAttributes(inputItem, inputAttrs)
	actualMatch := MatchesAttributes(inputItem, inputAttrs)

	// Assert
	if !actualMatch {
		t.Errorf("expected created item to match its attributes, item URIs: %v", inputItem.Login.URIs)
	}
}

func TestItemToAttributes_EmptySchemaFieldUsesDefault(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{
		Login:  &bitwarden.Login{},
		Fields: []bitwarden.Field{{Name: AttrSchema, Value: "", Type: 0}},
	}

	// Act
	actualSchema := ItemToAttributes(inputItem)[AttrSchema]

	// Assert
	if actualSchema != SchemaGenericSecret {
		t.Errorf("expected %q, got %q", SchemaGenericSecret, actualSchema)
	}
}

func TestMatchesAttributes_OnlyTextFieldsMatch(t *testing.T) {
	tests := []struct {
		name          string
		inputType     int
		expectedMatch bool
	}{
		{"text field matches", 0, true},
		{"hidden field does not match", 1, false},
		{"boolean field does not match", 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			inputItem := &bitwarden.Item{
				Login:  &bitwarden.Login{},
				Fields: []bitwarden.Field{{Name: "secret", Value: "s3cr3t", Type: tt.inputType}},
			}
			inputAttrs := map[string]string{"secret": "s3cr3t"}

			// Act
			actualMatch := MatchesAttributes(inputItem, inputAttrs)

			// Assert
			if actualMatch != tt.expectedMatch {
				t.Errorf("expected %v, got %v", tt.expectedMatch, actualMatch)
			}
		})
	}
}

func TestBuildURIFromAttributes_ServiceWithEmptyScheme(t *testing.T) {
	// Arrange
	inputAttrs := map[string]string{"service": "://host"}

	// Act
	actualURI := BuildURIFromAttributes(inputAttrs)

	// Assert
	if actualURI != "https://host" {
		t.Errorf("expected 'https://host', got %q", actualURI)
	}
}

func textFields(item *bitwarden.Item) []bitwarden.Field {
	var fields []bitwarden.Field
	for _, f := range item.Fields {
		if f.Type == 0 {
			fields = append(fields, f)
		}
	}
	return fields
}

func TestReplaceItemAttributes_Cases(t *testing.T) {
	tests := []struct {
		name       string
		inputItem  func() *bitwarden.Item
		inputAttrs map[string]string
		validate   func(*testing.T, *bitwarden.Item)
	}{
		{
			name:       "username key sets username",
			inputItem:  func() *bitwarden.Item { return &bitwarden.Item{Login: &bitwarden.Login{}} },
			inputAttrs: map[string]string{"username": "u1"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if i.Login.Username == nil || *i.Login.Username != "u1" {
					t.Errorf("expected username 'u1', got %v", i.Login.Username)
				}
			},
		},
		{
			name:       "user key sets username",
			inputItem:  func() *bitwarden.Item { return &bitwarden.Item{Login: &bitwarden.Login{}} },
			inputAttrs: map[string]string{"user": "u2"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if i.Login.Username == nil || *i.Login.Username != "u2" {
					t.Errorf("expected username 'u2', got %v", i.Login.Username)
				}
			},
		},
		{
			name: "no service or domain removes first URI only",
			inputItem: func() *bitwarden.Item {
				return &bitwarden.Item{Login: &bitwarden.Login{URIs: []bitwarden.URI{{URI: "https://a.example"}, {URI: "https://b.example"}}}}
			},
			inputAttrs: map[string]string{"app": "x"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if len(i.Login.URIs) != 1 || i.Login.URIs[0].URI != "https://b.example" {
					t.Errorf("expected URIs [https://b.example], got %v", i.Login.URIs)
				}
			},
		},
		{
			name:       "schema preserved and reserved keys dropped",
			inputItem:  func() *bitwarden.Item { return &bitwarden.Item{Login: &bitwarden.Login{}} },
			inputAttrs: map[string]string{AttrSchema: SchemaNetworkPassword, "label": "l", "created": "1", "app": "x"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				expected := []bitwarden.Field{{Name: "app", Value: "x"}, {Name: AttrSchema, Value: SchemaNetworkPassword}}
				actual := textFields(i)
				if len(actual) != len(expected) {
					t.Fatalf("expected fields %v, got %v", expected, actual)
				}
				for idx := range expected {
					if actual[idx] != expected[idx] {
						t.Errorf("field %d: expected %v, got %v", idx, expected[idx], actual[idx])
					}
				}
			},
		},
		{
			name:       "nil login with only custom attrs stays nil",
			inputItem:  func() *bitwarden.Item { return &bitwarden.Item{} },
			inputAttrs: map[string]string{"app": "x"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				if i.Login != nil {
					t.Errorf("expected nil Login, got %+v", i.Login)
				}
			},
		},
		{
			name:       "fields appended in sorted order",
			inputItem:  func() *bitwarden.Item { return &bitwarden.Item{Login: &bitwarden.Login{}} },
			inputAttrs: map[string]string{"zeta": "1", "alpha": "2", "mid": "3", "beta": "4", AttrSchema: "s"},
			validate: func(t *testing.T, i *bitwarden.Item) {
				expected := []string{"alpha", "beta", "mid", AttrSchema, "zeta"}
				actual := textFields(i)
				if len(actual) != len(expected) {
					t.Fatalf("expected %v, got %v", expected, actual)
				}
				for idx, name := range expected {
					if actual[idx].Name != name {
						t.Errorf("field %d: expected %q, got %q", idx, name, actual[idx].Name)
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			actualItem := tt.inputItem()

			// Act
			ReplaceItemAttributes(actualItem, tt.inputAttrs)

			// Assert
			tt.validate(t, actualItem)
		})
	}
}

func TestMatchesAttributes_EmptyProtocolMatchesSchemelessURI(t *testing.T) {
	// Arrange
	inputItem := &bitwarden.Item{Login: &bitwarden.Login{URIs: []bitwarden.URI{{URI: "example.com"}}}}
	inputAttrs := map[string]string{"protocol": ""}

	// Act
	actualMatch := MatchesAttributes(inputItem, inputAttrs)

	// Assert
	if !actualMatch {
		t.Errorf("expected match for empty protocol against %q", "example.com")
	}
}

func TestBuildURIFromAttributes_EmptySchemeOnlyService(t *testing.T) {
	tests := []struct {
		name        string
		inputAttrs  map[string]string
		expectedURI string
	}{
		{"bare separator yields empty", map[string]string{"service": "://"}, ""},
		{"bare separator falls through to domain", map[string]string{"service": "://", "domain": "h"}, "https://h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			actualURI := BuildURIFromAttributes(tt.inputAttrs)

			// Assert
			if actualURI != tt.expectedURI {
				t.Errorf("expected %q, got %q", tt.expectedURI, actualURI)
			}
		})
	}
}
