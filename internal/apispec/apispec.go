// Package apispec holds a server's answers to openapi.yaml. Only tests use
// it. It knows as much of OpenAPI as that file does: references, the types,
// required and unknown properties, enum, const, pattern and date-time.
package apispec

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type object = map[string]any

// Spec is the API description.
type Spec struct{ root object }

// Load reads the description from a file.
func Load(path string) (*Spec, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a path the test names
	if err != nil {
		return nil, err
	}
	var root object
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	return &Spec{root: root}, nil
}

// Operations lists every operation as "METHOD /path/{parameter}", sorted.
func (s *Spec) Operations() []string {
	var out []string
	for path, item := range s.paths() {
		for method := range item.(object) {
			out = append(out, strings.ToUpper(method)+" "+path)
		}
	}
	sort.Strings(out)
	return out
}

// ErrorCodes lists every error code.
func (s *Spec) ErrorCodes() []string {
	var out []string
	for _, code := range s.resolve(object{"$ref": "#/components/schemas/ErrorCode"})["enum"].([]any) {
		out = append(out, code.(string))
	}
	return out
}

// Check compares an answer with what the description says about it.
func (s *Spec) Check(method, path string, status int, header http.Header, body []byte) error {
	operation := s.operation(method, path)
	if operation == nil {
		// Not in the API: the server's own 404 or 405, in the shape of an error.
		return s.checkBody(object{"$ref": "#/components/schemas/Error"}, body)
	}
	responses := operation["responses"].(object)
	declared, ok := responses[fmt.Sprint(status)]
	if !ok {
		return fmt.Errorf("status %d is not described", status)
	}
	response := s.resolve(declared.(object))
	headers, _ := response["headers"].(object)
	for name, declared := range headers {
		value := header.Get(name)
		if value == "" {
			return fmt.Errorf("status %d comes without %s", status, name)
		}
		schema := s.resolve(declared.(object)["schema"].(object))
		if schema["format"] == "date-time" {
			if err := s.checkValue(schema, value, name); err != nil {
				return err
			}
		}
	}
	content, _ := response["content"].(object)
	if len(content) == 0 {
		if len(body) != 0 {
			return fmt.Errorf("status %d has a body that is not described: %.200s", status, body)
		}
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("status %d: Content-Type %q: %w", status, header.Get("Content-Type"), err)
	}
	media, ok := content[mediaType]
	if !ok {
		return fmt.Errorf("status %d: Content-Type %q is not described", status, mediaType)
	}
	schema, ok := media.(object)["schema"]
	if !ok {
		return nil
	}
	return s.checkBody(schema.(object), body)
}

func (s *Spec) paths() object { return s.root["paths"].(object) }

// operation finds the operation a request belongs to. A path without
// parameters goes before one with them.
func (s *Spec) operation(method, path string) object {
	path, _, _ = strings.Cut(path, "?")
	method = strings.ToLower(method)
	var found object
	best := math.MaxInt
	for template, item := range s.paths() {
		operation, ok := item.(object)[method]
		if !ok || !matches(template, path) {
			continue
		}
		if parameters := strings.Count(template, "{"); parameters < best {
			found, best = operation.(object), parameters
		}
	}
	return found
}

func matches(template, path string) bool {
	want, got := strings.Split(template, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if !strings.HasPrefix(want[i], "{") && want[i] != got[i] {
			return false
		}
	}
	return true
}

// resolve follows a reference within the file.
func (s *Spec) resolve(node object) object {
	for {
		ref, ok := node["$ref"].(string)
		if !ok {
			return node
		}
		node = s.root
		for name := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
			next, ok := node[name].(object)
			if !ok {
				panic("openapi.yaml: " + ref + " leads nowhere")
			}
			node = next
		}
	}
}

func (s *Spec) checkBody(schema object, body []byte) error {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return fmt.Errorf("body %.200s: %w", body, err)
	}
	return s.checkValue(schema, value, "body")
}

func (s *Spec) checkValue(schema object, value any, at string) error {
	schema = s.resolve(schema)
	if want, ok := schema["const"]; ok && fmt.Sprint(want) != fmt.Sprint(value) {
		return fmt.Errorf("%s is %v, not %v", at, value, want)
	}
	if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, value) {
		return fmt.Errorf("%s is %v, which is not one of %v", at, value, enum)
	}
	switch schema["type"] {
	case "string":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s is %T, not a string", at, value)
		}
		if pattern, ok := schema["pattern"].(string); ok && !regexp.MustCompile(pattern).MatchString(text) {
			return fmt.Errorf("%s does not match %s", at, pattern)
		}
		if schema["format"] == "date-time" {
			if _, err := time.Parse(time.RFC3339, text); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}
	case "integer":
		if number, ok := value.(float64); !ok || number != math.Trunc(number) {
			return fmt.Errorf("%s is %v, not an integer", at, value)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s is %T, not a boolean", at, value)
		}
	case "array":
		items, ok := value.([]any)
		if !ok {
			return fmt.Errorf("%s is %T, not an array", at, value)
		}
		for i, item := range items {
			if err := s.checkValue(schema["items"].(object), item, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case "object":
		return s.checkObject(schema, value, at)
	}
	return nil
}

func (s *Spec) checkObject(schema object, value any, at string) error {
	fields, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s is %T, not an object", at, value)
	}
	required, _ := schema["required"].([]any)
	var errs []error
	for _, name := range required {
		if _, ok := fields[name.(string)]; !ok {
			errs = append(errs, fmt.Errorf("%s has no %s", at, name))
		}
	}
	properties, _ := schema["properties"].(object)
	for name, field := range fields {
		property, ok := properties[name]
		if !ok {
			errs = append(errs, fmt.Errorf("%s.%s is not described", at, name))
			continue
		}
		errs = append(errs, s.checkValue(property.(object), field, at+"."+name))
	}
	return errors.Join(errs...)
}
