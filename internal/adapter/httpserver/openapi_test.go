package httpserver

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/labstack/echo/v5"

	"github.com/secretli/server/internal/apispec"
	"github.com/secretli/server/internal/platform/config"
)

func loadSpec(t *testing.T) *apispec.Spec {
	t.Helper()
	spec, err := apispec.Load("../../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestOpenAPIDescribesEveryRoute(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})
	parameter := regexp.MustCompile(`:(\w+)`)
	var served []string
	for _, route := range app.echo.Router().Routes() {
		if route.Method == echo.RouteNotFound {
			continue // a group's own 404, not part of the API
		}
		served = append(served, route.Method+" "+parameter.ReplaceAllString(route.Path, "{$1}"))
	}
	described := loadSpec(t).Operations()
	for _, operation := range served {
		if !slices.Contains(described, operation) {
			t.Errorf("openapi.yaml lacks %s", operation)
		}
	}
	for _, operation := range described {
		if !slices.Contains(served, operation) {
			t.Errorf("openapi.yaml describes %s, which the server does not have", operation)
		}
	}
}

func TestOpenAPIListsEveryErrorCode(t *testing.T) {
	source, err := os.ReadFile("../../platform/errors/codes.go")
	if err != nil {
		t.Fatal(err)
	}
	var defined []string
	for _, match := range regexp.MustCompile(`Code\s+= "(\w+)"`).FindAllStringSubmatch(string(source), -1) {
		defined = append(defined, match[1])
	}
	described := loadSpec(t).ErrorCodes()
	slices.Sort(defined)
	slices.Sort(described)
	if len(defined) == 0 || !slices.Equal(defined, described) {
		t.Errorf("codes.go defines\n%v\nopenapi.yaml lists\n%v", defined, described)
	}
}
