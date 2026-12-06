package webevidence

import (
	"net/http"
	"testing"
)

func TestReadOnlyResponseRejectsStateAndVaryStar(t *testing.T) {
	for _, h := range []http.Header{{"set-cookie": {"session=value"}}, {"Vary": {"Accept, *"}}, {"CACHE-CONTROL": {"PUBLIC", "No-Store"}}, {"Cache-Control": {"private=Set-Cookie"}}} {
		if ReadOnlyResponse(h) {
			t.Fatalf("accepted stateful headers %v", h)
		}
	}
	if !ReadOnlyResponse(http.Header{"Vary": {"Accept-Language"}, "Cache-Control": {"public, max-age=60"}}) {
		t.Fatal("rejected stateless response with an exact request-header identity")
	}
}
