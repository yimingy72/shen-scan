package agent

import (
	"strings"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestScreenshotReferencesRequireAcceptedRunAndAttempt(t *testing.T) {
	var p browserProcess
	task := Task{ID: "source", RunID: "run", AttemptNo: 1}
	shot := func() webevidence.BrowserResult {
		return webevidence.BrowserResult{RenderSource: &webevidence.RenderSource{Scope: "run"}, Screenshot: &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, PNG: []byte("pixels"), SHA256: strings.Repeat("a", 64)}}
	}
	p.noteScreenshot(task, shot())
	before := shot()
	p.referenceScreenshot(task, &before)
	if len(before.Screenshot.PNG) == 0 {
		t.Fatal("unacknowledged image became reference")
	}
	wrong := task
	wrong.AttemptNo = 2
	p.screenshotUploaded(wrong)
	before = shot()
	p.referenceScreenshot(task, &before)
	if len(before.Screenshot.PNG) == 0 {
		t.Fatal("another attempt acknowledged image")
	}
	p.screenshotUploaded(task)
	after := shot()
	p.referenceScreenshot(task, &after)
	if len(after.Screenshot.PNG) != 0 || !after.Screenshot.ReferenceOnly {
		t.Fatal("durable image did not become reference")
	}
	other := task
	other.RunID = "other"
	before = shot()
	p.referenceScreenshot(other, &before)
	if len(before.Screenshot.PNG) == 0 {
		t.Fatal("image reference crossed run")
	}
}
