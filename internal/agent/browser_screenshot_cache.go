package agent

import (
	"time"

	"scanplatform/internal/webevidence"
)

type browserScreenshotTask struct {
	id      string
	attempt int
}
type browserScreenshotUpload struct {
	run, digest string
	created     time.Time
}

func (p *browserProcess) noteScreenshot(task Task, result webevidence.BrowserResult) {
	s := result.Screenshot
	if task.RunID == "" || s == nil || s.State != "complete" || s.Error != "" || len(s.PNG) == 0 || len(s.SHA256) != 64 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// ponytail: clearing a bounded metadata cache is safe; use LRU only if
	// more than 256 hot images per Agent make retransmission measurable.
	if p.screenshotCandidates == nil || len(p.screenshotCandidates) >= 256 {
		p.screenshotCandidates = map[browserScreenshotTask]browserScreenshotUpload{}
	}
	p.screenshotCandidates[browserScreenshotTask{task.ID, task.AttemptNo}] = browserScreenshotUpload{task.RunID, s.SHA256, time.Now()}
}

// Only a successful Control completion acknowledgement authorizes byte-free
// references. A queued batch or helper reply is never proof of durable storage.
func (p *browserProcess) screenshotUploaded(task Task) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := browserScreenshotTask{task.ID, task.AttemptNo}
	u, ok := p.screenshotCandidates[key]
	delete(p.screenshotCandidates, key)
	if !ok || u.run != task.RunID || time.Since(u.created) > 2*time.Minute {
		return
	}
	if p.uploadedScreenshots == nil || len(p.uploadedScreenshots) >= 256 {
		p.uploadedScreenshots = map[string]time.Time{}
	}
	p.uploadedScreenshots[u.run+"\x00"+u.digest] = time.Now()
}

func (p *browserProcess) referenceScreenshot(task Task, result *webevidence.BrowserResult) {
	s := result.Screenshot
	if task.RunID == "" || result.RenderSource == nil || result.RenderSource.Scope != task.RunID || s == nil || s.State != "complete" || len(s.PNG) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := task.RunID + "\x00" + s.SHA256
	accepted, ok := p.uploadedScreenshots[key]
	if !ok {
		return
	}
	if time.Since(accepted) > 2*time.Minute {
		delete(p.uploadedScreenshots, key)
		return
	}
	s.PNG = nil
	s.ReferenceOnly = true
}
