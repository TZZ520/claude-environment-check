package scoring

import (
	"claude-environment-check/internal/model"
	"encoding/json"
	"strings"
	"testing"
)

func TestCoverageAndNoLocaleScore(t *testing.T) {
	r := model.Report{Platform: model.Platform{Locale: "zh-CN", Timezone: "Asia/Shanghai", CodePage: "936"}, Checks: []model.Check{{Status: model.Pass, Weight: 40}, {Status: model.Unknown, Weight: 60}}}
	Apply(&r)
	if r.Coverage != 40 {
		t.Fatalf("coverage = %d", r.Coverage)
	}
	r.Checks[1].Status = model.Pass
	Apply(&r)
	b, err := json.Marshal(r)
	if err != nil || r.Coverage != 100 || strings.Contains(string(b), "_score") {
		t.Fatalf("locale affected report: %s", b)
	}
}
