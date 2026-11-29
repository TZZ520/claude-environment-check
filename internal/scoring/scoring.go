package scoring

import "claude-environment-check/internal/model"

// Apply 只统计已有结论的检查权重。每项是否成功仍由其状态单独表示。
func Apply(r *model.Report) {
	total, known := 0, 0
	for _, check := range r.Checks {
		if check.Weight <= 0 {
			continue
		}
		total += check.Weight
		if check.Status == model.Pass || check.Status == model.Warn || check.Status == model.Fail {
			known += check.Weight
		}
	}
	r.Coverage = 0
	if total > 0 {
		r.Coverage = known * 100 / total
	}
}
