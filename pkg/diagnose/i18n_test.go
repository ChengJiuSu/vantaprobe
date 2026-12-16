package diagnose_test

import (
	"strings"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestLocalizeReport_ZHAndRU(t *testing.T) {
	base := func() *model.DiagReport {
		return &model.DiagReport{
			Results: []model.TargetDiagResult{
				{
					Target: model.DiagTarget{Host: "login.game.test"},
					Verdicts: []model.Verdict{
						{Code: model.VerdictTLSDPISNIRST, Summary: "EN summary"},
					},
				},
			},
		}
	}

	zh := base()
	diagnose.LocalizeReport(zh, "zh")
	if !strings.Contains(zh.Results[0].Verdicts[0].Summary, "DPI") || !strings.Contains(zh.Results[0].Verdicts[0].Summary, "阻断") {
		t.Fatalf("expected Chinese summary, got %q", zh.Results[0].Verdicts[0].Summary)
	}
	if zh.Results[0].Verdicts[0].Code != model.VerdictTLSDPISNIRST {
		t.Fatalf("verdict code must stay canonical English enum")
	}

	ru := base()
	diagnose.LocalizeReport(ru, "ru")
	if !strings.Contains(ru.Results[0].Verdicts[0].Summary, "блокировка TLS DPI") {
		t.Fatalf("expected Russian summary, got %q", ru.Results[0].Verdicts[0].Summary)
	}
}
