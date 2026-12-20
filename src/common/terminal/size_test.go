package terminal

import "testing"

func TestModeForSizeUsesColumnAndRowBreakpoints(t *testing.T) {
	for _, test := range []struct {
		cols int
		rows int
		want SizeMode
	}{
		{39, 24, SizeModeMicro},
		{40, 9, SizeModeMicro},
		{40, 16, SizeModeMinimal},
		{60, 16, SizeModeCompact},
		{80, 24, SizeModeStandard},
		{120, 40, SizeModeWide},
		{200, 60, SizeModeUltrawide},
		{400, 80, SizeModeMassive},
	} {
		if got := ModeForSize(test.cols, test.rows); got != test.want {
			t.Errorf("ModeForSize(%d, %d) = %d; want %d", test.cols, test.rows, got, test.want)
		}
	}
}

func TestSizeModeFeaturesAdaptToAvailableSpace(t *testing.T) {
	if SizeModeMicro.ShowBorders() || SizeModeMicro.ShowSidebar() || SizeModeMicro.ShowIcons() {
		t.Fatal("micro mode should omit borders, sidebars, and icons")
	}
	if !SizeModeCompact.ShowBorders() || SizeModeCompact.ShowSidebar() {
		t.Fatal("compact mode should show borders and omit the sidebar")
	}
	if !SizeModeWide.ShowSidebar() || SizeModeWide.MaxTableColumns() != 10 {
		t.Fatal("wide mode should show the sidebar and support full tables")
	}
	if SizeModeMicro.MaxTableColumns() != 2 || SizeModeMinimal.MaxTableColumns() != 3 || SizeModeCompact.MaxTableColumns() != 4 || SizeModeStandard.MaxTableColumns() != 6 {
		t.Fatal("table column limits do not match their responsive modes")
	}
}
