package control

import (
	"slices"
	"testing"
)

func TestParseConfigEntries(t *testing.T) {
	entries, err := parseConfigEntries("A B= C=\"\" D=\"一 段\\\"值\" D=abc==\tE=1")
	want := []ConfigEntry{{"A", "", false}, {"B", "", true}, {"C", "", true}, {"D", "一 段\"值", true}, {"D", "abc==", true}, {"E", "1", true}}
	if err != nil || !slices.Equal(entries, want) {
		t.Fatal("配置参数顺序或引号有误", entries, err)
	}
	for _, line := range []string{"A=1 =3", "A=\"bad", "A=\"a\"tail", "A=\"\\n\"", "A=\"\\x00\"", "A=b\rX", "A=\"\\r\""} {
		if _, err := parseConfigEntries(line); err == nil {
			t.Errorf("应拒绝 %q", line)
		}
	}
}
