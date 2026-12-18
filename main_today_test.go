package main

import (
	"testing"
	"time"
)

func TestStoreTodayStart_BordasBRT(t *testing.T) {
	cases := []struct {
		name string
		now  string
		want string
	}{
		{name: "23:59 BRT do dia 29", now: "2026-10-30T02:59:59Z", want: "2026-10-29T03:00:00Z"},
		{name: "00:00 BRT", now: "2026-10-30T03:00:00Z", want: "2026-10-30T03:00:00Z"},
		{name: "21:00 BRT do dia 29", now: "2026-10-30T00:00:00Z", want: "2026-10-29T03:00:00Z"},
		{name: "23:30 UTC", now: "2026-10-30T23:30:00Z", want: "2026-10-30T03:00:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			want, err := time.Parse(time.RFC3339, tc.want)
			if err != nil {
				t.Fatal(err)
			}
			got := storeTodayStart(now)
			if !got.Equal(want) {
				t.Fatalf("storeTodayStart(%s) = %s, quero %s", tc.now, got.Format(time.RFC3339), tc.want)
			}
			if got.Location() != now.Location() {
				t.Fatalf("Location = %v, quero %v", got.Location(), now.Location())
			}
		})
	}
}
