package main

// Tests for the power-state parsing helpers and the reader's cache.

import (
	"strings"
	"testing"
	"time"
)

const pmsetBattSample = `Now drawing from 'Battery Power'
 -InternalBattery-0 (id=23265379)	53%; discharging; 2:35 remaining present: true
`

const pmsetBattACSample = `Now drawing from 'AC Power'
 -InternalBattery-0 (id=23265379)	98%; charging; 0:12 remaining present: true
`

const pmsetSettingsSample = `System Settings:
 lidwake              1
 lowpowermode         1
 standbydelay         10800
`

func TestPowerFactor(t *testing.T) {
	cases := map[PowerMode]int{
		PowerAC:       1,
		PowerUnknown:  1,
		PowerBattery:  3,
		PowerLowPower: 5,
	}
	for mode, want := range cases {
		if got := powerFactor(mode); got != want {
			t.Errorf("powerFactor(%q) = %d, want %d", mode, got, want)
		}
	}
}

func TestPmsetBatteryLine(t *testing.T) {
	line, ok := pmsetBatteryLine(pmsetBattSample)
	if !ok {
		t.Fatal("battery hint line not found")
	}
	if !strings.Contains(line, "53%") || !strings.Contains(line, "discharging") {
		t.Errorf("wrong hint line: %q", line)
	}
	if _, ok := pmsetBatteryLine("no battery lines here\nsecond line"); ok {
		t.Error("unexpected hint line match in plain output")
	}
	if _, ok := pmsetBatteryLine(pmsetBattACSample); !ok {
		t.Error("AC sample should still carry a battery hint line")
	}
}

func TestPmsetLowPower(t *testing.T) {
	if !pmsetLowPower(pmsetSettingsSample) {
		t.Error("lowpowermode 1 not detected")
	}
	off := strings.Replace(pmsetSettingsSample, "lowpowermode         1", "lowpowermode         0", 1)
	if pmsetLowPower(off) {
		t.Error("lowpowermode 0 flagged as on")
	}
	if pmsetLowPower("settings without the row\n") {
		t.Error("missing row flagged as on")
	}
}

func TestPowerReaderCache(t *testing.T) {
	calls := 0
	now := time.Unix(0, 0)
	p := &PowerReader{
		ttl: 30 * time.Second,
		now: func() time.Time { return now },
		read: func() PowerState {
			calls++
			return PowerState{Mode: PowerBattery}
		},
	}
	s1 := p.Snapshot()
	if s1.Mode != PowerBattery || s1.Factor != 3 {
		t.Fatalf("first snapshot wrong: %+v", s1)
	}
	now = now.Add(10 * time.Second)
	p.Snapshot() // within TTL: served from cache
	if calls != 1 {
		t.Fatalf("cache miss within TTL (reads: %d)", calls)
	}
	now = now.Add(25 * time.Second) // past TTL
	s2 := p.Snapshot()
	if calls != 2 {
		t.Fatalf("stale snapshot not refreshed (reads: %d)", calls)
	}
	if s2.Factor != 3 {
		t.Errorf("refreshed snapshot lost factor: %+v", s2)
	}
}

func TestPowerReaderUnknownStaysUnknown(t *testing.T) {
	p := &PowerReader{
		ttl:  time.Second,
		now:  time.Now,
		read: func() PowerState { return PowerState{Mode: PowerUnknown} },
	}
	for i := 0; i < 3; i++ {
		if st := p.Snapshot(); st.Mode != PowerUnknown || st.Factor != 1 {
			t.Fatalf("unknown mode must stay factor 1: %+v", st)
		}
	}
}
