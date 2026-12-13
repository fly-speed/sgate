package aclservice

import "testing"

func TestCPUAffinityConfiguration(t *testing.T) {
	for _, value := range []string{"", "-1", "0", "1", "1023"} {
		if err := ValidateCPUAffinity(value); err != nil {
			t.Fatal(value, err)
		}
	}
	for _, value := range []string{"-2", "1024", "1,2", "1-3", "auto", "x"} {
		if err := ValidateCPUAffinity(value); err == nil {
			t.Fatal("invalid CPU accepted", value)
		}
	}
	if err := ApplyCPUAffinity(""); err != nil {
		t.Fatal(err)
	}
	if err := ApplyCPUAffinity("-1"); err != nil {
		t.Fatal(err)
	}
}

func TestTimerSlackRange(t *testing.T) {
	for _, v := range []string{"", "0", "500", "1000", "2000"} {
		if _, err := TimerSlackUS(v); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"-1", "2001", "0.5", "1ms"} {
		if _, err := TimerSlackUS(v); err == nil {
			t.Fatal(v)
		}
	}
	if err := ApplyTimerSlack(""); err != nil {
		t.Fatal(err)
	}
}
