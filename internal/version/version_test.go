package version

import "testing"

func TestCompare(t *testing.T) {
	tests := []struct {
		name, old, new string
		want           Direction
	}{
		{"identical", "1.36.1", "1.36.1", Same},
		{"number grows past a digit boundary", "6.6.73", "6.6.110", Upgrade},
		{"number shrinks", "3.6.5", "3.6.2", Downgrade},
		{"date decides, commit hash ignored", "2024.03.29~eb9bcb64", "2025.07.23~49056d17", Upgrade},
		{"build counter decides, commit hash ignored", "1655~6df0e3d02a", "1665~29397011cc", Upgrade},
		{"leading zeros are numbers", "23.024.33244~34dee82", "25.292.66247~75e41cb", Upgrade},
		{"extra number is newer", "2.90", "2.90.1", Upgrade},
		{"package revision grows", "1.36.1-r1", "1.36.1-r2", Upgrade},
		{"same letters, number grows", "9.9p1", "9.9p2", Upgrade},
		{"longer than any integer type", "20240203000000000000000001", "20240203000000000000000002", Upgrade},

		{"test build comes before its release", "2.86test3", "2.86", Upgrade},
		{"going back to a test build", "2.86", "2.86test3", Downgrade},
		{"test build against a later patch release", "2.86test3", "2.86.1", Upgrade},
		{"release candidate comes before its release", "1.0~rc1", "1.0", Upgrade},
		{"newer test build", "2.87test1", "2.87test9", Upgrade},

		{"same date, different commits", "2024.03.29~eb9bcb64", "2024.03.29~49056d17", Unknown},
		{"unknown letters against final", "9.9", "9.9p1", Unknown},
		{"letter release", "1.1.1a", "1.1.1b", Unknown},
		{"two different pre-release words", "1.0-rc1", "1.0-test2", Unknown},
		{"trailing zero", "2.90", "2.90.0", Unknown},
		{"bare commit hashes", "6df0e3d02a", "29397011cc", Unknown},
		{"date scheme replaced by numbers", "2024.86", "1.0", Unknown},
		{"numbers replaced by a date scheme", "1.0", "20250419", Unknown},
		{"version missing", "", "1.0", Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Compare(tt.old, tt.new); got != tt.want {
				t.Fatalf("Compare(%q, %q) = %q, want %q", tt.old, tt.new, got, tt.want)
			}
		})
	}
}
