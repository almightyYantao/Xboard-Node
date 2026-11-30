package limiter

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

// The panel lists one entry per credential, so a user signed in on two
// devices appears twice with the same ID. Both credentials must be subject
// to that user's limits. Indexed by one-entry-per-user, only one of them
// was, and connections made with the other had no limit at all.
func twoDevices() []model.UserSpec {
	return []model.UserSpec{
		{ID: 1, UUID: "device-a", SpeedLimit: 10, DeviceLimit: 2},
		{ID: 1, UUID: "device-b", SpeedLimit: 10, DeviceLimit: 2},
		{ID: 2, UUID: "other", SpeedLimit: 0, DeviceLimit: 0},
	}
}

func TestDeviceLimitAppliesToEveryCredentialOfAUser(t *testing.T) {
	l := New()
	l.UpdateUsers(twoDevices())
	for _, uuid := range []string{"device-a", "device-b"} {
		if limit, ok := l.GetDeviceLimitByUUID(uuid); !ok || limit != 2 {
			t.Fatalf("%s: device limit = %d (found=%v), want 2", uuid, limit, ok)
		}
	}
	if _, ok := l.GetDeviceLimitByUUID("other"); ok {
		t.Fatal("a user without a device limit got one")
	}
}

func TestSpeedLimitAppliesToEveryCredentialAndIsSharedPerUser(t *testing.T) {
	l := New()
	l.UpdateUsers(twoDevices())
	st := NewSpeedTracker(l)
	st.UpdateBuckets()

	a, b := st.GetLimiter("device-a"), st.GetLimiter("device-b")
	if a == nil || b == nil {
		t.Fatalf("a credential has no speed limit: device-a=%v device-b=%v", a, b)
	}
	// One bucket per user: two devices share the allowance, they do not each
	// get their own.
	if a != b {
		t.Fatal("the two credentials of one user got separate speed buckets")
	}
	if st.GetLimiter("other") != nil {
		t.Fatal("an unlimited user got a speed limit")
	}
}

func TestRevokedCredentialLosesItsIndexEntries(t *testing.T) {
	l := New()
	l.UpdateUsers(twoDevices())
	st := NewSpeedTracker(l)
	st.UpdateBuckets()

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "device-b", SpeedLimit: 10, DeviceLimit: 2}})
	st.UpdateBuckets()
	if _, ok := l.GetDeviceLimitByUUID("device-a"); ok {
		t.Fatal("a revoked credential is still indexed for the device limit")
	}
	if st.GetLimiter("device-a") != nil {
		t.Fatal("a revoked credential still resolves to a speed bucket")
	}
	if st.GetLimiter("device-b") == nil {
		t.Fatal("the remaining credential lost its speed limit")
	}
}
