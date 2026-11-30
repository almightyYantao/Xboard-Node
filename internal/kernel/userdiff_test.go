package kernel

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func ids(users []model.UserSpec) []string {
	out := make([]string, 0, len(users))
	for _, u := range users {
		out = append(out, u.UUID)
	}
	return out
}

func u(id int, uuid string) model.UserSpec { return model.UserSpec{ID: id, UUID: uuid} }

func TestUserDiff_PlainAddAndRemove(t *testing.T) {
	add, remove := UserDiff([]model.UserSpec{u(1, "a"), u(2, "b")}, []model.UserSpec{u(2, "b"), u(3, "c")})
	if len(add) != 1 || add[0].UUID != "c" || len(remove) != 1 || remove[0].UUID != "a" {
		t.Fatalf("add=%v remove=%v", ids(add), ids(remove))
	}
}

func TestUserDiff_UUIDChangeIsRemoveThenAdd(t *testing.T) {
	add, remove := UserDiff([]model.UserSpec{u(1, "old")}, []model.UserSpec{u(1, "new")})
	if len(add) != 1 || add[0].UUID != "new" || len(remove) != 1 || remove[0].UUID != "old" {
		t.Fatalf("add=%v remove=%v", ids(add), ids(remove))
	}
}

// One user, two devices, each with its own credential. The first one signs
// out. Keyed by ID alone this was invisible: the user "still exists" and the
// entry that happened to be compared still matched, so the inbound was never
// reloaded and the signed-out credential kept working.
func TestUserDiff_OneOfTwoCredentialsOfTheSameUserIsRevoked(t *testing.T) {
	old := []model.UserSpec{u(1, "device-a"), u(1, "device-b")}
	for _, tc := range []struct {
		name string
		kept string
		gone string
	}{
		{"the first listed is revoked", "device-b", "device-a"},
		{"the last listed is revoked", "device-a", "device-b"},
	} {
		add, remove := UserDiff(old, []model.UserSpec{u(1, tc.kept)})
		if len(add) != 0 || len(remove) != 1 || remove[0].UUID != tc.gone {
			t.Fatalf("%s: add=%v remove=%v, want only %s removed", tc.name, ids(add), ids(remove), tc.gone)
		}
	}
}

func TestUserDiff_SecondCredentialForAnExistingUserIsAdded(t *testing.T) {
	add, remove := UserDiff([]model.UserSpec{u(1, "device-a")}, []model.UserSpec{u(1, "device-a"), u(1, "device-b")})
	if len(add) != 1 || add[0].UUID != "device-b" || len(remove) != 0 {
		t.Fatalf("add=%v remove=%v", ids(add), ids(remove))
	}
}

func TestUserDiff_SameSetInAnotherOrderIsNoChange(t *testing.T) {
	add, remove := UserDiff(
		[]model.UserSpec{u(1, "device-a"), u(1, "device-b")},
		[]model.UserSpec{u(1, "device-b"), u(1, "device-a")})
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("add=%v remove=%v, want no change", ids(add), ids(remove))
	}
}

func TestComputeHash_DoesNotDependOnTheOrderOfOneUsersCredentials(t *testing.T) {
	nc := &model.NodeSpec{}
	a := ComputeHash(nc, []model.UserSpec{u(1, "device-a"), u(1, "device-b"), u(2, "x")})
	b := ComputeHash(nc, []model.UserSpec{u(2, "x"), u(1, "device-b"), u(1, "device-a")})
	if a != b {
		t.Fatal("the same credentials in another order produced a different hash")
	}
}
