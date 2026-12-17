package pwaudit

import (
	"fmt"
	"strings"
	"testing"
)

// secretsdump -pwd-last-set adds a (pwdLastSet=...) group, before the
// (status=...) of -user-status when both are given. Every account is read,
// and the status is still taken from among the groups.
func TestLoadReadsSecretsdumpSuffixGroups(t *testing.T) {
	var b strings.Builder
	fmt.Fprintf(&b, "CORP\\sam:1101:%s:%s:::\n", emptyLM, nt("a"))
	fmt.Fprintf(&b, "CORP\\pat:1102:%s:%s::: (pwdLastSet=2026-11-02 08:15)\n", emptyLM, nt("b"))
	fmt.Fprintf(&b, "CORP\\gina:1103:%s:%s::: (pwdLastSet=never) (status=Disabled)\n", emptyLM, nt("c"))
	e, err := Load(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Accounts) != 3 || e.Unreadable != 0 {
		t.Fatalf("accounts %d, unreadable %d", len(e.Accounts), e.Unreadable)
	}
	for _, a := range e.Accounts {
		if a.Disabled != (a.Name == "gina") {
			t.Errorf("%s: disabled = %v", a.Name, a.Disabled)
		}
	}
}

// Only <name>_history<N> is a password-history entry. An account whose
// name merely contains _history is audited.
func TestLoadKeepsAccountsNamedLikeHistory(t *testing.T) {
	var b strings.Builder
	fmt.Fprintf(&b, "CORP\\svc_history_reader:1101:%s:%s:::\n", emptyLM, nt("Password1"))
	fmt.Fprintf(&b, "CORP\\svc_history_reader_history0:1101:%s:%s:::\n", emptyLM, nt("Password0"))
	fmt.Fprintf(&b, "CORP\\alice_HISTORY12:1102:%s:%s:::\n", emptyLM, nt("Password0"))
	e, err := Load(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Accounts) != 1 || e.Accounts[0].Name != "svc_history_reader" || e.History != 2 {
		t.Fatalf("accounts %+v, history %d", e.Accounts, e.History)
	}
}
