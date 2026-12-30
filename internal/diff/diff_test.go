package diff

import (
	"reflect"
	"testing"

	"github.com/amritraj7237/fwdiff/internal/identity"
	"github.com/amritraj7237/fwdiff/internal/sbom"
)

func bom(pairs ...string) *sbom.SBOM {
	b := &sbom.SBOM{}
	for i := 0; i < len(pairs); i += 2 {
		b.Components = append(b.Components, sbom.Component{Name: pairs[i], Version: pairs[i+1]})
	}
	return b
}

func kinds(r Result) map[string]Kind {
	out := map[string]Kind{}
	for _, c := range r.Changes {
		out[c.Name+" "+c.Old+">"+c.New] = c.Kind
	}
	return out
}

func TestCompareClassifiesEveryKindOfChange(t *testing.T) {
	got := Compare(
		bom("same", "1", "up", "1.9", "down", "2", "gone", "1", "snapshot", "2024.01.01~aaaaaaa"),
		bom("same", "1", "up", "1.10", "down", "1", "fresh", "1", "snapshot", "2024.01.01~bbbbbbb"),
	)
	want := map[string]Kind{
		"up 1.9>1.10": Upgraded, "down 2>1": Downgraded, "gone 1>": Removed, "fresh >1": Added,
		"snapshot 2024.01.01~aaaaaaa>2024.01.01~bbbbbbb": Changed,
	}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Errorf("changes = %v\nwant      %v", kinds(got), want)
	}
	if got.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", got.Unchanged)
	}
}

func TestCompareDoesNotPairDuplicateNamesByGuessing(t *testing.T) {
	// Version 1.3 is on both sides. That leaves two old and two new copies, and
	// nothing in the files says which old copy became which new one.
	got := Compare(bom("zlib", "1.2", "zlib", "1.3", "zlib", "1.4"), bom("zlib", "1.3", "zlib", "1.5", "zlib", "1.6"))
	want := map[string]Kind{"zlib 1.2>": Removed, "zlib 1.4>": Removed, "zlib >1.5": Added, "zlib >1.6": Added}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Errorf("changes = %v\nwant      %v", kinds(got), want)
	}
}

func TestCompareCarriesIdentityOfTheNewVersion(t *testing.T) {
	old := &sbom.SBOM{Components: []sbom.Component{{Name: "kmod-ppp", Version: "6.6.73"}}}
	new := &sbom.SBOM{Components: []sbom.Component{{Name: "kmod-ppp", Version: "6.6.110", CPE: "cpe:/o:linux:linux_kernel:6.6.110"}}}
	if got := Compare(old, new).Changes[0].Identity; got != identity.Matchable {
		t.Errorf("identity = %q, want %q", got, identity.Matchable)
	}
}

func TestCompareRealOpenWrtReleases(t *testing.T) {
	load := func(v string) *sbom.SBOM {
		b, err := sbom.Load("../../testdata/openwrt-" + v + "-ath79-generic.bom.cdx.json")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	got := Compare(load("24.10.0"), load("24.10.4"))
	count := map[Kind]int{}
	for _, c := range got.Changes {
		count[c.Kind]++
	}
	if want := map[Kind]int{Upgraded: 90}; !reflect.DeepEqual(count, want) || got.Unchanged != 50 {
		t.Errorf("changes = %v, unchanged = %d; want %v and 50", count, got.Unchanged, want)
	}
}
