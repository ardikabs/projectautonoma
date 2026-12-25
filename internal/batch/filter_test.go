package batch

import (
	"slices"
	"testing"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/cgroups"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/podmeta"
)

func TestFilterAllow(t *testing.T) {
	tests := []struct {
		name   string
		filter Filter
		ns     string
		path   string
		want   bool
	}{
		{
			name:   "empty filter allows everything including node scope",
			filter: Filter{},
			ns:     "",
			path:   "",
			want:   true,
		},
		{
			name:   "exclude namespace drops matching pod",
			filter: Filter{ExcludeNamespaces: []string{"kube-system"}},
			ns:     "kube-system",
			path:   "/kubepods/pod1/c1",
			want:   false,
		},
		{
			name:   "exclude namespace keeps non-pod workload",
			filter: Filter{ExcludeNamespaces: []string{"kube-system"}},
			ns:     "",
			path:   "/system.slice/sshd.service",
			want:   true,
		},
		{
			name:   "include namespace keeps matching pod",
			filter: Filter{IncludeNamespaces: []string{"shop", "payments"}},
			ns:     "shop",
			path:   "/kubepods/pod1/c1",
			want:   true,
		},
		{
			name:   "include namespace drops non-matching pod",
			filter: Filter{IncludeNamespaces: []string{"shop"}},
			ns:     "default",
			path:   "/kubepods/pod1/c1",
			want:   false,
		},
		{
			name:   "include namespace drops non-pod workload without namespace",
			filter: Filter{IncludeNamespaces: []string{"shop"}},
			ns:     "",
			path:   "/system.slice/sshd.service",
			want:   false,
		},
		{
			name:   "include namespace drops node scope",
			filter: Filter{IncludeNamespaces: []string{"shop"}},
			ns:     "",
			path:   "",
			want:   false,
		},
		{
			name: "exclude namespace wins over include namespace",
			filter: Filter{
				IncludeNamespaces: []string{"shop", "kube-system"},
				ExcludeNamespaces: []string{"kube-system"},
			},
			ns:   "kube-system",
			path: "/kubepods/pod1/c1",
			want: false,
		},
		{
			name:   "include cgroup prefix keeps matching path",
			filter: Filter{IncludeCgroupPrefixes: []string{"/system.slice/"}},
			ns:     "",
			path:   "/system.slice/sshd.service",
			want:   true,
		},
		{
			name:   "include cgroup prefix drops non-matching path",
			filter: Filter{IncludeCgroupPrefixes: []string{"/system.slice/"}},
			ns:     "shop",
			path:   "/kubepods/pod1/c1",
			want:   false,
		},
		{
			name:   "include cgroup prefix drops node scope with empty path",
			filter: Filter{IncludeCgroupPrefixes: []string{"/"}},
			ns:     "",
			path:   "",
			want:   false,
		},
		{
			name: "exclude cgroup prefix wins over include cgroup prefix",
			filter: Filter{
				IncludeCgroupPrefixes: []string{"/kubepods/"},
				ExcludeCgroupPrefixes: []string{"/kubepods/besteffort/"},
			},
			ns:   "shop",
			path: "/kubepods/besteffort/pod1/c1",
			want: false,
		},
		{
			name: "combined include namespace and exclude cgroup prefix",
			filter: Filter{
				IncludeNamespaces:     []string{"shop"},
				ExcludeCgroupPrefixes: []string{"/kubepods/besteffort/"},
			},
			ns:   "shop",
			path: "/kubepods/burstable/pod1/c1",
			want: true,
		},
		{
			name: "combined include namespace and exclude cgroup prefix drops excluded prefix",
			filter: Filter{
				IncludeNamespaces:     []string{"shop"},
				ExcludeCgroupPrefixes: []string{"/kubepods/besteffort/"},
			},
			ns:   "shop",
			path: "/kubepods/besteffort/pod1/c1",
			want: false,
		},
		{
			name: "combined include namespace and include cgroup prefix requires both",
			filter: Filter{
				IncludeNamespaces:     []string{"shop"},
				IncludeCgroupPrefixes: []string{"/kubepods/burstable/"},
			},
			ns:   "shop",
			path: "/kubepods/besteffort/pod1/c1",
			want: false,
		},
		{
			name: "exclude namespace wins over include cgroup prefix",
			filter: Filter{
				ExcludeNamespaces:     []string{"kube-system"},
				IncludeCgroupPrefixes: []string{"/kubepods/"},
			},
			ns:   "kube-system",
			path: "/kubepods/burstable/pod1/c1",
			want: false,
		},
		{
			name: "empty and whitespace-only strings in filter slices are ignored",
			filter: Filter{
				IncludeNamespaces:     []string{"", "   "},
				ExcludeNamespaces:     []string{"\t"},
				IncludeCgroupPrefixes: []string{"  "},
				ExcludeCgroupPrefixes: []string{""},
			},
			ns:   "",
			path: "",
			want: true,
		},
		{
			name:   "cgroup prefix boundary does not match sibling prefix",
			filter: Filter{ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"}},
			ns:     "shop",
			path:   "/kubepods/besteffort-custom/pod1/c1",
			want:   true,
		},
		{
			name:   "cgroup prefix exact path matches",
			filter: Filter{ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"}},
			ns:     "shop",
			path:   "/kubepods/besteffort",
			want:   false,
		},
		{
			name:   "cgroup prefix trailing slash normalized",
			filter: Filter{IncludeCgroupPrefixes: []string{"/kubepods/besteffort/"}},
			ns:     "shop",
			path:   "/kubepods/besteffort",
			want:   true,
		},
		{
			name:   "cgroup prefix missing leading slash and surrounding whitespace normalized",
			filter: Filter{IncludeCgroupPrefixes: []string{"  kubepods/burstable/  "}},
			ns:     "shop",
			path:   "/kubepods/burstable/pod1/c1",
			want:   true,
		},
		{
			name:   "namespace whitespace trimmed",
			filter: Filter{IncludeNamespaces: []string{"  shop  "}},
			ns:     "shop",
			path:   "/kubepods/burstable/pod1/c1",
			want:   true,
		},
		{
			name:   "root prefix matches any non-empty cgroup path",
			filter: Filter{IncludeCgroupPrefixes: []string{"/"}},
			ns:     "",
			path:   "/system.slice/sshd.service",
			want:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.filter.Allow(tc.ns, tc.path); got != tc.want {
				t.Errorf("Allow(%q, %q) = %v, want %v", tc.ns, tc.path, got, tc.want)
			}
		})
	}
}

func TestBuildFilteredFullDirectives(t *testing.T) {
	uidShopBurst := "aaaaaaaa-0000-4000-8000-000000000001"
	uidShopBest := "aaaaaaaa-0000-4000-8000-000000000002"
	uidSys := "bbbbbbbb-0000-4000-8000-000000000003"
	uidUnknown := "cccccccc-0000-4000-8000-000000000004"

	shopBurstRel := "kubepods/burstable/pod" + uidShopBurst + "/11" + testCtr[2:]
	shopBestRel := "kubepods/besteffort/pod" + uidShopBest + "/22" + testCtr[2:]
	sysRel := "kubepods/burstable/pod" + uidSys + "/33" + testCtr[2:]
	unknownRel := "kubepods/burstable/pod" + uidUnknown + "/44" + testCtr[2:]
	unitRel := "system.slice/sshd.service"

	tr := newTree(t, shopBurstRel, shopBestRel, sysRel, unknownRel, unitRel)
	pods := podmeta.Static{
		uidShopBurst: {Namespace: "shop", Name: "cart-burst", ContainerNames: map[string]string{"11" + testCtr[2:]: "app"}},
		uidShopBest:  {Namespace: "shop", Name: "cart-best", ContainerNames: map[string]string{"22" + testCtr[2:]: "app"}},
		uidSys:       {Namespace: "kube-system", Name: "coredns", ContainerNames: map[string]string{"33" + testCtr[2:]: "coredns"}},
	}

	allRels := []string{shopBurstRel, shopBestRel, sysRel, unknownRel, unitRel}
	var flows []harvest.Flow
	for _, rel := range allRels {
		flows = append(flows, harvest.Flow{
			Key: abi.FlowKey{CgroupID: tr.ids[rel], Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 2, 3, 4)},
		})
	}
	// Node-scope event (cgroup_id = 0)
	events := []abi.PrecursorEvent{{KtimeNs: 10, CgroupID: 0, SignalKind: abi.SignalSkbDrop, ReasonCode: 5}}

	runCase := func(t *testing.T, filter Filter, wantIDs []uint64, wantNotSampled ...string) {
		t.Helper()
		fs := newFakeSamples()
		for _, rel := range allRels {
			fs.samples[tr.dir(rel)] = cgroups.Sample{CPUUsageUsec: 1}
		}
		meta, _ := testMeta(0)
		b := NewBuilder(meta, tr.res, pods, fs.read)
		out := b.BuildFiltered(Input{
			Window: harvest.Window{StartMono: 1, EndMono: 2},
			Flows:  flows,
			Events: events,
		}, filter)
		var gotIDs []uint64
		for _, w := range out[0].GetWorkloads() {
			gotIDs = append(gotIDs, w.GetCgroupId())
		}
		slices.Sort(gotIDs)
		slices.Sort(wantIDs)
		if !slices.Equal(gotIDs, wantIDs) {
			t.Errorf("workloads = %v, want %v", gotIDs, wantIDs)
		}
		for _, rel := range wantNotSampled {
			if fs.readCount(tr.dir(rel)) != 0 {
				t.Errorf("filtered-out cgroup %s was sampled", rel)
			}
		}
	}

	t.Run("include namespaces keeps only matching resolved pods", func(t *testing.T) {
		runCase(t,
			Filter{IncludeNamespaces: []string{"shop"}},
			[]uint64{tr.ids[shopBurstRel], tr.ids[shopBestRel]},
			sysRel, unknownRel, unitRel,
		)
	})

	t.Run("exclude namespace beats include namespace", func(t *testing.T) {
		runCase(t,
			Filter{
				IncludeNamespaces: []string{"shop", "kube-system"},
				ExcludeNamespaces: []string{"kube-system"},
			},
			[]uint64{tr.ids[shopBurstRel], tr.ids[shopBestRel]},
			sysRel, unknownRel, unitRel,
		)
	})

	t.Run("include cgroup prefix keeps only matching paths", func(t *testing.T) {
		runCase(t,
			Filter{IncludeCgroupPrefixes: []string{"/system.slice/"}},
			[]uint64{tr.ids[unitRel]},
			shopBurstRel, shopBestRel, sysRel, unknownRel,
		)
	})

	t.Run("exclude cgroup prefix beats include cgroup prefix", func(t *testing.T) {
		runCase(t,
			Filter{
				IncludeCgroupPrefixes: []string{"/kubepods/"},
				ExcludeCgroupPrefixes: []string{"/kubepods/besteffort/"},
			},
			[]uint64{tr.ids[shopBurstRel], tr.ids[sysRel], tr.ids[unknownRel]},
			shopBestRel, unitRel,
		)
	})

	t.Run("combined namespace include and cgroup prefix exclude", func(t *testing.T) {
		runCase(t,
			Filter{
				IncludeNamespaces:     []string{"shop"},
				ExcludeCgroupPrefixes: []string{"/kubepods/besteffort/"},
			},
			[]uint64{tr.ids[shopBurstRel]},
			shopBestRel, sysRel, unknownRel, unitRel,
		)
	})

	t.Run("empty filter emits all workloads including node scope", func(t *testing.T) {
		runCase(t,
			Filter{},
			[]uint64{0, tr.ids[shopBurstRel], tr.ids[shopBestRel], tr.ids[sysRel], tr.ids[unknownRel], tr.ids[unitRel]},
		)
	})
}

func TestFilterCloneAndIsEmpty(t *testing.T) {
	f := Filter{
		IncludeNamespaces:     []string{"a"},
		ExcludeNamespaces:     []string{"b"},
		IncludeCgroupPrefixes: []string{"/kubepods/"},
		ExcludeCgroupPrefixes: []string{"/system.slice/"},
	}
	if f.IsEmpty() {
		t.Error("non-empty filter reported IsEmpty() == true")
	}
	if !(Filter{}).IsEmpty() {
		t.Error("zero Filter reported IsEmpty() == false")
	}
	if !(Filter{
		IncludeNamespaces:     []string{"", "  "},
		ExcludeNamespaces:     []string{"\t"},
		IncludeCgroupPrefixes: []string{"   "},
		ExcludeCgroupPrefixes: []string{""},
	}).IsEmpty() {
		t.Error("whitespace-only Filter reported IsEmpty() == false")
	}
	c := f.Clone()
	c.IncludeNamespaces[0] = "mutated"
	c.ExcludeCgroupPrefixes[0] = "mutated"
	if f.IncludeNamespaces[0] != "a" || f.ExcludeCgroupPrefixes[0] != "/system.slice/" {
		t.Errorf("Clone aliased original slices: %+v", f)
	}
}

func TestBuildFilteredLatchesFeaturesAndPrunesExcludedState(t *testing.T) {
	relA := "kubepods/burstable/podaaaaaaaa-0000-4000-8000-000000000001/11" + testCtr[2:]
	relB := "kubepods/besteffort/podbbbbbbbb-0000-4000-8000-000000000002/22" + testCtr[2:]
	tr := newTree(t, relA, relB)
	fs := newFakeSamples()
	fs.samples[tr.dir(relA)] = cgroups.Sample{CPUUsageUsec: 100, HasPeak: true}
	fs.samples[tr.dir(relB)] = cgroups.Sample{CPUUsageUsec: 200, HasPSI: true}

	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, fs.read)

	flowA := harvest.Flow{Key: abi.FlowKey{CgroupID: tr.ids[relA], Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 2, 3, 4)}}
	flowB := harvest.Flow{Key: abi.FlowKey{CgroupID: tr.ids[relB], Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 2, 3, 5)}}

	// Window 1: both cgroups active and baselined; peak and PSI latched.
	b.BuildFiltered(Input{Window: harvest.Window{StartMono: 1, EndMono: 2}, Flows: []harvest.Flow{flowA, flowB}}, Filter{})
	if len(b.state) != 2 {
		t.Fatalf("state len = %d, want 2", len(b.state))
	}

	// Window 2: relA absent, refresh() samples relA with HasPSICPUFull=true;
	// relB is now excluded by filter -> b.state[relB] must be pruned immediately.
	fs.samples[tr.dir(relA)] = cgroups.Sample{CPUUsageUsec: 150, HasPeak: true, HasPSICPUFull: true}
	b.BuildFiltered(
		Input{Window: harvest.Window{StartMono: 2, EndMono: 3}, Flows: []harvest.Flow{flowB}},
		Filter{ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"}},
	)
	if _, stillTracked := b.state[tr.ids[relB]]; stillTracked {
		t.Fatal("excluded cgroup remained in b.state after being filtered out")
	}
	readsBAfterExclude := fs.readCount(tr.dir(relB))

	// Window 3: quiet window -> relB must NOT be sampled by refresh(), and all
	// three features remain monotonically latched.
	b.BuildFiltered(Input{Window: harvest.Window{StartMono: 3, EndMono: 4}}, Filter{ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"}})
	if got := fs.readCount(tr.dir(relB)); got != readsBAfterExclude {
		t.Errorf("excluded cgroup was sampled in refresh() (%d reads, was %d)", got, readsBAfterExclude)
	}
	wantFeats := []autonomav1.Feature{
		autonomav1.Feature_FEATURE_MEMORY_PEAK,
		autonomav1.Feature_FEATURE_PSI,
		autonomav1.Feature_FEATURE_PSI_CPU_FULL,
	}
	if got := b.Features(); !slices.Equal(got, wantFeats) {
		t.Errorf("Features() = %v, want monotonically latched %v", got, wantFeats)
	}
}
