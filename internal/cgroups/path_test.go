package cgroups

import "testing"

func TestParsePath(t *testing.T) {
	const (
		ctr   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		node  = "aaaa56789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
		uidSD = "1b2c3d4e_5f60_4a7b_8c9d_0123456789ab" // systemd slice names use _
		uid   = "1b2c3d4e-5f60-4a7b-8c9d-0123456789ab"
	)
	tests := []struct {
		name                         string
		path                         string
		wantPod, wantCtr, wantSystem string
	}{
		{
			name:    "systemd burstable containerd",
			path:    "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidSD + ".slice/cri-containerd-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd besteffort docker",
			path:    "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + uidSD + ".slice/docker-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd burstable crio",
			path:    "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidSD + ".slice/crio-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd guaranteed",
			path:    "/kubepods.slice/kubepods-pod" + uidSD + ".slice/cri-containerd-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd crio container sub-cgroup",
			path:    "/kubepods.slice/kubepods-pod" + uidSD + ".slice/crio-" + ctr + ".scope/container",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd pod slice without container",
			path:    "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidSD + ".slice",
			wantPod: uid,
		},
		{
			name:    "systemd kubelet-prefixed pod slice",
			path:    "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod" + uidSD + ".slice/cri-containerd-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "cgroupfs burstable",
			path:    "/kubepods/burstable/pod" + uid + "/" + ctr,
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "cgroupfs guaranteed",
			path:    "/kubepods/pod" + uid + "/" + ctr,
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "cgroupfs besteffort crio prefix",
			path:    "/kubepods/besteffort/pod" + uid + "/crio-" + ctr,
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "cgroupfs pod without container",
			path:    "/kubepods/burstable/pod" + uid,
			wantPod: uid,
		},
		{
			name:    "systemd crio conmon scope is not the container",
			path:    "/kubepods.slice/kubepods-pod" + uidSD + ".slice/crio-conmon-" + ctr + ".scope",
			wantPod: uid,
		},
		{
			name:    "cgroupfs under an outer container scope (k3d node)",
			path:    "/system.slice/docker-" + node + ".scope/kubepods/burstable/pod" + uid + "/" + ctr,
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "systemd under an outer container scope (k3d node)",
			path:    "/system.slice/docker-" + node + ".scope/kubepods.slice/kubepods-pod" + uidSD + ".slice/cri-containerd-" + ctr + ".scope",
			wantPod: uid, wantCtr: ctr,
		},
		{
			name:    "outer container scope above a pod slice without container",
			path:    "/system.slice/docker-" + node + ".scope/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidSD + ".slice",
			wantPod: uid,
		},
		{
			name:    "nested scopes without a pod: innermost wins",
			path:    "/system.slice/docker-" + node + ".scope/system.slice/cri-containerd-" + ctr + ".scope",
			wantCtr: ctr,
		},
		{
			name:       "systemd service",
			path:       "/system.slice/sshd.service",
			wantSystem: "sshd.service",
		},
		{
			name:       "systemd service nested slice",
			path:       "/system.slice/system-getty.slice/getty@tty1.service",
			wantSystem: "getty@tty1.service",
		},
		{
			name:    "standalone docker scope",
			path:    "/system.slice/docker-" + ctr + ".scope",
			wantCtr: ctr,
		},
		{name: "crio conmon scope outside a pod", path: "/system.slice/crio-conmon-" + ctr + ".scope"},
		{name: "user session", path: "/user.slice/user-1000.slice/session-2.scope"},
		{name: "kubepods slice only", path: "/kubepods.slice"},
		{name: "kubepods qos slice only", path: "/kubepods.slice/kubepods-burstable.slice"},
		{name: "pod-looking dir outside kubepods", path: "/system.slice/pod" + uid + "/" + ctr},
		{name: "pod-looking name not a uid", path: "/kubepods/podman"},
		{name: "plain slice", path: "/system.slice"},
		{name: "root", path: "/"},
		{name: "empty", path: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pod, ctrID, unit := ParsePath(tc.path)
			if pod != tc.wantPod || ctrID != tc.wantCtr || unit != tc.wantSystem {
				t.Errorf("ParsePath(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tc.path, pod, ctrID, unit, tc.wantPod, tc.wantCtr, tc.wantSystem)
			}
		})
	}
}
