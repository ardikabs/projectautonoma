package cgroups

import (
	"regexp"
	"strings"
)

// Runtime prefixes of a container scope name.
var runtimePrefixes = []string{"cri-containerd-", "docker-", "crio-"}

var (
	// systemd cgroup driver pod slice: kubepods[-qos]-pod<uid>.slice, where
	// systemd forbids "-" inside a unit name so the UID uses "_". The optional
	// leading words cover a kubelet cgroup root such as kubelet-kubepods-...
	slicePodRE = regexp.MustCompile(`^(?:.+-)?kubepods(?:-(?:burstable|besteffort))?-pod([0-9a-fA-F_]+)\.slice$`)
	// cgroupfs driver pod directory: pod<uid>, with "-" in the UID.
	fsPodRE = regexp.MustCompile(`^pod([0-9a-fA-F-]+)$`)
	hexRE   = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// ParsePath extracts the Kubernetes pod UID, the container ID and the systemd
// unit from a cgroup path (relative to the cgroup root, "/"-separated). It
// understands:
//
//   - the systemd driver: .../kubepods[-qos]-pod<uid>.slice/<runtime>-<id>.scope
//     with runtime cri-containerd, docker or crio. The "_" in a slice UID
//     comes back as "-". The scope may carry sub-cgroups.
//   - the cgroupfs driver: /kubepods[/qos]/pod<uid>/<id>
//   - a scope outside any pod (standalone Docker), which yields only the
//     container ID
//   - a last element ending in ".service", returned whole as the unit
//
// The pod element is searched anywhere in the path and the innermost one wins,
// so a node running inside a container (k3d under a host cgroup namespace:
// .../docker-<node>.scope/kubepods/...) still resolves to the pod's own
// container, never to the outer one. When there is a pod element, the
// container ID comes only from the element right below it; an element that
// is not a container scope (crio-conmon-<id>.scope) gives none. Only without
// a pod element is the innermost container scope of the path used.
//
// Anything else gives three empty strings. A pod cgroup with no container
// below it gives the pod UID only.
func ParsePath(p string) (podUID, containerID, systemdUnit string) {
	var elems []string
	for _, e := range strings.Split(p, "/") {
		if e != "" {
			elems = append(elems, e)
		}
	}

	for i := len(elems) - 1; i >= 0; i-- {
		e := elems[i]
		if m := slicePodRE.FindStringSubmatch(e); m != nil {
			podUID = strings.ReplaceAll(m[1], "_", "-")
			if i+1 < len(elems) {
				containerID = scopeContainerID(elems[i+1])
			}
			return podUID, containerID, ""
		}
		if m := fsPodRE.FindStringSubmatch(e); m != nil && hasElem(elems[:i], "kubepods") {
			podUID = m[1]
			if i+1 < len(elems) {
				containerID = fsContainerID(elems[i+1])
			}
			return podUID, containerID, ""
		}
	}

	for i := len(elems) - 1; i >= 0; i-- {
		if id := scopeContainerID(elems[i]); id != "" {
			return "", id, ""
		}
	}

	if n := len(elems); n > 0 && strings.HasSuffix(elems[n-1], ".service") {
		return "", "", elems[n-1]
	}
	return "", "", ""
}

func hasElem(elems []string, want string) bool {
	for _, e := range elems {
		if e == want {
			return true
		}
	}
	return false
}

// scopeContainerID returns the ID of a "<runtime>-<id>.scope" element.
func scopeContainerID(e string) string {
	name, ok := strings.CutSuffix(e, ".scope")
	if !ok {
		return ""
	}
	for _, pre := range runtimePrefixes {
		if id, ok := strings.CutPrefix(name, pre); ok && hexRE.MatchString(id) {
			return id
		}
	}
	return ""
}

// fsContainerID returns the container ID of a cgroupfs element below the pod
// directory: a bare ID, or one with a runtime prefix (crio-<id>).
func fsContainerID(e string) string {
	if hexRE.MatchString(e) {
		return e
	}
	for _, pre := range runtimePrefixes {
		if id, ok := strings.CutPrefix(e, pre); ok && hexRE.MatchString(id) {
			return id
		}
	}
	return ""
}
