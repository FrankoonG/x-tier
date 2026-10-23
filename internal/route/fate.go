package route

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// FateGroupPrefix starts every fate group name (13 §9.4).
const FateGroupPrefix = "r:"

// WarningFateGroupShared marks a path of a bond or race whose fate group
// another path of the route shares: rendr uses one member of a group at a
// time, so bonding them adds no bandwidth and racing them no choice
// (13 §9.4: the route editor says so).
const WarningFateGroupShared = "route.fate_group_shared"

// FateGroupName names the fate group of the paths through node: "r:" and
// the first 16 hex digits of the SHA-256 of its NodeID. A NodeID itself is
// longer than the 64 bytes rendr accepts for a group name.
func FateGroupName(node NodeID) string {
	sum := sha256.Sum256([]byte(node))
	return FateGroupPrefix + hex.EncodeToString(sum[:8])
}

// AssignFateGroups sets the FateGroup of every path of plan (13 §9.4):
// paths that pass through a common intermediate node, directly or through a
// chain of such paths, share one group, named after the smallest NodeID
// among the group's intermediate nodes so the name stays stable. A path
// with no intermediate node gets none. Call it on the realised plan: an
// automatic path through a transit node can share a group with a
// hand-written one.
func AssignFateGroups(plan *Plan) {
	parent := make([]int, len(plan.Paths))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[NodeID]int{}
	for index, path := range plan.Paths {
		plan.Paths[index].FateGroup = ""
		for _, node := range intermediates(path) {
			if other, ok := owner[node]; ok {
				parent[find(index)] = find(other)
				continue
			}
			owner[node] = index
		}
	}
	smallest := map[int]NodeID{}
	for node, index := range owner {
		root := find(index)
		if current, ok := smallest[root]; !ok || node < current {
			smallest[root] = node
		}
	}
	members := map[string]int{}
	for index := range plan.Paths {
		if node, ok := smallest[find(index)]; ok {
			plan.Paths[index].FateGroup = FateGroupName(node)
			members[plan.Paths[index].FateGroup]++
		}
	}
	for index := range plan.Paths {
		path := &plan.Paths[index]
		path.Warnings = slices.DeleteFunc(path.Warnings, func(w string) bool { return w == WarningFateGroupShared })
		if len(path.Warnings) == 0 {
			path.Warnings = nil
		}
		if (plan.Strategy == StrategyBond || plan.Strategy == StrategyRace) && path.FateGroup != "" && members[path.FateGroup] > 1 {
			path.Warnings = append(path.Warnings, WarningFateGroupShared)
		}
	}
}

// intermediates are the nodes a path passes through before its rendr
// terminal.
func intermediates(path PathPlan) []NodeID {
	if len(path.Hops) < 2 {
		return nil
	}
	out := make([]NodeID, 0, len(path.Hops)-1)
	for _, hop := range path.Hops[:len(path.Hops)-1] {
		out = append(out, hop.Node)
	}
	return out
}
