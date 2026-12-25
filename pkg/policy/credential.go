package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

// CredentialNames returns the hosts that get the credential of g, and the names that the
// annotation of the Secret must have.
func CredentialNames(p *v1alpha1.FlowLatticePolicy, g *v1alpha1.SinkGuard, clusterDomain string) (hosts, permitted []string) {
	if g.Credential == nil {
		return nil, nil
	}
	for _, name := range g.Target.DNSPatterns {
		hosts = append(hosts, string(name))
	}
	permitted = slices.Clone(hosts)
	if ref := g.Target.KubernetesService; ref != nil {
		service := ServiceName(p, ref)
		name := service.Name + "." + service.Namespace
		hosts = append(hosts, name, name+".svc", name+".svc."+clusterDomain)
		if service.Namespace == p.Namespace {
			hosts = append(hosts, service.Name)
		}
		permitted = append(permitted, name+".svc")
	}
	return hosts, permitted
}

// CredentialConflicts returns a finding for each guard that has a different credential than
// another guard for the same requests. All policies select the same pod.
func CredentialConflicts(policies []*v1alpha1.FlowLatticePolicy, clusterDomain string) []Finding {
	type guard struct {
		policy     *v1alpha1.FlowLatticePolicy
		sink       *v1alpha1.SinkGuard
		credential v1alpha1.Credential
		hosts      []string
	}
	var guards []guard
	byHost := map[string][]guard{}
	for _, p := range policies {
		for i := range p.Spec.SinkGuards {
			g := &p.Spec.SinkGuards[i]
			if g.Credential == nil {
				continue
			}
			hosts, _ := CredentialNames(p, g, clusterDomain)
			credential := *g.Credential
			credential.Header = strings.ToLower(credential.Header)
			guards = append(guards, guard{p, g, credential, hosts})
			for _, host := range hosts {
				byHost[host] = append(byHost[host], guards[len(guards)-1])
			}
		}
	}
	var out []Finding
	for _, a := range guards {
		for _, host := range a.hosts {
			i := slices.IndexFunc(byHost[host], func(b guard) bool {
				return a.credential != b.credential && samePort(a.sink.Target.Ports, b.sink.Target.Ports)
			})
			if i >= 0 {
				b := byHost[host][i]
				out = append(out, Finding{
					a.policy.Namespace + "/" + a.policy.Name, string(a.sink.Name), CredentialConflict,
					fmt.Sprintf("the guard %s has a different credential for %s, so the proxy refuses the requests", itemName(b.policy, b.sink.Name), host),
				})
				break
			}
		}
	}
	return out
}

func samePort(a, b []int32) bool {
	return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(port int32) bool { return slices.Contains(b, port) })
}
