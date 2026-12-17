# Reproduction playbook

How to demonstrate a bug with minimal infrastructure, and without shooting
yourself in the foot (DoS, supply chain, saturated VM). For provisioning
throwaway machines (playbook `infra-jetable.md`, not shipped here).

## Order of preference

1. **Unit test in the upstream package** - the lightest, the most
   convincing for a maintainer. `harness/scripts/run-go-test.sh` copies a
   test file into the clone, runs it, cleans up.
2. **In-repo PoC** - `private-reports/<id>/poc/` with `go.mod` + test.
   Versioned with the finding, reproducible even after losing the clone.
   Rule: a finding without a committed PoC is not "confirmed".
3. **Local throwaway cluster** - `kind` (vanilla behavior) or `k3d`/`k3s`
   (CGO build, musl resolver, alternative schemes) when the bug depends on
   the runtime.
4. **Throwaway VM/cloud** - only if the bug requires a real kubelet,
   a multi-node kubeconfig, or a load impossible to simulate.

## Choice matrix

| Bug type | Tool |
|---|---|
| Validation, parsing, pure logic | Go unit test (`run-go-test.sh`) |
| Race condition, timing | Go test + instrumentation (see repro-race-condition.md (not shipped)) |
| Admission, RBAC, `edit` flows, controlled DoS | `kind` |
| Resolver/DNS diff, CGO vs static, distro specifics | `k3d`/`k3s` |
| Real kubelet, multi-node, external CSI | throwaway VM (see your own infra playbook) |
| Theoretical / forward-looking bug | note + spec/PR reference, no repro |

## Recipes

### Stock kind

```bash
kind create cluster --name devin --image kindest/node:v1.36.1
```

### kind from sources (testing a local patch)

```bash
cd <clone>/kubernetes && kind build node-image --image local/node:dev.
kind create cluster --name devin --image local/node:dev
```

### Cross-compiling a Linux-gated test (from macOS/another OS)

```bash
cd <clone>/<package>
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o /tmp/pkg.test.
# scp + run on a Linux VM if the local machine is not Linux
```

### Minimal "tenant" kubeconfig

```bash
kubectl create namespace tenant-a
kubectl create serviceaccount tenant -n tenant-a
kubectl create rolebinding tenant-edit --clusterrole=edit \
  --serviceaccount=tenant-a:tenant -n tenant-a
```

### Inconsistent Go toolchain

If the locally installed Go fails on stdlib packages (hybrid
install), pin `go 1.27.0` (or higher) in the repro's `go.mod`:
`GOTOOLCHAIN=auto` downloads the right toolchain and bypasses the broken
install.

## Repro environment safety

- **Never DoS on shared infra or the host VM** - throwaway cluster,
  `timeout`, 1-3 replicas, kill switch (`kind delete cluster --name devin`).
  Watch `docker stats --no-stream`, `free -h`. If apiserver/etcd > 50%
  persistent CPU: stop.
- **Supply chain**: only clone/run official repositories; no
  `curl | bash`; read any external manifest before `kubectl apply`; do not
  run a `repro.sh` found in an issue/gist without re-reading it.
- **Agent RAM leak** (>8-10 GB observed on long sessions): pauses,
  kill of useless shells, no continuous fuzzing from the agent process.
- **Subagents**: read-only and parallelizable exploration only.
  No delegated code writing, repro or report - they hallucinate
  references.
- **Network pinning at dial time (anti-DNS-rebinding, rule,
  concept)**: any outbound connection from a repro (SSRF, webhook,
  business endpoint) re-resolves the name at dial time and connects only
  to the addresses compared at check time; resolution failure =
  refusal (fail-closed), never a fallback to a previous IP.
