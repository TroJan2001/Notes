---
title: "Kubernetes"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, containers, devsecops, linux]
---

Kubernetes (K8s) is a platform for running containers across many machines. You describe the state you want, such as "three copies of this image behind one address", and it keeps the cluster matching that.

## Parts of a Cluster

| Component | Role |
|-----------|------|
| **API server** (`kube-apiserver`, port 6443) | Front door for every request, from users and from the cluster itself |
| **etcd** (port 2379) | Database holding all cluster state, Secrets included |
| **Scheduler**, **controller manager** | Pick a node for each pod, keep actual state equal to desired state |
| **kubelet** (port 10250) | Agent on every node, starts the pods |
| **Container runtime** | containerd or CRI-O. Docker Engine support inside the kubelet was removed in 1.24; images built with Docker still run |

![Kubernetes control plane. The API server on port 6443 reads and writes etcd on 2379 and calls the kubelet on 10250, which starts the pods.](../../Attachments/figures/k8s-control-plane-ports.svg)

![Three doors. The API server checks login, RBAC and admission and writes the audit log. A kubelet skips admission and that log, and etcd asks only for a client certificate.](../../Attachments/figures/k8s-doors-and-checks.svg)

| Object | What it is |
|--------|------------|
| **Pod** | One or more containers sharing a network address. The smallest unit |
| **ReplicaSet** | Keeps N copies of a pod running |
| **Deployment** | Manages ReplicaSets, does rollouts and rollbacks |
| **Service** | Stable address in front of a set of pods |
| **Namespace** | Splits one cluster between teams or environments |

## What It Does for You

Controllers continuously compare the desired state with the actual state and correct any difference. Most Kubernetes features follow from this:

- **Self-healing**: a container crashes or a node fails, so fewer copies run than requested. The controller starts a replacement
- **Horizontal scaling**: a higher replica count adds pods. An autoscaler can change that number with the load
- **Rollout and rollback**: a new image version replaces the old pods a few at a time. If the new pods never become ready, the rollout stops, and `kubectl rollout undo` returns to the previous version
- **Service discovery and load balancing**: pods and their addresses change, so a Service provides one stable address and distributes connections across the pods that are ready

![A Deployment asks for three pods. When one is lost, the controller sees two, creates a new one, and the scheduler places it on a healthy node](../../Attachments/figures/k8s-desired-state.svg)

## Useful Commands

Start a local test cluster:

```bash
minikube start
```

Look around:

```bash
kubectl get nodes
kubectl get pods -A                # every namespace
kubectl get deployments
kubectl get services
kubectl get rs                     # ReplicaSets
kubectl describe pod <pod>
kubectl logs <pod>
kubectl exec -it <pod> -- sh
```

Change things:

```bash
kubectl apply -f app.yaml
kubectl scale deployment <name> --replicas=3
kubectl rollout undo deployment <name>
kubectl delete deployment <name>
```

## Pentest Relevance

[[Kubernetes Pentesting]] follows the whole path from one pod to the cluster. In short:

A pod usually has a service account token mounted. From a compromised pod, find out what it can do:

```bash
cat /var/run/secrets/kubernetes.io/serviceaccount/token
kubectl auth can-i --list
```

- **RBAC too wide** — a token that can create pods or read Secrets is often enough for the whole cluster
- **Secrets** are only Base64-encoded, and stored unencrypted in etcd unless encryption at rest is set up
- **Dangerous pod settings** — `privileged`, `hostPID`, `hostNetwork`, `hostPath` lead to the node
- **Exposed ports** — API server, kubelet and etcd reachable from outside

## Related Notes

- [[Docker]] / [[Containers]] — what runs in the pods
- [[Abusing Namespaces]] — `hostPID` pods
- [[Container Capabilities]] — escapes from a pod
- [[Kubernetes Pentesting]] — attacks, detection and hardening in detail
- [[Cloud Compute & Metadata]] — cloud credentials reachable from pods

## References

- [Kubernetes: overview](https://kubernetes.io/docs/concepts/overview/)
- [Kubernetes: cluster components](https://kubernetes.io/docs/concepts/overview/components/)
- [Kubernetes: Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Kubernetes: ports and protocols](https://kubernetes.io/docs/reference/networking/ports-and-protocols/)
- Based on: TryHackMe, [*Virtualization and Containers*](https://tryhackme.com/room/virtualizationandcontainers)
