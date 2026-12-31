# OpenShift & MicroShift Kustomize Manifests (`deploy/openshift/`)

Productieklare, `restricted-v2` SCC-compatibele Kustomize-blauwdruk voor `ecm-gateway-online` (`:8443`) en `ecm-admin-portal` (`:8444`) in een eigen namespace (`ecm-gateway`), los van een eventuele bestaande IBM FileNet / Keycloak / ISVD MicroShift-installatie.

## Structuur
- `base/` — Gedeelde basis: `Namespace`, `ConfigMap`s (incl. `inject-trusted-cabundle` & `service-ca`), `ecm-gateway-uploads` RWX `PersistentVolumeClaim` voor `/dav/uploads`, `Deployment`s (non-root, `readOnlyRootFilesystem`, `/tmp` `emptyDir`, probes, `preStop`), `Service`s (`serving-cert` annotatie), TLS `reencrypt` `Route`s (`haproxy.router.openshift.io/timeout: 600s`), `PodDisruptionBudget`s en `NetworkPolicy`s.
- `base/secrets-template.yaml` — Referentie-sjabloon voor `ecm-gateway-secrets` (bewust uitgesloten van `kustomization.yaml`; voer in via Vault, ExternalSecrets of `oc create secret`).
- `overlays/dev-microshift/` — Single-node MicroShift-variant (1 replica, `ReadWriteOnce` PVC van `5Gi`, lagere resource requests, voorbeeld-hostnames).
- `overlays/prod-openshift/` — Multi-pod HA OpenShift-variant (2 replicas, `topologySpreadConstraints`, `ReadWriteMany` PVC van `20Gi`, `PodDisruptionBudget`).

## Valideren zonder uit te rollen (dry-run)
```powershell
# Kustomize renderen (geen cluster nodig)
oc kustomize deploy/openshift/overlays/dev-microshift
oc kustomize deploy/openshift/overlays/prod-openshift

# Client-side schema & manifest check (raakt het cluster niet aan)
oc apply -k deploy/openshift/overlays/dev-microshift --dry-run=client
oc apply -k deploy/openshift/overlays/prod-openshift --dry-run=client
```

## Eigen omgeving aanpassen (zonder gevoelige hostnames in Git)
Maak een lokale, gitignored overlay aan in `deploy/openshift/overlays/local/` (staat al in `.gitignore`) die verwijst naar `../dev-microshift` of `../prod-openshift` en alleen jouw eigen image-registry en Route-hostnames overschrijft.

## Observability / Loki Cardinality Guardrail
- De gateway verstuurt OTLP-logs met rijke MDC-velden (`gateway_path`, `gateway_duration_ms`, `gateway_user`, `thread_name`).
- In **Loki 3.x** worden deze automatisch als *Structured Metadata* opgeslagen (laag index-geheugen).
- Als jouw OpenShift-platform nog een **Loki 2.x** of eigen OTel Collector-pipeline gebruikt, voorkom dan dat `gateway_path`, `gateway_duration_ms`, `thread_id` en `thread_name` als geïndexeerde stream-labels worden gepromoveerd.
