---
name: filenet-jace
description: >-
  IBM FileNet P8 5.7 Jace.jar development rules, cache/PropertyFilter guardrails,
  and pre-edit audit checklist. Activate before writing or modifying any FileNet
  backend or CBR code in ecm-gateway-core.
---

# FileNet P8 5.7 (`Jace.jar`) Guardrails

Always audit JACE method signatures and property requirements upfront instead of iterating error-by-error against a live CPE server.

## 1. Inspect Real Signatures First
- Check the local JAR directly with `javap` before calling unfamiliar FileNet classes:
  ```powershell
  javap -cp local-repo/com/ibm/filenet/jace/5.7.0/jace-5.7.0.jar com.filenet.api.admin.CmElasticSearchIndexArea
  ```

## 2. Unfetched ObjectStore (`eager-fetch-object-store=false`)
- `FileNetExecutionBridge` supplies an unfetched `ObjectStore` stub by default to save SOAP roundtrips.
- Never call `os.get_Domain()` on an unfetched `ObjectStore` without refreshing it first. Prefer `Factory.Domain.fetchInstance(os.getConnection(), null, null)`.

## 3. Property Cache & `PropertyFilter` Recursion (`FNRCA0024E`)
- `IndependentObject.refresh(String[])` uses `maxRecursion=0` and does NOT populate dependent object lists (e.g. `CmElasticSearchIndexList`).
- When reading nested/dependent objects, build a `PropertyFilter` with `pf.setMaxRecursion(2)` and non-deprecated `new FilterElement(level, null, Boolean.TRUE, propName, null)`.
- Guard optional/uncached property reads with `props.isPropertyPresent(name)` before calling `props.getObjectValue(name)`.

## 4. Common CPE API Pitfalls
- `CmElasticSearchIndexArea` requires `DisplayName`, `Site` (from `Domain.get_DefaultSite()` / `Domain.get_Sites()`), `ResourceStatus.OPEN`, `IndexShards`, `IndexReplicas`, and `MaximumResultsWindow` (checked server-side by `ElasticSearchIndexAreaPersister`).
- On newly created `Factory.IndexJob.createInstance(os)`, never call `job.get_IndexItems()`. Create a fresh list with `Factory.IndexJobItem.createList()` and call `job.set_IndexItems(items)`.
- `Factory.ClassDefinition.getInstance(os, id)` requires an `Id`; to look up by symbolic name use `Factory.ClassDefinition.fetchInstance(os, "Document", null)`.
- FileNet Content Engine SQL requires any column used in `ORDER BY` to also appear in the `SELECT` list (e.g. `SELECT TOP 10 Id, DateCreated, ... FROM IndexJob ORDER BY DateCreated DESC`).
- `Realm.findGroups(...)` rejects empty string `""` for `searchPattern`, and when `sortType` is `ASCENDING`, `searchAttribute` must be `SHORT_NAME` (not `NONE`). To list all groups pass `(null, PrincipalSearchType.NONE, PrincipalSearchAttribute.SHORT_NAME, PrincipalSearchSortType.ASCENDING, limit, null)`.

## 5. Multi-Module Dev Reminder
- After modifying any FileNet class in `ecm-gateway-core`, run `.\mvnw.cmd -pl ecm-gateway-core install` and restart `ecm-gateway-online`.
