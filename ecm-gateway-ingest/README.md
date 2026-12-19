# `ecm-gateway-ingest` — MDTO / Sidecar Bulk Ingest Engine

Dedicated, losstaande **High-Volume Bulk Ingest**-module (ontworpen met het oog op miljoenen bestanden en 10–30 TB archief-imports) die dezelfde `ecm-gateway-core`-domeinlaag en ECM-adapters (`FileNet`, `filesystem`, en toekomstige adapters zoals `OpenText`) hergebruikt, maar volledig los draait van het interactieve WebDAV/WOPI-verkeer (**Bulkhead Pattern**).

---

## Architectuur & Werking

```text
Staging Folder Tree (NFS / SMB / S3 / Lokaal)
   │
   ├── 1. Pre-Flight Dry-Run (geen schrijfacties naar ECM)
   │      ├── Sidecar-koppeling (<bestand>.mdto of <basisnaam>.mdto, folder.mdto)
   │      ├── SidecarParserRegistry (MDTO JSON + MDTO XML, uitbreidbaar naar E-ARK / PREMIS)
   │      ├── Wees-sidecar & ontbrekende-sidecar detectie
   │      └── Streaming SHA-256 checksum-controle
   │
   ├── 2. Fase 1 — Mapboom Top-Down (sequentieel)
   │      └── Maakt alle mappen ondiepst-eerst aan + past folder.mdto metadata toe (geen folder race conditions)
   │
   └── 3. Fase 2 — Parallelle Streaming Document-Ingest (begrensde Virtual Threads)
          ├── Enkelvoudige streaming SHA-256 berekening (DigestInputStream, geen grote byte[] in heap)
          ├── Idempotentiecheck via IngestLedger (slaat reeds geïmporteerde items over bij herstart)
          ├── Quarantaine bij SHA-256 mismatch of ongeldige sidecar (vervuilt ECM niet)
          └── Schrijft binary + MDTO-metadata + ruwe sidecar naar target DavRepository
```

### Pluggable Sidecar Parsers (`MetadataSidecarParser`)
De engine is onafhankelijk van één norm of bestandsformaat via [MetadataSidecarParser.java](src/main/java/nl/ecm/gateway/ingest/port/MetadataSidecarParser.java) en [CanonicalIngestMetadata.java](src/main/java/nl/ecm/gateway/ingest/domain/CanonicalIngestMetadata.java):
- **`MdtoJsonSidecarParser`:** MDTO in JSON-formaat (`.mdto` / `.mdto.json`).
- **`MdtoXmlSidecarParser`:** XXE-beveiligde DOM-parser voor MDTO in XML-formaat (`.mdto` / `.mdto.xml`).
- **Toekomstige EU-normen (bijv. E-ARK CSIP / PREMIS / Dublin Core):** voeg één nieuwe `MetadataSidecarParser`-implementatie toe en registreer die in `SidecarParserRegistry`.

### Voorbeeld `.mdto` Sidecar (JSON)
```json
{
  "standard": "MDTO-1.0",
  "identificatie": { "identificatieKenmerk": "DOC-2026-0042-01" },
  "naam": "Aanvraagformulier Omgevingsvergunning",
  "aggregatieniveau": "Stuk",
  "classificatie": "Omgevingsvergunningen",
  "documentType": "Aanvraag",
  "vertrouwelijkheid": "Intern",
  "waardering": "Vernietigen na 10 jaar",
  "zaakNummer": "Z-2026-0042",
  "checksum": {
    "checksumAlgoritme": "SHA-256",
    "checksumWaarde": "<sha256-hex>"
  }
}
```

### Voorbeeld `.mdto` Sidecar (XML)
```xml
<?xml version="1.0" encoding="UTF-8"?>
<mdto xmlns="https://www.nationaalarchief.nl/mdto">
  <informatieobject>
    <identificatie>
      <identificatieKenmerk>DOC-2026-0042-02</identificatieKenmerk>
    </identificatie>
    <naam>Bouwtekening Hoofdstraat 12</naam>
    <aggregatieniveau>Stuk</aggregatieniveau>
    <documentType>Tekening</documentType>
    <vertrouwelijkheid>Openbaar</vertrouwelijkheid>
    <waardering>Blijvend bewaren</waardering>
    <zaakNummer>Z-2026-0042</zaakNummer>
    <checksum>
      <checksumAlgoritme>SHA-256</checksumAlgoritme>
      <checksumWaarde>&lt;sha256-hex&gt;</checksumWaarde>
    </checksum>
  </informatieobject>
</mdto>
```

---

## Standaard 3-niveaus testset (`sample-ingest-data/Gemeente-Archief-2026`)

In [sample-ingest-data/Gemeente-Archief-2026](sample-ingest-data/Gemeente-Archief-2026) staat direct een realistische voorbeeldboom klaar (1 hoofdfolder + 3 subniveaus):
- `folder.mdto` *(MDTO JSON op hoofdfolderniveau)*
- `01-Vergunningen/2026-Bouw/Zaak-2026-0042-Hoofdstraat/`
  - `Aanvraagformulier.docx` + `.mdto` *(MDTO JSON)*
  - `Bouwtekening.pdf` + `.mdto` *(MDTO XML)*
  - `Bijlagen-Pakket.zip` + `.mdto` *(binaire ZIP + MDTO JSON)*
- `02-IT-Beheer/Releases/v2026.1-Client/`
  - `EcmClientSetup.msi` + `.mdto` *(binaire MSI + MDTO JSON)*
  - `ReleaseNotes.txt` + `.mdto` *(MDTO JSON)*
  - `Corrupte-Export.bin` + `.mdto` *(bewuste SHA-256 mismatch → wordt in Pre-Flight gesignaleerd en bij ingest in **Quarantaine** gezet)*
  - `WeesMetadata.pdf.mdto` *(bewuste wees-sidecar zonder binair bestand → gedetecteerd als `ORPHAN_SIDECAR`)*

---

## Lokaal uitvoeren & testen

Vanuit de root van het project (`fnp8-webdav`):
```powershell
# 1. Geautomatiseerde ingest-test draaien (Pre-Flight, 2-fasen ingest, quarantaine & idempotente herstart)
.\mvnw.cmd -pl ecm-gateway-ingest -am test

# 2. Alleen Pre-Flight dry-run op de 3-niveaus voorbeeldset
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain" "-Dexec.args=--dry-run"

# 3. Live importeren in ./sandbox-data (daarna direct te bekijken in Windows Verkenner & /wopi/ui!)
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain"
```

Optionele CLI-argumenten voor `BulkIngestMain`:
- `--source <pad>` — bronmap met binaire bestanden en `.mdto` sidecars
- `--sandbox <pad>` — doelmap van de lokale speeltuin (standaard `sandbox-data`)
- `--target <dav-pad>` — doelpad in het ECM (standaard `/Gemeente-Archief-2026`)
- `--ledger <bestand>` — pad naar de persistente NDJSON checkpoint-ledger
- `--concurrency <n>` — aantal parallelle virtual-thread workers (standaard `4`)
- `--dry-run` — voert uitsluitend de offline Pre-Flight validatie uit
