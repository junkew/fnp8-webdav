# IBM ISVD (LDAP) + Keycloak OIDC + IBM FileNet P8 Koppeling

Deze gids beschrijft hoe je de 8 Separation-of-Duties rollen uit de ECM Gateway (`DefaultRoleCatalog`) opvoert in **IBM Security Verify Directory (ISVD)**, deze via **Keycloak LDAP User Federation** meeneemt in het OIDC JWT-token (`groups`-claim), en ze live synchroniseert naar **IBM FileNet P8 (ACCE)**.

> **Referentie-labomgeving:** deze volledige lokale teststack (**MicroShift + PostgreSQL + Keycloak + IBM ISVD LDAP + IBM FileNet Content Manager 5.7**) is eenvoudig lokaal op te zetten op basis van [t1mlab-microshift-fncm-setup](https://gitlab.com/t1mlab/t1mlab-microshift-fncm-setup).

---

## 1. Architectuur van de identiteitsketen

```text
IBM ISVD (LDAP: ou=users + ou=groups)
   ├──> IBM FileNet P8 CPE (Security-tabblad / ACCE / cpe-oidc)
   └──> Keycloak (LDAP User Federation + Group Mapper -> JWT claim "groups")
           └──> ECM Gateway (OIDC JWKS verificatie -> RBAC rollen + DLP download-quota)
                   └──> Admin Portal (:8444) / WebDAV (:8443) / REST v1 (/api/v1/*)
```

Omdat `GatewayPrincipal.hasAnyRoleOrGroup(...)` zowel korte groepsnamen (`FN_Editors`), Keycloak-paden (`/FN_Editors`) als volledige LDAP DN's (`CN=FN_Editors,ou=groups,dc=example,dc=local`) case-insensitive herkent, sluiten ISVD, Keycloak en FileNet naadloos op elkaar aan.

---

## 2. Groepen opvoeren in IBM ISVD met LDIF (`scripts/isvd/ecm-roles-groups.ldif`)

Het kant-en-klare LDIF-bestand staat in [scripts/isvd/ecm-roles-groups.ldif](scripts/isvd/ecm-roles-groups.ldif) en bevat alle 8 standaard `groupOfNames`-groepen:
- `GRP_PlatformAdmins` (`administrator`, DLP: 0 downloads/min)
- `GRP_TechBeheer` (`technical_admin`, DLP: 0 downloads/min)
- `GRP_FunctioneelBeheer` (`functional_admin`, DLP: 0 downloads/min)
- `GRP_KCC_Frontoffice` (`viewer_meta`, DLP: 0 downloads/min)
- `FN_Readers` (`reader`, DLP: 60 downloads/min)
- `FN_Editors` (`editor`, DLP: 120 downloads/min)
- `GRP_Dossierregie` (`case_manager`, DLP: 300 downloads/min)
- `GRP_Compliance` (`compliance_officer`, DLP: 600 downloads/min)

### Let op: IBM ISVD 10.x CLI-flags verschillen van OpenLDAP!
IBM ISVD gebruikt `/opt/ibm/ldap/V10.0.4/bin/64/ldapsearch` en `ldapadd` met:
- `-h <host> -p <poort>` (géén `-H ldap://...`)
- Géén `-x` flag
- `-i <bestand.ldif>` bij `ldapadd` (géén `-f`)
- `-c` om door te gaan als een groep al bestaat (`Already exists` wordt dan netjes overgeslagen).

### Stappen in OpenShift / MicroShift (bash / Linux)
```bash
# 1. Vind de ISVD-pod in de LDAP-namespace (pas namespace aan indien nodig)
POD=$(oc -n fncm-ldap get pods -l app=ldap -o jsonpath='{.items[0].metadata.name}')

# 2. Vervang de placeholder Base DN door jouw eigen Base DN (bijv. dc=bedrijf,dc=local)
BASE_DN="dc=bedrijf,dc=local"
sed "s/dc=example,dc=local/${BASE_DN}/g" scripts/isvd/ecm-roles-groups.ldif > /tmp/ecm-groups.ldif

# 3. Kopieer het LDIF-bestand naar de pod en importeer (vraagt niet om wachtwoord in git!)
oc -n fncm-ldap cp /tmp/ecm-groups.ldif "${POD}:/tmp/ecm-groups.ldif"
read -s -p "ISVD cn=root wachtwoord: " LDAP_PW; echo
oc -n fncm-ldap exec "$POD" -- /opt/ibm/ldap/V10.0.4/bin/64/ldapadd \
  -h localhost -p 9389 -D "cn=root" -w "$LDAP_PW" -c -i /tmp/ecm-groups.ldif

# 4. Controleer de aangemaakte groepen (zonder wachtwoorden te tonen)
oc -n fncm-ldap exec "$POD" -- /opt/ibm/ldap/V10.0.4/bin/64/ldapsearch \
  -h localhost -p 9389 -D "cn=root" -w "$LDAP_PW" \
  -b "ou=groups,${BASE_DN}" "(objectClass=groupOfNames)" cn member
```

*(Tip: in IBM ISVD containers staat de bind-DN, meestal `cn=root`, in de gemounte `config.yaml` ConfigMap van de LDAP-deployment.)*

---

## 3. Keycloak configureren richting IBM ISVD

### 3.1 LDAP User Federation (ISVD koppelen)
Ga in de Keycloak Admin Console naar jouw realm -> **User federation -> Add LDAP providers**:
- **Vendor:** `Other`
- **Connection URL:** `ldap://ldap-svc.fncm-ldap.svc.cluster.local:9389` *(of `ldaps://...` in productie)*
- **Bind type:** `simple`
- **Bind DN:** `cn=root` *(of een dedicated read-only LDAP bind-account in productie)*
- **Bind credentials:** jouw ISVD bind-wachtwoord
- **Edit mode:** `READ_ONLY` *(aanbevolen: bron van waarheid blijft ISVD)*
- **Users DN:** `ou=users,dc=bedrijf,dc=local`
- **Username LDAP attribute:** `uid` (of `cn`)
- **RDN LDAP attribute:** `cn`
- **UUID LDAP attribute:** `ibm-entryUuid` (of `entryUUID` / `cn`)
- **User object classes:** `inetOrgPerson, organizationalPerson, person`
- Klik **Test connection**, **Test authentication**, **Save** en daarna **Action -> Sync all users**.

### 3.2 Group LDAP Mapper toevoegen (ISVD-groepen naar Keycloak-groepen)
Open de zojuist gemaakte LDAP-provider -> tabblad **Mappers -> Add mapper**:
- **Name:** `ldap-groups`
- **Mapper type:** `group-ldap-mapper`
- **LDAP Groups DN:** `ou=groups,dc=bedrijf,dc=local`
- **Group Name LDAP Attribute:** `cn`
- **Group Object Classes:** `groupOfNames`
- **Membership LDAP Attribute:** `member`
- **Membership Attribute Type:** `DN`
- **Mode:** `READ_ONLY`
- **User Groups Retrieve Strategy:** `LOAD_GROUPS_BY_MEMBER_ATTRIBUTE`
- Klik **Save** en daarna **Action -> Sync LDAP Groups To Keycloak**.

### 3.3 OIDC Client `ecm-gateway` + `groups` JWT Claim
Ga naar **Clients -> Create client**:
- **Client ID:** `ecm-gateway`
- **Client authentication:** `ON` (Confidential client -> kopieer **Client Secret** naar je lokale `.env`)
- **Standard flow (Authorization Code):** `ON`
- **Valid redirect URIs:**
  - `https://localhost:8443/wopi/oidc/callback`
  - `https://localhost:8444/*`
- **Valid post logout redirect URIs:**
  - `https://localhost:8444/*`
  - `https://localhost:8443/wopi/ui`
- **Web origins:** `https://localhost:8443`, `https://localhost:8444`

Voeg daarna de groepen toe aan het JWT-token via **Clients -> ecm-gateway -> Client scopes -> ecm-gateway-dedicated -> Add mapper -> By configuration -> Group Membership**:
- **Name:** `groups`
- **Token Claim Name:** `groups`
- **Full group path:** `OFF` *(of `ON`, de gateway ondersteunt beide)*
- **Add to ID token:** `ON`
- **Add to access token:** `ON`
- **Add to userinfo:** `ON`

---

## 4. Gateway `.env` koppelen en live verifiëren

Plaats de OIDC-variabelen in je lokale (gitignored) `ecm-gateway-online/.env`:
```env
_DEV_WOPI_AUTH_MODE=hybrid
_DEV_WOPI_OIDC_ISSUER=https://keycloak.example.internal/realms/master
_DEV_WOPI_OIDC_CLIENT_ID=ecm-gateway
_DEV_WOPI_OIDC_CLIENT_SECRET=<client-secret-uit-keycloak>
```

### Live verificatie
1. Open **`https://localhost:8444/`** -> klik **Keycloak Login** -> log in als `jdoe`.
2. Controleer in de console-log van `ecm-gateway-online` dat de JWKS-keys geladen zijn en `jdoe` met zijn ISVD-groepen (`FN_Readers`, `FN_Editors`, ...) terugkomt op `GET https://localhost:8443/api/v1/info`.
3. Synchroniseer een ACL naar FileNet ACCE (`syncNative = true` via de Admin Portal of via PowerShell — zie [QUICKSTART-TESTFLOWS.md](QUICKSTART-TESTFLOWS.md)) en controleer in **ACCE** op het tabblad **Security** dat `FN_Readers` en `FN_Editors` direct op de map zijn bijgeschreven.
