# ECM Admin Portal (`ecm-admin-portal`)

Losstaand **Quarkus 4 + React 18 / TypeScript** beheerportaal voor rollen, rechten (ACL), mappenstructuur en gebruikersfavorieten.

## Architectuurprincipe
- **Nul compile-afhankelijkheid** op `Jace.jar`, `ecm-gateway-core` of `ecm-gateway-online`.
- Praat uitsluitend via het **REST/JSON OpenAPI v1** contract (`/api/v1/*`) met `ecm-gateway-online` via de ingebouwde `PortalGatewayProxy` (BFF-patroon).
- De React-UI (`src/main/webui/`) is voorgebouwd naar `src/main/resources/META-INF/resources/` zodat Quarkus het portaal direct zelfstandig serveert op poort `8081`.

## Starten
1. Start eerst de gateway op poort `8080`:
   ```powershell
   .\mvnw.cmd -pl ecm-gateway-online -am quarkus:dev "-Dgateway.backend=filesystem"
   ```
2. Start daarna het portaal op poort `8081`:
   ```powershell
   .\mvnw.cmd -pl ecm-admin-portal quarkus:dev
   ```
3. Open `http://localhost:8081/`.

## Frontend live ontwikkelen (Vite HMR)
```powershell
cd ecm-admin-portal\src\main\webui
npm install
npm run dev       # http://localhost:5173 (proxiet /api/v1 -> http://localhost:8080)
npm run build     # herbouwt productie-bundle naar src/main/resources/META-INF/resources
```
