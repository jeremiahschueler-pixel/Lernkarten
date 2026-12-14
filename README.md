# Lernkarten

Lernkarten mit Spaced Repetition, Lernplan und Prüfungsmodus. Läuft als Cloudflare Worker,
passwortgeschützt, Fortschritt in der D1-Datenbank `lernkarten`.

## Aufbau

- `src/worker.js`: Login (Cookie), Sync-API (`POST /api/sync`), liefert `public/` aus
- `public/index.html`: die Lernseite
- `public/sets/*.js`: ein Kartenset pro Fach oder Klassenarbeit
- `wrangler.jsonc`: Worker, Assets und D1-Anbindung

## Neues Kartenset hinzufügen

1. Neue Datei `public/sets/<name>.js` nach dem Muster von `wk-rechtsgeschaefte.js` anlegen.
   Die Set-ID (`id`) muss einmalig sein, weil der Fortschritt danach benannt wird.
2. In `public/index.html` vor dem Haupt-Script ein weiteres `<script src="/sets/<name>.js"></script>` einfügen.
3. Pushen, Cloudflare rollt automatisch aus.

## Einrichtung in Cloudflare (einmalig)

- Secret `PASSWORD` im Worker setzen (Settings, Variables and Secrets). Das Passwort steht nie im Repo.
- Build-Einstellungen: Deploy-Kommando `npx wrangler deploy`.

## Lokal testen

```
npm install
echo "PASSWORD=test" > .dev.vars
npx wrangler dev
```
