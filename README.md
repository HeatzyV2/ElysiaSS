# Elysia SS

Outil de screenshare anti-triche pour Minecraft (serveur elysiasmp). **Lecture seule** : il ne modifie, ne supprime et n'installe rien.
Rien ne quitte le PC tant que le joueur n'a pas coché la case de consentement. Le rapport part quand on clique sur « Envoyer au Discord », ou tout seul à la fin du scan si un webhook est fourni avec l'exe.

## Ce que l'outil lit
Dossiers Minecraft et launchers (mods, logs de connexion), Downloads/Bureau et .jar du dossier Temp, corbeille, fichiers récents, Prefetch, registre
(UserAssist, BAM, MuiCache), journal USN, processus, DLL chargées dans Java, mémoire du processus Java (lecture seule).
L'exe demande les droits administrateur au lancement (manifest `requireAdministrator`) pour lire Prefetch, le journal USN, BAM et la mémoire de Java.
Chaque module est dans `src/SsTool.Core`. Les signatures de cheats sont dans `src/SsTool.Core/signatures.json`.

## Vérifier l'exe
Chaque version est compilée par GitHub Actions depuis ce code (`.github/workflows/release.yml`). Pour vérifier :

```powershell
Get-FileHash .\ElysiaSS.exe -Algorithm SHA256        # à comparer à ElysiaSS.exe.sha256
gh attestation verify .\ElysiaSS.exe --repo HeatzyV2/ElysiaSS
```

## Compiler
```powershell
dotnet test
dotnet publish src/SsTool.App -c Release -o out      # out/ElysiaSS.exe, un seul fichier
```

## Analyse de contenu
Chaque `.jar`/`.zip` est ouvert (jamais exécuté) : noms de modules de triche dans le code, même obfusqué ou renommé, chargeurs cachés, agents Java, et comparaison avec `cheat-hashes.txt` (empreintes SHA-256 de cheats publiés, reprises de SnowFall SS). Un mod publié sur Modrinth n'est pas signalé pour de simples noms. Un cheat dont les noms sont chiffrés, ou qui s'est effacé de la mémoire et du disque, peut encore passer : l'absence de constat n'est pas une preuve d'innocence.

## Niveaux
**Cheat connu** : reconnu par son empreinte ou son propre code. **À vérifier** : rien n'est prouvé (fichier inconnu, nom suspect, programme qui accède au jeu…), à regarder avec le joueur. Un simple nom de fichier ne donne jamais « Cheat connu ».

## Vérification Modrinth
Le scan envoie à `api.modrinth.com` uniquement le SHA-1 de chaque jar du dossier `mods` (ni nom, ni chemin, ni info sur le joueur ou le PC). Un jar inconnu de Modrinth ressort en constat faible : à faire inspecter, ce n'est pas une preuve.

## Webhook Discord (staff)
Le webhook n'est **jamais** dans le dépôt, ni dans l'exe compilé par GitHub : le dépôt est public, n'importe qui pourrait télécharger cet exe et en extraire le webhook. Deux façons de le fournir :
1. Fichier `webhook.txt` à côté de l'exe (envoi automatique à la fin du scan, URL jamais affichée), ou webhook collé dans l'onglet « Envoi au Discord ».
2. Fichier `webhook.txt` à la racine avant un `dotnet publish` local : il est intégré à l'exe (même envoi automatique).

Attention : un webhook intégré à un exe distribué peut être extrait de cet exe. Pour un exe public, passer par un relais côté serveur.
