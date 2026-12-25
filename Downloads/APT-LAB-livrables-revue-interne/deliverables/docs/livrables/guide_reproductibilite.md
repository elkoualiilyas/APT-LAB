# Guide de reproductibilité du laboratoire APT-LAB

## 1. Version et portée

Ce guide sépare trois états de preuve :

1. **Rejouable avec les commandes ci-dessous** : actions bénignes dont les commandes et résultats ont été communiqués, telles que l’inventaire système, l’énumération du domaine, la lecture d’un document fictif, l’archivage local et la vérification WinRM par `hostname` et `whoami`.
2. **Exécution historique confirmée, reproduction non autonome** : capacités Caldera dont le statut `success` et la sortie sont documentés, mais dont l’opération assainie n’est pas incluse. Le succès de la sortie reste confirmé même si aucune trace Windows n’a été attribuée au lien.
3. **Non exécuté ou non démontré** : élévation par exploitation, T1074.001 distinct, extraction DCSync, transfert réseau d’archive et alerte SIEM/EDR. Ces éléments ne sont pas démontrés par les preuves du run validé.

L’objectif est un laboratoire pédagogique avec des comptes et documents fictifs. Il ne s’agit pas d’une procédure à lancer sur un réseau de production. Les campagnes inspirées d’APT28 et d’APT29 décrivent des familles de comportements ATT&CK. Elles n’attribuent pas l’activité du laboratoire à ces groupes.

## 2. Architecture observée et variables locales

| Rôle | Exemple observé | À remplacer si le lab diffère |
|---|---|---|
| Kali / Caldera | `192.168.56.40` | `CALDERA_IP` |
| Client Windows | `CLIENT01`, `192.168.56.30` | `CLIENT_HOST`, `CLIENT_IP` |
| Contrôleur AD/DNS | `WIN-75OD67QVVCF.emsi.ma`, `192.168.56.20` | `DC_FQDN`, `DC_IP` |
| Domaine | `emsi.ma` | `LAB_DOMAIN` |
| Dossier de données fictives | `C:\RedTeam-Lab\Documents` | `LAB_DOCS` |
| Dossier des définitions Atomic | `C:\AtomicRedTeam\atomics` | `ATOMIC_ROOT` |

Les IP sont des adresses privées du laboratoire, pas des adresses par défaut. Avant le run, confirmer dans l’hyperviseur que les machines sont sur le segment de laboratoire attendu et qu’aucun adaptateur NAT, pont ou partage de connexion n’a ouvert le périmètre. Les transcriptions disponibles ne démontrent pas à elles seules l’isolation de toutes les interfaces de l’hyperviseur.

Dans PowerShell, initialiser les variables de session. Ne pas mettre de mot de passe dans ces variables :

```powershell
$clientHost = 'CLIENT01'
$clientIp   = '192.168.56.30'
$dcFqdn     = 'WIN-75OD67QVVCF.emsi.ma'
$dcIp       = '192.168.56.20'
$domain     = 'emsi.ma'
$labDocs    = 'C:\RedTeam-Lab\Documents'
$atomicRoot = 'C:\AtomicRedTeam\atomics'
```

Si l’un de ces noms ne résout pas vers l’adresse du laboratoire prévue, arrêter et corriger DNS/réseau avant l’exécution.

## 3. Prévol et critères d’arrêt

### 3.1 Vérifier identité, réseau et fichiers

Sur le client Windows, dans la session utilisateur standard destinée aux tests :

```powershell
hostname
whoami
Get-NetIPAddress -AddressFamily IPv4 |
  Select-Object InterfaceAlias, IPAddress
Resolve-DnsName $dcFqdn
Test-NetConnection $dcFqdn -Port 5985
Test-Path -LiteralPath $labDocs
Get-ChildItem -LiteralPath $labDocs -Name
```

Résultats attendus d’après le laboratoire historique : hôte `CLIENT01`, utilisateur de test du domaine, client `192.168.56.30`, contrôleur `192.168.56.20`, dossier de documents présent et noms de fichiers fictifs. Un test de port WinRM indique seulement une connectivité TCP. Il ne valide ni l’authentification ni une session distante.

Sur le DC, relever l’hôte, l’identité et le service WinRM :

```powershell
hostname
whoami
Get-Service EventLog, Sysmon64, WinRM |
  Select-Object Name, Status, StartType
```

La session standard observée était `EMSI\known` avec intégrité moyenne. Le compte `EMSI\Administrateur` a été utilisé séparément pour une validation autorisée et disposait déjà de privilèges élevés. La bascule entre ces deux sessions ne prouve pas une élévation de privilèges obtenue par exploitation.

### 3.2 Vérifier les outils et les canaux

```powershell
$module = Get-Module -ListAvailable Invoke-AtomicRedTeam |
  Sort-Object Version -Descending |
  Select-Object -First 1
if (-not $module) { throw 'Invoke-AtomicRedTeam absent : arrêter le run.' }
Import-Module $module.Path -ErrorAction Stop
Get-Module Invoke-AtomicRedTeam, powershell-yaml |
  Select-Object Name, Version
Get-Command Invoke-AtomicTest -ErrorAction Stop

Get-WinEvent -ListLog @(
  'Security',
  'Microsoft-Windows-Sysmon/Operational',
  'Microsoft-Windows-PowerShell/Operational',
  'Microsoft-Windows-WinRM/Operational'
) | Select-Object LogName, IsEnabled, RecordCount
```

La version Invoke-AtomicRedTeam a été affichée comme 2.1.0 dans une session et comme 2.3.0 dans un rapport. Il n’y a donc pas de version unique vérifiée pour l’ensemble du projet. Inscrire la version qui s’affiche sur chaque poste. Ne pas ajouter `-RequiredVersion` avec une version absente du chemin de modules. Si le module ne se charge pas, arrêter et résoudre l’installation avant de lancer un test.

Les canaux doivent être activés. `RecordCount` n’atteste pas que la règle contient les événements attendus. Vérifier également les politiques d’audit, les SACL nécessaires pour 4663 et la configuration Sysmon réellement chargée. Les événements PowerShell 4104 peuvent enregistrer le texte de commandes; ne pas y mettre de secret.

La baseline historique du 6 décembre compte 78 événements dans la fenêtre du DC et 55 dans celle de CLIENT01, soit 133 dans les regroupements remis. Les fenêtres durent environ 363 et 382 secondes et ne se superposent pas exactement. Quatre événements Sysmon 255 n’ont pas de message détaillé dans les pièces; leur cause n’est pas attribuée. Ces volumes ne sont ni des alertes ni des vrais négatifs.

Les références de fichiers fictifs sont propres à chaque hôte. `finance-test.txt` mesurait 27 octets sur le DC et 98 octets sur CLIENT01; les fichiers `it-test.txt` (30 octets) et `rh-test.txt` (20 octets) avaient les mêmes empreintes sur les deux hôtes. Ne pas copier la référence de l’autre machine pour conclure à une modification.

### 3.3 Créer le registre d’un nouveau run

Utiliser un ID neuf par exécution et conserver les heures UTC avec le nom de la machine :

```powershell
$testId = 'REPRO-AAAAMMJJ-001'
$start = Get-Date
$start.ToUniversalTime().ToString('o')
hostname
whoami
```

À la fin de l’essai :

```powershell
$end = Get-Date
$end.ToUniversalTime().ToString('o')
```

Consigner le nom exact du test/capacité, la version, le compte alias, l’hôte, la sortie complète, le code retour, les erreurs, les RecordID, la preuve Caldera et le nettoyage. Ne pas recycler un ID d’essai pour un deuxième lancement. Garder séparées l’heure affichée par Caldera, l’heure locale Windows et `UtcTime` de Sysmon jusqu’à ce que leurs fuseaux soient établis.

### 3.4 Arrêt immédiat si

- une cible ou une adresse sort du laboratoire;
- une commande vise un chemin non fictif ou un compte utilisateur réel;
- un agent actif a un hôte, un groupe ou une adresse inattendus;
- l’isolation réseau, l’heure ou la collecte nécessaire n’est plus vérifiable;
- une capacité contient un secret, une charge utile inconnue ou une commande de désactivation de contrôle;
- le résultat diffère de l’objectif bénin prévu.

## 4. Exécutions manuelles avec Atomic Red Team

### 4.1 Contrôler le nom et les détails avant chaque Atomic

Le nom des tests change avec la version du dépôt. Avant un test, lister les candidats puis afficher leurs détails. Exemple :

```powershell
Invoke-AtomicTest T1082 `
  -PathToAtomicsFolder $atomicRoot `
  -ShowDetailsBrief

Invoke-AtomicTest T1082 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Hostname Discovery (Windows)' `
  -ShowDetails
```

Ne pas poursuivre si le nom, le numéro, les paramètres ou le chemin affiché ne correspondent pas à l’essai que l’on veut documenter.

### 4.2 T1059.001 — exécution PowerShell bénigne

La campagne a créé un Atomic local qui imprime un marqueur de test sans modifier le système :

```powershell
New-Item -ItemType Directory -Path 'C:\RedTeam-Lab\CustomAtomics\T1059.001' -Force
@'
attack_technique: T1059.001
display_name: PowerShell
atomic_tests:
- name: EMSI Local PowerShell Execution
  auto_generated_guid: 6fa37de4-b13e-4aad-914c-b346b57183d2
  description: Display a benign experimental marker.
  supported_platforms:
  - windows
  executor:
    name: command_prompt
    elevation_required: false
    command: |
      powershell.exe -NoProfile -Command "Write-Output 'ART-BASIC-003'"
'@ | Set-Content -LiteralPath 'C:\RedTeam-Lab\CustomAtomics\T1059.001\T1059.001.yaml' -Encoding UTF8

Invoke-AtomicTest T1059.001 `
  -PathToAtomicsFolder 'C:\RedTeam-Lab\CustomAtomics' `
  -TestNames 'EMSI Local PowerShell Execution' `
  -ShowDetails
```

Après examen du détail affiché, lancer la même commande sans `-ShowDetails`. La sortie attendue est `ART-BASIC-003`. Ce marqueur valide une commande PowerShell bénigne; il ne démontre ni persistance ni accès initial par hameçonnage.

Commande d’exécution à coller après la vérification du YAML :

```powershell
Invoke-AtomicTest T1059.001 `
  -PathToAtomicsFolder 'C:\RedTeam-Lab\CustomAtomics' `
  -TestNames 'EMSI Local PowerShell Execution'
```

### 4.3 T1059.003 — écriture et affichage d’un témoin texte

Afficher d’abord les détails du test `Writes text to a file and displays it.` pour T1059.003. Dans la version observée, il écrit un texte de démonstration dans `%TEMP%\test.bin`, le lit puis propose une suppression. Exécuter le test avec ses arguments par défaut uniquement après avoir vérifié ce chemin. Pour nettoyer :

```powershell
Invoke-AtomicTest T1059.003 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Writes text to a file and displays it.' `
  -ShowDetails
```

Après examen, exécuter sans `-ShowDetails`, puis contrôler et nettoyer :

```powershell
Invoke-AtomicTest T1059.003 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Writes text to a file and displays it.'

$testFile = Join-Path $env:TEMP 'test.bin'
Test-Path -LiteralPath $testFile
```

À la fin, exécuter :

```powershell
Invoke-AtomicTest T1059.003 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Writes text to a file and displays it.' `
  -Cleanup
Test-Path -LiteralPath $testFile
```

La valeur attendue après nettoyage est `False`, sous réserve que ce fichier n’ait pas été utilisé auparavant par un autre test. Les sorties d’origine montrent une suppression réussie; elles ne fournissent pas à elles seules un événement SIEM.

### 4.4 T1057 — découverte de processus

Le dossier de campagne contient l’affichage des détails du Atomic `Process Discovery - tasklist`, mais pas de sortie d’exécution correspondante. Pour compléter un nouveau run, afficher les détails puis exécuter uniquement le test `tasklist` :

```powershell
Invoke-AtomicTest T1057 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Process Discovery - tasklist' `
  -ShowDetails
```

Après confirmation de la commande `tasklist` et de l’absence de prérequis inattendu, exécuter :

```powershell
Invoke-AtomicTest T1057 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Process Discovery - tasklist'
```

Conserver la sortie, les heures et le processus parent. Dans les résultats historiques du projet, classer T1057 comme « détails consultés, exécution non établie » jusqu’à l’ajout de cette preuve.

### 4.5 T1082 — nom de l’hôte

```powershell
Invoke-AtomicTest T1082 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Hostname Discovery (Windows)'
```

La sortie attendue est `CLIENT01`. La preuve historique fournie comprend Sysmon Event ID 1, RecordID 64379, image `HOSTNAME.EXE`, commande `hostname`, utilisateur de test, et Security 4688 RecordID 33314. Un Sysmon 1 supplémentaire peut provenir d’une vérification manuelle ou d’un lancement antérieur; corréler par temps, ProcessGuid, parent et ID de run.

Le test Atomic de base ART-BASIC-001, daté du 6 décembre, est un troisième contexte distinct : `hostname` retourne `CLIENT01`; Sysmon 48810 et Security 4688 28397 montrent le processus lancé depuis CMD. Les contrôles manuels antérieurs sont séparés : CTRL-BASIC-001 a retourné `CLIENT01` avec Sysmon 48244 et Security 28269, tandis que CTRL-BASIC-002 a exécuté `ipconfig.exe` et retourné `192.168.56.30/24` avec Sysmon 48296 et Security 28271. Les PID, processus parents et LogonId communiqués sont consignés dans le rapport principal. Ces contrôles valident la visibilité des journaux, pas une alerte automatique.

### 4.5.1 T1016 et autres contrôles manuels distincts

ART-BASIC-002 est un essai Atomic T1016 du 7 décembre. Les processus CMD, `ipconfig.exe`, `netsh.exe`, `arp.exe`, `nbtstat.exe`, `net.exe` et `net1.exe` ont été observés entre 12:30:17 et 12:30:18Z, avec Sysmon 51271–51295 et Security 4688 29278–29285. La sortie finale et le code de retour ne sont pas fournis : noter « exécution observée, résultat fonctionnel indéterminé ». Le contrôle manuel CTRL-BASIC-002 décrit ci-dessus est un contrôle distinct réussi et ne remplace pas le résultat manquant de l’essai Atomic.

Deux contrôles manuels supplémentaires sont consignés dans P07-ST04–ST06 : CTRL-BASIC-003 (PowerShell, marqueur affiché, Sysmon 48393, Security 28297 et PowerShell 5525/5544/5548–5550) et CTRL-BASIC-004 (commande CMD sans écriture de fichier, Sysmon 48537 et Security 28329, événements PowerShell parent 5615/5634). Ils ne sont pas les essais Atomic ART-BASIC-003/004 et ne doivent pas être fusionnés avec leurs RecordID.

### 4.6 T1083 — liste du dossier de laboratoire

La campagne a créé un Atomic local `EMSI Local File Discovery` sous `C:\RedTeam-Lab\CustomAtomics\T1083`. Son exécuteur `command_prompt` appelle `dir /b` sur le dossier fictif :

```powershell
New-Item -ItemType Directory -Path 'C:\RedTeam-Lab\CustomAtomics\T1083' -Force
@'
attack_technique: T1083
display_name: File and Directory Discovery
atomic_tests:
- name: EMSI Local File Discovery
  auto_generated_guid: 8de17f43-5c28-4e69-91ab-7f820d36c105
  description: List fictional laboratory documents.
  supported_platforms:
  - windows
  executor:
    name: command_prompt
    elevation_required: false
    command: |
      dir /b "C:\RedTeam-Lab\Documents"
'@ | Set-Content -LiteralPath 'C:\RedTeam-Lab\CustomAtomics\T1083\T1083.yaml' -Encoding UTF8

Invoke-AtomicTest T1083 `
  -PathToAtomicsFolder 'C:\RedTeam-Lab\CustomAtomics' `
  -TestNames 'EMSI Local File Discovery' `
  -ShowDetails
```

Après contrôle du détail, exécuter sans `-ShowDetails`. Le résultat attendu correspond aux noms de fichiers fictifs présents. Si la commande est saisie directement dans PowerShell, `dir /b` n’est pas une syntaxe PowerShell valide. Utiliser l’Atomic `command_prompt` ci-dessus, `cmd.exe /c 'dir /b "C:\RedTeam-Lab\Documents"'` ou `Get-ChildItem -LiteralPath $labDocs -Name`.

La campagne personnalisée a renvoyé trois noms de fichiers et le code retour 0. Le Sysmon 1 RecordID 54984 et les événements Security 4688/4663 30487/30489 datent de l’exécution correspondante. Les événements d’une autre session ne doivent pas être fusionnés avec cette preuve.

### 4.7 T1087.002 — énumération de comptes du domaine

L’essai Atomic observé est `Enumerate all accounts (Domain)`. L’énumération doit rester dans le domaine de laboratoire :

```powershell
Invoke-AtomicTest T1087.002 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNames 'Enumerate all accounts (Domain)' `
  -ShowDetails
```

Si le détail confirme le test attendu et ses commandes, relancer sans `-ShowDetails`. La sortie de la campagne a affiché six comptes du lab et plusieurs groupes. Les comptes et groupes doivent être masqués dans les captures destinées au dépôt public si l’équipe ne souhaite pas publier leurs noms.

La preuve disponible associe la fenêtre `2026-12-21T19:45:40.593Z` à `2026-12-21T19:45:48.359Z`, les sorties de comptes/groupes, Sysmon 64729–64732 et Security 4688 33427–33430. Les commandes d’inventaire des groupes utilisées lors d’autres essais ont également retourné GRP_RH, GRP_FINANCE et GRP_IT. Le champ `SamAccountName` de GRP_IT affichait une valeur inhabituelle; le vérifier avant de l’utiliser comme clé.

### 4.8 T1005 et T1560.001 — données et archive locales

Dans les deux cas, afficher `-ShowDetails` et confirmer l’ensemble des chemins avant d’exécuter. Le catalogue Atomic et certains artefacts utilisent des répertoires temporaires ou `ExternalPayloads`; ne pas substituer un chemin de production. Ne pas employer de vraie ruche SAM, de profil personnel ou de document réel.

Les commandes de lancement à utiliser uniquement après validation des détails sont :

```powershell
Invoke-AtomicTest T1005 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNumbers 1 `
  -ShowDetails
```

Si le détail confirme le test `T1005-1`, ses chemins de données d’exemple et ses dépendances, retirer `-ShowDetails` et lancer le test. Pour l’archivage :

```powershell
Invoke-AtomicTest T1560.001 `
  -PathToAtomicsFolder $atomicRoot `
  -TestNumbers 11 `
  -ShowDetails
```

Lancer ensuite le même numéro sans `-ShowDetails` seulement si le fichier source est le témoin synthétique attendu et si le chemin de destination est sous le laboratoire. Les essais historiques ont produit :

- **T1005**, un ZIP d’exemples de 5 436 octets; Sysmon 66374 et Security 4688 33811/33812 ont été rapportés. Des refus d’accès à certains profils Windows ont été observés. Ne pas modifier les ACL pour faire disparaître ces refus.
- **T1560.001**, une archive locale `art.zip` de 18 626 octets. Le fichier `sam.hiv` de 10 MiB utilisé dans cette campagne était un témoin synthétique, pas une ruche Windows. Sysmon 66843/66844 et Security 4688 33886/33888 ont été rapportés.

Le numéro et le nom des essais doivent être validés dans la version réellement installée avant de les relancer. Le nettoyage historique a été non idempotent pour T1005; vérifier chaque chemin exact, la taille et l’heure de création avant toute suppression.

### 4.9 T1069.002 — groupes du domaine

La campagne a fourni une sortie de groupes associée à T1069.002, y compris GRP_RH, GRP_FINANCE et GRP_IT. Le rapport de source signale toutefois `No facts collected` pour des liens Caldera et ne démontre pas l’extraction automatique de facts. Lors d’une nouvelle reproduction, conserver séparément : (a) sortie standard, (b) facts réellement présents dans Caldera, (c) événements Windows. Ne pas requalifier une sortie texte comme un fact.

## 5. WinRM de validation sur le DC

### 5.1 Préconditions

Sur CLIENT01, confirmer la résolution DNS, le port 5985 et la réponse WSMan :

```powershell
Resolve-DnsName $dcFqdn
Test-NetConnection $dcFqdn -Port 5985
Test-WSMan -ComputerName $dcFqdn
```

Les résultats historiques confirmaient la résolution vers `192.168.56.20`, le port 5985 et une réponse WSMan. Ces contrôles ne prouvent pas encore l’exécution distante.

### 5.2 Vérification distante explicitement autorisée

Le test Atomic T1021.006-2 a été considéré non fiable pour valider le mouvement latéral : ses dépendances demandaient une élévation et le test ciblait `$env:COMPUTERNAME`. La vérification manuelle antérieure a d’abord produit un refus pour le compte standard, puis utilisé un compte administrateur de laboratoire autorisé. Pour rejouer la preuve minimale, saisir le secret dans l’invite interactive hors caméra :

```powershell
$cred = Get-Credential -UserName 'EMSI\Administrateur' -Message 'Compte autorisé du lab uniquement'
Invoke-Command -ComputerName $dcFqdn -Credential $cred -ScriptBlock {
  hostname
  whoami
}
```

La sortie attendue est le nom du DC et l’identité autorisée du lab. Le mot de passe ne doit pas figurer dans le script, la ligne de commande, une capacité Caldera, l’historique partagé ou le dépôt. Ne pas remplacer ces deux commandes de vérification par une action d’administration.

L’essai standard refusé peut être enregistré comme contrôle de droits, pas comme mouvement latéral réussi. La session admin préexistante ne démontre pas une élévation obtenue par l’attaque.

### 5.3 Preuves historiques WinRM

La chaîne de preuve transmise comprend Security 4624 RecordID 32407 (type 3, source `192.168.56.30`, compte autorisé et Kerberos), Sysmon 1 RecordID 16574 pour `wsmprovhost.exe`, processus enfants 16576–16578 et WinRM/Operational Event ID 91 RecordID 356. Les RecordID ne sont pas universels : ils changent à chaque run. Relever les valeurs réelles et conserver le LogonId et la fenêtre UTC pour relier les sources.

## 6. Reproduction contrôlée dans Caldera

### 6.1 État des agents

Avant toute opération, vérifier dans l’interface : identifiant d’agent, hôte, groupe, plateforme, contact, PID, privilège, statut et `last seen`. Un état `alive` peut refléter le dernier échange connu ou un processus toujours en cours. Après suppression, un agent peut réapparaître s’il tourne encore ou s’il se reconnecte. Ne pas supprimer en boucle. Vérifier l’hôte/PID côté Windows et arrêter le service/processus de lab par le mécanisme prévu par l’équipe, puis confirmer l’absence du beacon et nettoyer l’enregistrement Caldera.

Ne lancer aucune opération si l’hôte affiché est `unknown`, si le groupe ne correspond pas au groupe de laboratoire ou si l’agent n’est pas celui attendu. Les deux agents observés précédemment pouvaient viser CLIENT01 et le DC; la cible doit être choisie explicitement avant chaque lien.

### 6.2 Ce que les preuves permettent de dire

Les captures et rapports confirment trois capacités APT28 réussies sur CLIENT01 : T1083, T1005 et T1560.001. Ils confirment aussi deux liens APT29 réussis sur le contrôleur : T1087.002 (quatre comptes actifs) et T1069.002 (trois groupes globaux). Les liens APT29 s’affichent à 06:34:52 et 06:40:00 EST, convertis dans la chronologie en 11:34:52Z et 11:40:00Z. Les sorties existent même lorsque l’interface affiche `No facts collected`; ce message signifie seulement qu’aucun fact n’a été extrait par parser. Pour APT28 T1083 et les deux liens de découverte APT29, aucune trace Windows spécifique n’est attribuée dans le dossier. T1005 a des traces Security/Sysmon; T1560.001 a un script PowerShell 4104 et un ZIP, sans Sysmon 11 correspondant. Aucune alerte SIEM/EDR n’est fournie.

Les fichiers d’opération d’origine ne sont pas copiés dans ce guide parce qu’un rapport source contient un secret en clair et que les capacités exactes n’ont pas toutes été auditées. Pour obtenir une reproduction Caldera sans ambiguïté :

1. Faire une copie locale privée de l’opération originale et retirer tout secret, ticket, nom ou chemin qui sort du lab.
2. Relire chaque capacité et son YAML/JSON complet. Remplacer les chemins par des fichiers fictifs sous `C:\RedTeam-Lab\Documents` et borner l’AD à l’OU de laboratoire.
3. Vérifier l’exécuteur, le niveau de privilège, les dépendances, le timeout, la cible et la commande de nettoyage.
4. Ne pas inclure Kerberoasting, extraction de secrets ou DCSync dans le paquet public. Pour T1558.003, documenter uniquement le résultat historique fourni; ne pas relancer une action de collecte de credentials à partir de ce guide.
5. Importer la copie revue dans le Caldera local, sélectionner un seul agent connu, lancer un lien à la fois et enregistrer statut, commande, sortie, erreurs, PID, hôte et heure.
6. Comparer la sortie du lien avec Sysmon, Security et PowerShell. Marquer chaque technique « rejouée » uniquement si son action, son résultat et sa preuve correspondent.
7. Exporter l’opération assainie après une revue à deux personnes. Ne jamais publier une capacité avec un secret intégré.

Les résultats historiques ci-dessus sont des exécutions confirmées; le profil rejouable ci-dessous est une configuration locale distincte, construite commande par commande. Une personne qui reçoit uniquement ce dépôt ne doit pas être invitée à importer un YAML absent.

### 6.3 Profil Caldera de reproduction locale à six capacités

Pour rendre la partie automatisée rejouable sans réutiliser la capacité WinRM contenant un secret, créer un profil distinct de l’opération historique. Ce profil emploie six commandes bénignes sur un seul agent Windows connu. Dans l’éditeur d’Ability, choisir la plateforme `windows`, l’exécuteur `psh`, timeout `60`, aucun payload et la technique ATT&CK indiquée. Créer une capacité à la fois et vérifier le texte de commande après sauvegarde.

| Ordre | Nom de capacité suggéré | Technique | Commande PowerShell à coller | Sortie/artefact attendu |
|---:|---|---|---|---|
| 1 | LAB PowerShell Marker | T1059.001 | `Write-Output 'APT-LAB-CAL-001'` | Marqueur imprimé dans la sortie standard. |
| 2 | LAB Domain Accounts | T1087.002 | `cmd.exe /c net user /domain` | Comptes du domaine fictif dans la sortie. |
| 3 | LAB Domain Groups | T1069.002 | `cmd.exe /c net group /domain` | Groupes du domaine fictif dans la sortie. |
| 4 | LAB Local Directory List | T1083 | `Get-ChildItem -LiteralPath 'C:\RedTeam-Lab\Documents' -Name` | Noms du seul dossier de documents du lab. |
| 5 | LAB Local Document Read | T1005 | `Get-Content -LiteralPath 'C:\RedTeam-Lab\Documents\finance-test.txt'` | Texte du fichier fictif `finance-test.txt`. |
| 6 | LAB Local Archive | T1560.001 | `Compress-Archive -LiteralPath 'C:\RedTeam-Lab\Documents\finance-test.txt' -DestinationPath 'C:\RedTeam-Lab\finance-test-lab.zip' -ErrorAction Stop` | ZIP local créé sous `C:\RedTeam-Lab`. |

Les noms sont des identifiants de capacité à saisir dans l’interface; les IDs GUID sont générés par Caldera. Dans chaque capacité, indiquer le nom ATT&CK exact et la tactique correspondant à l’ID. Ne pas ajouter de parser par défaut : une sortie texte n’est pas automatiquement un fact. Après chaque lien, enregistrer le statut, la sortie, les erreurs, l’agent, l’hôte, le PID et l’heure.

Pour lancer : créer un adversaire dédié contenant ces six capacités dans cet ordre; créer une opération manuelle (mode autonome désactivé) et sélectionner uniquement le groupe de l’agent CLIENT01 dont l’hôte et le dernier contact ont été vérifiés. Autoriser un lien, lire sa sortie, vérifier la télémétrie puis autoriser le suivant. Ne pas sélectionner un agent dont l’hôte est `unknown` et ne pas inclure le DC dans ce groupe.

Avant l’archivage, confirmer que `C:\RedTeam-Lab\finance-test-lab.zip` n’existe pas déjà ou qu’il est bien l’artefact du run précédent. Après avoir relevé taille, horodatage et preuve, nettoyer uniquement ce fichier dans une capacité de cleanup ou manuellement après vérification. Le profil ci-dessus donne six techniques automatisées locales; il ne reproduit pas T1021.006, T1558.003, une élévation de privilèges ou une exfiltration réseau. Ces quatre conclusions restent séparées de la campagne historique.

## 7. Collecte des journaux et corrélation

### 7.1 Fenêtre de recherche

Dans la même session Windows que le test, garder `$start` et `$end`. Pour Sysmon Event ID 1 :

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 1
  StartTime = $start.AddMinutes(-1)
  EndTime = $end.AddMinutes(1)
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, RecordId, Id, Message
```

Pour audit de lecture d’objet :

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  Id = 4663
  StartTime = $start.AddMinutes(-1)
  EndTime = $end.AddMinutes(1)
} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -like '*C:\RedTeam-Lab\Documents*' } |
  Select-Object TimeCreated, RecordId, Id, Message
```

Pour PowerShell Script Block Logging :

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-PowerShell/Operational'
  Id = 4104
  StartTime = $start.AddMinutes(-1)
  EndTime = $end.AddMinutes(1)
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, RecordId, Id, Message
```

Si aucune entrée ne ressort, vérifier le nom exact du canal, l’état, la fenêtre, l’heure et l’audit/SACL applicable. Ne pas élargir la fenêtre sans l’indiquer. Pour une archive qui existe mais sans Sysmon Event ID 11, la conclusion correcte est « événement 11 non retrouvé dans cette recherche », pas « aucun fichier écrit ».

### 7.2 Corréler sans surinterpréter

Retenir, si disponibles : hôte, ID de test, date UTC, PID, ProcessGuid, image, ligne de commande, parent, compte, LogonId, chemin objet, RecordID et résultat Caldera. Le PID seul peut être réutilisé. L’événement 4663 atteste un droit d’accès utilisé; il ne prouve pas à lui seul qu’un transfert réseau a eu lieu. Un 4624 Type 3 atteste une session réseau créée; il ne prouve pas une exploitation. Un 4662 d’un compte machine ne prouve pas DCSync sans les propriétés, le compte, le contexte et l’activité de réplication correspondants.

Les événements Security 4624/4768/4769/4662 périodiques du DC ont été observés en dehors de la fenêtre de certaines actions utilisateur. Ne pas les attribuer à l’opération Caldera sans concordance d’utilisateur/compte, LogonId, adresse, heure et service.

## 8. Nettoyage et preuve d’intégrité

Avant suppression d’un artefact, vérifier le chemin, la taille et l’heure de création. Supprimer uniquement un fichier créé pour l’ID de test courant. Ne pas supprimer les journaux Security, les répertoires Atomic ou les fichiers partagés. Après nettoyage, enregistrer la commande, le résultat et le contrôle `Test-Path`. Si l’origine d’un fichier est incertaine, ne pas le supprimer; demander une validation locale.

Conserver les exports EVTX, opérations brutes Caldera, captures non expurgées et le mapping des comptes dans un espace privé. Calculer SHA-256 sur les fichiers d’évidence privés et enregistrer l’empreinte, la taille et l’heure. Les fichiers publics doivent être expurgés de tout secret, ticket, identifiant d’agent, chemin personnel et compte non destiné à être publié.

## 9. Préparer un dépôt GitHub vérifiable

Le dépôt public peut contenir :

- le PDF et la source LaTeX;
- ce guide, le registre CSV et le WBS de projet;
- la fiche d’architecture assainie, les versions réellement vérifiées et les configurations de lab revues;
- des captures filtrées et des extraits de journaux expurgés, avec identifiants de preuve et méthode d’expurgation;
- le README, le `.gitignore`, les sommes SHA-256 et la checklist de publication.

Ne pas ajouter le rapport APT29 brut, des mots de passe, des tickets, des binaires agent, des EVTX bruts, des PCAP non expurgés, des exports Caldera non revus, des profils utilisateurs ou des données réelles. Un ancien rapport contenait un identifiant en clair. Si la valeur a été réutilisée dans le lab ou ailleurs, la faire tourner avant tout dépôt public.

Avant le premier commit :

1. Lire le diff complet et la liste des fichiers suivis.
2. Rechercher des mots-clés et formats de secrets, puis relire les captures et les extraits OCR.
3. Vérifier qu’aucun binaire, log brut ou fichier personnel n’est dans le ZIP.
4. Recompiler le PDF depuis le `.tex` et comparer le nombre de pages/empreinte.
5. Ouvrir le PDF et le registre CSV sur une autre machine si possible.
6. Demander une seconde revue de la portée, du mapping ATT&CK, des commandes et des preuves.

Le dépôt n’a pas été publié par ce guide. L’absence d’erreur de compilation locale ne prouve pas que toutes les capacités Caldera de la campagne sont présentes ou importables.

## 10. Portée des résultats et travaux de clôture

| Exigence | Résultat documenté | Limite ou prochaine preuve utile |
|---|---|---|
| Accès initial | Exécution PowerShell de laboratoire observée; pas de preuve de phishing | Définir une simulation bénigne si T1566.001 reste dans le périmètre. Ne pas attribuer un phishing sans preuve. |
| Élévation de privilèges | Session administrateur autorisée utilisée pour la validation | Scénario d’élévation contrôlé distinct, autorisation, différence d’intégrité et traces avant/après. |
| Mouvement latéral | Session WinRM de validation autorisée observée | Rejouer avec compte de test autorisé et preuve client/DC corrélée. |
| Collecte | Lecture de document fictif et outputs visibles | Rejouer avec fichier sentinelle et journaux corrélés. |
| Archivage / staging | Archives locales observées | Distinguer archive T1560.001 de staging T1074.001; preuve propre pour chaque ID. |
| Exfiltration | Aucune preuve de transfert réseau | Collecteur de réception de laboratoire, fichier témoin, journal de réception et preuve réseau si l’exigence est maintenue. |
| Détection | Événements Windows collectés; aucune alerte SIEM fournie | Pour revendiquer une alerte, joindre la règle réellement activée, l’identifiant de l’alerte, son heure et le lien vers le test. |

Le terme « chaîne complète » ne doit être utilisé que si chacune des étapes revendiquées est documentée. Une exécution confirmée reste confirmée même lorsque sa trace Windows ou une alerte ne sont pas disponibles.
