# APT-LAB — Adversary Emulation MITRE ATT&CK

Projet académique EMSI. Ce dépôt rassemble le rapport final avec ses captures intégrées, le guide de reproductibilité, un registre de preuves et le plan de projet. Le laboratoire comprend un poste Windows, un contrôleur de domaine Active Directory et Kali/Caldera sur un réseau privé.

## Auteurs

- Elkouali Ilyas
- Badr Eddine Benhamza
- Salma Bouabid
- Encadrant : professeur Khalil Boukri

## Livrables

- `docs/art_rapport.pdf` — rapport LaTeX consolidé; les captures Caldera sont intégrées dans ses annexes.

- `docs/guide_reproductibilite.md` — prévol, commandes Atomic bénignes, WinRM autorisé, profil Caldera local à six capacités, collecte, nettoyage et publication.
- `docs/registre_preuves.csv` — preuves et limites observées, sans alertes inventées.
- `assets` — sources PNG des figures intégrées au rapport principal.

Le rapport principal a été recompilé le 25 décembre 2026. Le sommaire, les références, les tableaux de résultats et les figures Caldera sont dans le même PDF. Le paquet est préparé pour revue académique; les captures et identifiants visibles doivent encore être expurgés avant une publication publique sur GitHub.

## Résultats et limites

Les essais documentés comprennent des tests Atomic bénins de découverte système et Active Directory, une énumération ciblée du répertoire de laboratoire, la lecture de documents fictifs, une archive locale et une session WinRM manuelle sous compte autorisé. Les captures et transcriptions Caldera rapportent aussi plusieurs capacités exécutées. Les fichiers d’opération Caldera d’origine ne sont pas inclus, car ils n’ont pas tous été expurgés et audités.

Le profil Caldera décrit dans le guide est un profil local distinct à six capacités, créé avec des commandes inoffensives. Il n’est pas présenté comme une reproduction intégrale de la campagne historique. T1074.001 et T1003.006 n’ont pas été exécutées. T1078.002 correspond à une analyse de connexions légitimes, sans usage adversarial établi. Aucun hameçonnage, élévation par exploitation, cracking de ticket, transfert réseau d’archive ou alerte SOC ne sont démontrés.

Les captures annexées sont des copies d’écran brutes de l’interface de laboratoire. Elles exposent des noms d’hôtes, comptes ou identifiants d’agents. La checklist indique les expurgations à faire avant un dépôt public.

La vidéo source du projet dure environ 125,97 secondes. La raccourcir à 120 secondes au plus avant la soutenance.

## Reproduction du rapport

Installer Tectonic, puis depuis ce dossier exécuter :

```sh
make report
```

Le PDF reconstruit est copié dans `docs/rapport_final.pdf`. Pour vérifier la sortie, contrôler le nombre de pages, ouvrir le PDF et comparer le rendu à la source. La compilation seule ne valide pas les conclusions des tests.

## Reproduction du laboratoire

Lire `docs/guide_reproductibilite.md` avant de lancer un test. Les versions doivent être relevées dans le laboratoire. Le module Invoke-AtomicRedTeam a été observé en version 2.1.0 dans une session et 2.3.0 dans un autre document. Ne pas utiliser le même numéro de RecordID comme attente pour une nouvelle exécution : les identifiants changent.

Les hôtes et chemins du dossier sont des valeurs d’exemple issues du laboratoire EMSI. Confirmer la VM, l’adresse, le compte, le groupe d’agents Caldera et le chemin avant chaque commande. Ne pas copier de mot de passe dans un script ou une capacité.

## Publication GitHub

Le rapport APT29 brut et les exports bruts ne sont pas inclus. Une ancienne source contenait un identifiant en clair. Si cette valeur a été réutilisée, la remplacer avant tout dépôt public et supprimer les copies déjà commités de l’historique Git. Garder les EVTX, exports Caldera et captures originales en espace privé. Utiliser la checklist avant le premier commit. Ce paquet n’a pas été publié sur GitHub.
