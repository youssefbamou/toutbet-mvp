# Atelier 3 — Intégrité des environnements et supply chain

**Projet :** ToutBet' — **Membre :** Youssef Bamou — **Dépôt :** https://github.com/youssefbamou/toutbet-mvp

## 1. Cartographie de la supply chain

Le schéma ci-dessous suit le code depuis le clavier du développeur jusqu'à la production. On y voit le poste de développement (Windows), l'agent IA (Claude, dans le cloud Anthropic, avec un connecteur GitHub limité au seul dépôt toutbet-mvp), les registres publics que nous ne maîtrisons pas (PyPI, GitHub Actions Marketplace, règles Semgrep), le dépôt GitHub avec sa CI et ses secrets, la plateforme Semgrep AppSec et la production.

Les **frontières de confiance** sont en rouge (FC-A à FC-G). Les **points de contrôle** (CP1 à CP9) sont les endroits où nous vérifions ce qui entre.

<!-- img: supply.png | Supply chain de ToutBet' : 7 frontières de confiance (rouge) et 9 points de contrôle -->

| Frontière | Ce qui la traverse | Risque | Point de contrôle |
|---|---|---|---|
| FC-A Développeur → agent IA | Prompts, extraits de code | Fuite de secrets dans un prompt | CP1 : jamais de mot de passe ni de jeton dans les prompts ; l'utilisateur saisit ses identifiants lui-même |
| FC-B Agent IA → GitHub | Commits via le connecteur MCP | Agent trop puissant, commit malveillant | CP2 : connecteur limité au dépôt toutbet-mvp, pas de droit sur les workflows (refus 403 constaté) ; tout passe par la CI |
| FC-C PyPI → poste / CI | Paquets Python | Paquet compromis, typosquatting, version vulnérable | CP3 : lockfile `requirements.txt` à versions figées ; CP4 : pip-audit à chaque push ; Semgrep Supply Chain |
| FC-D Marketplace Actions → CI | Actions `checkout`, `setup-python` | Action détournée | CP5 : uniquement des actions officielles GitHub, version majeure fixée |
| FC-E Registre de règles → Semgrep | Règles p/python, p/flask, p/secrets | Règles modifiées | CP6 : règles publiques officielles, l'échec de la CI bloque la fusion |
| FC-F GitHub → Semgrep AppSec | Lecture du code | Plateforme tierce avec accès au code | CP7 : application GitHub en lecture seule, limitée au dépôt toutbet-mvp |
| FC-G CI → production | Artefact déployé, secrets | Déploiement non validé, secrets exposés | CP8 : approbation obligatoire (GitHub Environment) ; CP9 : secrets injectés en variable ou fichier monté, jamais dans Git |

Le compte GitHub doit aussi activer la **double authentification (2FA)** : GitHub l'exige avant le 29 janvier 2027 et c'est la première barrière contre la prise de contrôle du dépôt.

## 2. Analyse de composition (SCA) avec Semgrep Supply Chain

Le dépôt a été connecté à **Semgrep Managed Scans**. Nous avons choisi l'option de permission la plus restreinte (accès au code **en lecture seule**) et limité l'application au seul dépôt toutbet-mvp (« Only select repositories »), conformément au principe de moindre privilège.

<!-- img: 00_semgrep_choix_permissions.png | Choix de la permission minimale (lecture du code) lors de la connexion Semgrep -->

<!-- img: 01_semgrep_github_connecte.png | Dépôt toutbet-mvp connecté à Semgrep AppSec Platform -->

<!-- img: 02_semgrep_supply_chain_0_vuln.png | Résultat Supply Chain : aucune vulnérabilité détectée -->

<!-- img: 03_semgrep_dependencies.png | Inventaire des 27 dépendances et de leurs licences -->

**Résultat :** 27 dépendances, **0 vulnérabilité connue (CVE)**. Il n'y a donc aucun score EPSS à prioriser. Cela ne veut pas dire « aucun risque » : nous avons classé les points d'attention par priorité.

| Priorité | Dépendances | Problème | Action |
|---|---|---|---|
| P1 | locust, semgrep, ruff, pip-audit | Outils de développement non figés (`>=`) : Semgrep ne peut pas résoudre leur version, ils sont **invisibles** pour l'analyse | Figer leurs versions dans `requirements-dev.txt` et laisser Dependabot proposer les mises à jour |
| P2 | colorama, itsdangerous, jinja2 | Licence marquée « non-standard » par l'outil | Vérifié : licences BSD (permissives). Ajouter une exception documentée |
| P3 | certifi | MPL-2.0 : copyleft faible, fichier par fichier | Utilisé seulement en test (via requests) ; aucune modification du paquet, donc aucune obligation |
| Suivi | flask, werkzeug, jinja2, pydantic | Composants exposés à Internet | Surveillés par pip-audit (CI) et Semgrep Supply Chain (à chaque push) |

### Licences

| Licence | Dépendances | Compatible avec un code propriétaire ? |
|---|---|---|
| MIT | annotated-types, blinker, charset-normalizer, iniconfig, pluggy, pydantic, pydantic-core, pytest, typing-inspection, urllib3 | Oui |
| BSD-3-Clause / BSD-2 | click, flask, idna, markupsafe, werkzeug, packaging (+ colorama, itsdangerous, jinja2) | Oui |
| Apache-2.0 | requests, packaging | Oui (conserver la notice) |
| PSF-2.0 | typing-extensions | Oui |
| ZPL-2.1 | waitress | Oui |
| MPL-2.0 | certifi | Oui, tant que le paquet n'est pas modifié |

**Aucune licence GPL** dans les dépendances de l'application : rien n'oblige à ouvrir le code de ToutBet'. Le CLI Semgrep est sous LGPL, mais c'est un outil de développement qui n'est pas livré avec l'application.

## 3. SBOM

Le SBOM a été exporté depuis Semgrep au format **CycloneDX 1.7 (JSON)** le 17 décembre 2026. Il est fourni en annexe (fichier `sbom-toutbet-mvp.cdx.json`) et résumé ci-dessous.

| Composant | Version | Licence |
|---|---|---|
| annotated-types | 0.8.0 | MIT |
| blinker | 1.9.0 | MIT |
| certifi | 2026.10.18 | MPL-2.0 |
| charset-normalizer | 3.5.1 | MIT |
| click | 8.5.0 | BSD-3-Clause |
| colorama | 0.4.6 | non-standard |
| flask | 3.1.3 | BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| iniconfig | 2.3.0 | MIT |
| itsdangerous | 2.2.0 | non-standard |
| jinja2 | 3.1.6 | non-standard |
| locust | — | — |
| markupsafe | 3.0.3 | BSD-3-Clause |
| packaging | 26.3 | Apache-2.0, BSD-2-Clause |
| pip-audit | — | — |
| pluggy | 1.6.0 | MIT |
| pydantic | 2.13.5 | MIT |
| pydantic-core | 2.46.5 | MIT |
| pytest | 9.1.1 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| ruff | — | — |
| semgrep | — | — |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.4 | MIT |
| urllib3 | 2.8.0 | MIT |
| waitress | 3.0.2 | ZPL-2.1 |
| werkzeug | 3.1.9 | BSD-3-Clause |

## 4. Pipeline d'intégration continue

Le fichier `.github/workflows/ci.yml` s'exécute à chaque push et chaque pull request sur `main`. Une branche protégée empêche la fusion tant que la CI n'est pas verte.

| Étape | Outil | Ce qui est bloqué |
|---|---|---|
| 1. Lint et SAST | ruff (règles Bandit « S ») | Code dangereux : `assert` de contrôle, appels sans timeout, exceptions avalées |
| 2. Tests E2E | pytest (276 tests) | Régression sur les abuse stories, la concurrence, la redistribution, les logs, le mode dégradé |
| 3. DAST / fuzzing | `security/dast_fuzz.py` (300 itérations) | Erreur 500, fuite d'informations, entrée non validée |
| 4. SCA | pip-audit | Dépendance avec une CVE connue |
| 5. SAST | Semgrep (p/python, p/flask, p/secrets, `--error`) | Faille connue ou secret dans le code |
| 6. Moindre privilège | `permissions: contents: read`, `persist-credentials: false` | Un job compromis ne peut ni pousser ni réutiliser le jeton |

Le fichier complet est dans le dépôt : `.github/workflows/ci.yml`.

## 5. Stratégie de gestion des secrets

**Par qui sont-ils définis ?** Par la personne qui a le rôle DevSecOps, et seulement elle. Les secrets de production (clé de session `SECRET_KEY`, secret des webhooks de paiement) sont créés dans les **GitHub Environments** (environnement « production » avec approbation requise) ou dans le coffre de secrets de l'hébergeur. Ils ne sont **jamais** dans le code, dans Git, dans un prompt envoyé à l'IA ni dans les logs.

**Par qui sont-ils récupérés ?** Par l'application, au démarrage uniquement, de deux façons possibles (fonction `_secret()` de `toutbet/config.py`) :

- une variable d'environnement (`TOUTBET_SECRET_KEY`) ;
- ou, de préférence, un **fichier monté** (`TOUTBET_SECRET_KEY_FILE`), par exemple un secret Docker ou Kubernetes : la valeur n'apparaît alors ni dans `env` ni dans la liste des processus.

En production, l'application **refuse de démarrer** si un secret est absent ou si `SECRET_KEY` fait moins de 32 caractères. Ce comportement est couvert par les tests `tests/test_ops.py`.

Autres règles :

- **Rotation** : à chaque départ d'un membre de l'équipe et au moins une fois par an. Le secret des webhooks est changé en même temps chez le prestataire de paiement.
- **Détection** : Semgrep `p/secrets` en CI bloque un secret commité par erreur.
- **IA** : l'agent n'a jamais vu de secret. Les identifiants GitHub et Semgrep ont été saisis par le développeur lui-même dans les fenêtres officielles.
